#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (C) Copyright IBM Corp. 2024.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#  http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
################################################################################
#
# Fetch the YARA rules declared in sources.json into <rules-dir>/<category>/,
# and write <rules-dir>/MANIFEST.json for provenance. Each top-level directory
# under <rules-dir> is one "category": the transform reports it in
# yara_categories when one of its rules matches.
#
# Two source types are supported:
#
#   "yara-forge"  A rule package published by YARA Forge
#                 (https://github.com/YARAHQ/yara-forge). The package bundles
#                 rules from many upstream repositories, each under its own
#                 license. Only repositories whose license is listed in the
#                 source's "allowed_licenses" are kept; repositories with no
#                 license or an unrecognised one are always excluded. Each kept
#                 repository is written to its own category directory
#                 (e.g. yara_forge_signature_base/), with its license text kept.
#                 Pins: "release" (tag), "asset_sha256" (sha256 of the
#                 downloaded zip) and "rules_sha256" (see rules_digest()).
#
#   "yara"        A git repository of .yar/.yara files, written to one category
#                 directory. Pins: "commit" (full 40-character id) and
#                 "rules_sha256".
#
# A pinned source is fetched at exactly its pinned version, and fetching fails
# if anything differs from the pins. An unpinned source is fetched at its
# latest version, with a warning.
#
#   --require-pinned  fail unless every source is fully pinned (used by the
#                     Dockerfiles, so images only contain reviewed rules)
#   --update-pins     re-pin every source to its latest upstream version and
#                     write the new pins back to sources.json. Review the rule
#                     changes before committing the result.
#
# If yara-python is installed, the fetched rules are also compiled, the same
# way the transform compiles them, and fetching fails if they do not compile.
#
# Rule compile/match adapted from OmniScan (Dhilung Kirat, IBM Research).

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


GIT_TIMEOUT_SEC = 300
HTTP_TIMEOUT_SEC = 600
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CATEGORY_RE = re.compile(r"^[a-z0-9_]+$")
RULE_RE = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+\w+", re.MULTILINE)

GIT_TYPE = "yara"
FORGE_TYPE = "yara-forge"
FORGE_REPO = "YARAHQ/yara-forge"
FORGE_PACKAGES = ("core", "extended", "full")
# Licenses fetch_rules.py can recognise in YARA Forge packages. Anything else is
# reported as UNKNOWN; NONE means the upstream repository has no license.
KNOWN_LICENSES = ("Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "DRL-1.1", "GPL-2.0", "GPL-3.0", "MIT")


class FetchError(Exception):
    """A source could not be fetched or did not match its pins."""


def sanitize(name: str) -> str:
    return re.sub(r"[-\s]+", "_", re.sub(r"[^\w\s-]", "", name)).lower()


def is_hidden(rel: Path) -> bool:
    return any(part.startswith(".") for part in rel.parts)


def rules_digest(files: dict[str, str]) -> str:
    """Deterministic sha256 over a set of rule files.

    Hashes the lines "<file sha256>  <relative path>\\n", sorted by path (the
    same format as `sha256sum` output), so renames, additions, removals and
    content changes all change the digest.
    """
    listing = "".join(f"{files[path]}  {path}\n" for path in sorted(files))
    return hashlib.sha256(listing.encode("utf-8")).hexdigest()


def _check_pin(value, regex: re.Pattern, field: str, what: str):
    if value is not None and not regex.match(value):
        raise FetchError(f"'{field}' must be {what}, got {value!r}")
    return value


def _check_digest(files: dict[str, str], expected: str | None) -> str:
    digest = rules_digest(files)
    if expected is not None and digest != expected:
        raise FetchError(f"rule content does not match the pin: rules_sha256 is {digest}, expected {expected}")
    return digest


def _write_rule_file(rules_dir: Path, rel: str, content: bytes, files: dict[str, str]) -> None:
    out = rules_dir / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(content)
    files[rel] = hashlib.sha256(content).hexdigest()


def _remove_categories(rules_dir: Path, categories) -> None:
    for category in categories:
        if not isinstance(category, str) or not CATEGORY_RE.match(category):
            continue  # never delete anything that is not a plain category name
        target = rules_dir / category
        if target.is_dir():
            shutil.rmtree(target)


# ----------------------------------------------------------------------------
# git sources
# ----------------------------------------------------------------------------


def _git(args: list[str], cwd: Path) -> str:
    result = subprocess.run(
        ["git", "-c", "advice.detachedHead=false", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        timeout=GIT_TIMEOUT_SEC,
    )
    return result.stdout.decode(errors="replace").strip()


def checkout(git_url: str, dest: Path, commit: str | None) -> str:
    """Check out `commit` (or the default branch tip when None) into dest.

    Returns the full commit actually checked out.
    """
    dest.mkdir(parents=True)
    _git(["init", "-q"], dest)
    _git(["remote", "add", "origin", git_url], dest)
    if commit is None:
        _git(["fetch", "-q", "--depth=1", "origin", "HEAD"], dest)
    else:
        try:
            # Most hosts (including GitHub) allow fetching a single commit by id.
            _git(["fetch", "-q", "--depth=1", "origin", commit], dest)
        except subprocess.CalledProcessError:
            # Fall back to a full fetch for servers that refuse fetch-by-id.
            _git(["fetch", "-q", "origin"], dest)
            _git(["fetch", "-q", "origin", commit], dest)
    _git(["checkout", "-q", "FETCH_HEAD" if commit is None else commit], dest)
    resolved = _git(["rev-parse", "HEAD"], dest)
    if commit is not None and resolved != commit:
        raise FetchError(f"checked out {resolved}, expected pinned commit {commit}")
    return resolved


def fetch_git_source(source: dict, rules_dir: Path, update_pins: bool) -> dict:
    name = source["name"]
    git_url = source.get("git_url") or source.get("giturl")
    if not git_url:
        raise FetchError("no git_url")
    commit = _check_pin(source.get("commit"), COMMIT_RE, "commit", "a full 40-character lowercase git commit id")
    expected = _check_pin(source.get("rules_sha256"), SHA256_RE, "rules_sha256", "64 lowercase hex characters")
    if update_pins:
        commit, expected = None, None

    category = sanitize(name)
    _remove_categories(rules_dir, [category])
    files: dict[str, str] = {}
    print(f"[fetch] {name} <- {git_url} @ {commit or 'default branch tip (UNPINNED)'}")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp) / category
        try:
            resolved = checkout(git_url, tmp_path, commit)
        except subprocess.CalledProcessError as e:
            raise FetchError(f"git failed: {e.stderr.decode(errors='replace').strip()}") from e
        except subprocess.TimeoutExpired as e:
            raise FetchError(f"git timed out after {GIT_TIMEOUT_SEC}s") from e
        for pattern in ("*.yar", "*.yara"):
            for f in sorted(tmp_path.rglob(pattern)):
                rel = f.relative_to(tmp_path)
                if is_hidden(rel) or not f.is_file():
                    continue
                _write_rule_file(rules_dir, f"{category}/{rel.as_posix()}", f.read_bytes(), files)

    try:
        digest = _check_digest(files, expected)
    except FetchError:
        _remove_categories(rules_dir, [category])
        raise
    if commit is None and not update_pins:
        print(f"[warn] {name}: not pinned; fetched {resolved}. Pin it with --update-pins.", file=sys.stderr)
    print(f"[done] {name}: {len(files)} rule files @ {resolved} (rules_sha256 {digest})")
    if update_pins:
        source["commit"], source["rules_sha256"] = resolved, digest
    return {
        "name": name,
        "type": GIT_TYPE,
        "url": source.get("url"),
        "git_url": git_url,
        "license": source.get("license"),
        "commit": resolved,
        "pinned": commit is not None and expected is not None,
        "rules_sha256": digest,
        "categories": [category],
        "file_count": len(files),
        "files": dict(sorted(files.items())),
    }


# ----------------------------------------------------------------------------
# YARA Forge sources
# ----------------------------------------------------------------------------


@dataclass
class ForgeBlock:
    """The rules one upstream repository contributes to a YARA Forge package."""

    repository: str
    repository_url: str | None
    commit: str | None
    license: str
    text: str

    @property
    def rule_count(self) -> int:
        return len(RULE_RE.findall(self.text))


def classify_license(text: str) -> str:
    """Identify the license in a YARA Forge rule-set header from its text.

    Returns an SPDX-style id from KNOWN_LICENSES, "NONE" when the repository
    has no license, or "UNKNOWN". The text is matched conservatively: anything
    not clearly recognised is UNKNOWN, so it is excluded rather than guessed.
    """
    t = " ".join(text.split())
    if not t or t == "NO LICENSE SET":
        return "NONE"
    # The DRL reuses MIT-style wording ("Permission is hereby granted"), so check it first.
    if "Detection Rule License (DRL) 1.1" in t:
        return "DRL-1.1"
    if "GNU GENERAL PUBLIC LICENSE" in t:
        if "Version 3" in t:
            return "GPL-3.0"
        if "Version 2" in t:
            return "GPL-2.0"
        return "UNKNOWN"
    if "Apache License" in t and "Version 2.0" in t:
        return "Apache-2.0"
    if (
        'to any person obtaining a copy of this software and associated documentation files (the "Software")' in t
        and 'THE SOFTWARE IS PROVIDED "AS IS"' in t
    ):
        return "MIT"
    if "Redistribution and use in source and binary forms, with or without modification, are permitted" in t:
        return "BSD-3-Clause" if "Neither the name" in t else "BSD-2-Clause"
    return "UNKNOWN"


def split_forge_package(text: str) -> tuple[list[str], list[ForgeBlock]]:
    """Split a YARA Forge .yar package into its imports and per-repository blocks."""
    parts = re.split(r"\n(?=/\*\n \* YARA Rule Set\n)", text)
    if len(parts) < 2:
        raise FetchError("unrecognised YARA Forge package format: no '* YARA Rule Set' sections found")
    imports = re.findall(r'^import "\w+"$', parts[0], re.MULTILINE)
    blocks = []
    for part in parts[1:]:
        header = part.split("*/", 1)[0]

        def field(label: str) -> str | None:
            m = re.search(rf"^ \* {label}: (.*)$", header, re.MULTILINE)
            return m.group(1).strip() if m else None

        repository = field("Repository Name")
        if not repository:
            raise FetchError("unrecognised YARA Forge package format: rule set without 'Repository Name'")
        if " * LICENSE" in header:
            license_text = header.split(" * LICENSE", 1)[1]
            license_text = "\n".join(re.sub(r"^\s*\*?\s?", "", line) for line in license_text.splitlines())
            license_id = classify_license(license_text)
        else:
            license_id = "UNKNOWN"
        blocks.append(ForgeBlock(repository, field("Repository"), field("Git Commit"), license_id, part))
    return imports, blocks


def _http_get(url: str) -> bytes:
    headers = {"User-Agent": "dpk-yara-fetch-rules"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SEC) as response:
            return response.read()
    except OSError as e:
        raise FetchError(f"download failed for {url}: {e}") from e


def forge_asset_url(release: str, package: str) -> str:
    return f"https://github.com/{FORGE_REPO}/releases/download/{release}/yara-forge-rules-{package}.zip"


def latest_forge_release(package: str) -> tuple[str, str]:
    """Return (release tag, asset sha256) for the latest YARA Forge release.

    The sha256 is the digest GitHub computed for the release asset.
    """
    release = json.loads(_http_get(f"https://api.github.com/repos/{FORGE_REPO}/releases/latest"))
    asset_name = f"yara-forge-rules-{package}.zip"
    for asset in release.get("assets", []):
        if asset.get("name") == asset_name:
            digest = asset.get("digest") or ""
            if not digest.startswith("sha256:"):
                raise FetchError(f"GitHub did not publish a sha256 digest for {asset_name} in {release.get('tag_name')}")
            return release["tag_name"], digest[len("sha256:"):]
    raise FetchError(f"latest YARA Forge release {release.get('tag_name')} has no asset {asset_name}")


def fetch_forge_source(source: dict, rules_dir: Path, update_pins: bool) -> dict:
    name = source["name"]
    package = source.get("package", "core")
    if package not in FORGE_PACKAGES:
        raise FetchError(f"'package' must be one of {', '.join(FORGE_PACKAGES)}, got {package!r}")
    allowed = source.get("allowed_licenses")
    if not allowed or not isinstance(allowed, list):
        raise FetchError("'allowed_licenses' must be a non-empty list, e.g. [\"Apache-2.0\", \"MIT\"]")
    unknown_allowed = sorted(set(allowed) - set(KNOWN_LICENSES))
    if unknown_allowed:
        raise FetchError(f"'allowed_licenses' has unrecognised ids {unknown_allowed}; known: {list(KNOWN_LICENSES)}")
    release = source.get("release")
    asset_sha256 = _check_pin(source.get("asset_sha256"), SHA256_RE, "asset_sha256", "64 lowercase hex characters")
    expected = _check_pin(source.get("rules_sha256"), SHA256_RE, "rules_sha256", "64 lowercase hex characters")
    pinned = bool(release and asset_sha256 and expected)
    if update_pins or not release:
        release, asset_sha256 = latest_forge_release(package)
        expected = None
    # "asset_url" lets a mirror (or a test) serve the package from elsewhere.
    url = source.get("asset_url") or forge_asset_url(release, package)

    print(f"[fetch] {name} ({package}) <- {url}" + ("" if pinned or update_pins else " (UNPINNED: latest release)"))
    data = _http_get(url)
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if asset_sha256 is not None and actual_sha256 != asset_sha256:
        raise FetchError(f"package sha256 is {actual_sha256}, expected {asset_sha256}")
    member = f"packages/{package}/yara-rules-{package}.yar"
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            text = zf.read(member).decode("utf-8")
    except (zipfile.BadZipFile, KeyError) as e:
        raise FetchError(f"could not read {member} from the package: {e}") from e

    imports, blocks = split_forge_package(text)
    prefix = sanitize(name)
    kept = [b for b in blocks if b.license in allowed]
    excluded = [b for b in blocks if b.license not in allowed]
    if not kept:
        raise FetchError(f"no repositories in the package have an allowed license ({', '.join(allowed)})")

    previous = [f"{prefix}_{sanitize(b.repository)}" for b in blocks]
    _remove_categories(rules_dir, previous)
    files: dict[str, str] = {}
    included = []
    for block in kept:
        category = f"{prefix}_{sanitize(block.repository)}"
        if any(entry["category"] == category for entry in included):
            raise FetchError(f"two repositories map to the same category {category!r}")
        # Keep the rule-set header: it carries the upstream license text,
        # which must stay with the rules when they are redistributed.
        content = "\n".join(imports) + "\n\n" + block.text.rstrip("\n") + "\n"
        _write_rule_file(rules_dir, f"{category}/rules.yar", content.encode("utf-8"), files)
        included.append(
            {
                "category": category,
                "repository": block.repository,
                "repository_url": block.repository_url,
                "commit": block.commit,
                "license": block.license,
                "rule_count": block.rule_count,
            }
        )

    try:
        digest = _check_digest(files, expected)
    except FetchError:
        _remove_categories(rules_dir, [e["category"] for e in included])
        raise
    if not pinned and not update_pins:
        print(f"[warn] {name}: not pinned; fetched release {release}. Pin it with --update-pins.", file=sys.stderr)
    rule_count = sum(e["rule_count"] for e in included)
    print(
        f"[done] {name}: release {release}, {len(included)} repositories / {rule_count} rules kept, "
        f"{len(excluded)} repositories / {sum(b.rule_count for b in excluded)} rules excluded by license "
        f"(rules_sha256 {digest})"
    )
    for block in excluded:
        print(f"         excluded: {block.repository} ({block.license}, {block.rule_count} rules)")
    if update_pins:
        source["release"], source["asset_sha256"], source["rules_sha256"] = release, actual_sha256, digest
    return {
        "name": name,
        "type": FORGE_TYPE,
        "url": source.get("url"),
        "package": package,
        "release": release,
        "asset_url": url,
        "asset_sha256": actual_sha256,
        "allowed_licenses": list(allowed),
        "pinned": pinned and not update_pins,
        "rules_sha256": digest,
        "rule_count": rule_count,
        "categories": [e["category"] for e in included],
        "included": included,
        "excluded": [
            {"repository": b.repository, "repository_url": b.repository_url, "license": b.license, "rule_count": b.rule_count}
            for b in excluded
        ],
        "files": dict(sorted(files.items())),
    }


# ----------------------------------------------------------------------------
# driver
# ----------------------------------------------------------------------------


def is_fully_pinned(source: dict) -> bool:
    if source.get("type") == FORGE_TYPE:
        return bool(source.get("release") and source.get("asset_sha256") and source.get("rules_sha256"))
    return bool(source.get("commit") and source.get("rules_sha256"))


def compile_check(rules_dir: Path, categories: list[str]) -> None:
    """Compile the fetched rules the way the transform does (one ruleset, one namespace per file)."""
    try:
        import yara
    except ImportError:
        print("[warn] yara-python is not installed; skipping the compile check", file=sys.stderr)
        return
    filepaths = {}
    for category in categories:
        for i, f in enumerate(sorted((rules_dir / category).rglob("*.yar*"))):
            if not is_hidden(f.relative_to(rules_dir / category)):
                filepaths[f"{category}/{i}"] = str(f)
    try:
        yara.compile(filepaths=filepaths)
    except yara.Error as e:
        raise FetchError(f"fetched rules do not compile: {e}") from e
    print(f"[compile] {len(filepaths)} rule files compiled")


def fetch(sources_path: Path, rules_dir: Path, require_pinned: bool = False, update_pins: bool = False) -> dict:
    with sources_path.open() as f:
        sources = json.load(f)

    rule_sources = [s for s in sources if s.get("type") in (GIT_TYPE, FORGE_TYPE)]
    for s in sources:
        if s.get("type") not in (GIT_TYPE, FORGE_TYPE):
            print(f"[skip] {s.get('name')}: unsupported type {s.get('type')!r}", file=sys.stderr)
    if require_pinned and not update_pins:
        unpinned = [s["name"] for s in rule_sources if not is_fully_pinned(s)]
        if unpinned:
            raise FetchError("--require-pinned: these sources are not fully pinned: " + ", ".join(unpinned))

    rules_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = rules_dir / "MANIFEST.json"
    # Remove the categories a previous run wrote, so dropped sources do not linger.
    if manifest_path.exists():
        try:
            old = json.loads(manifest_path.read_text())
            for entry in old.get("sources", []):
                _remove_categories(rules_dir, entry.get("categories") or [entry.get("slug")])
        except (ValueError, AttributeError):
            pass
        manifest_path.unlink()

    manifest = {
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "sources_file": str(sources_path),
        "sources": [],
    }
    errors = []
    for source in rule_sources:
        try:
            if source.get("type") == FORGE_TYPE:
                entry = fetch_forge_source(source, rules_dir, update_pins)
            else:
                entry = fetch_git_source(source, rules_dir, update_pins)
        except FetchError as e:
            errors.append(f"{source.get('name')}: {e}")
            print(f"[error] {source.get('name')}: {e}", file=sys.stderr)
            continue
        manifest["sources"].append(entry)

    if errors:
        raise FetchError(f"{len(errors)} source(s) failed:\n  " + "\n  ".join(errors))

    categories = [c for entry in manifest["sources"] for c in entry["categories"]]
    if len(categories) != len(set(categories)):
        raise FetchError(f"two sources wrote the same category: {sorted(categories)}")
    compile_check(rules_dir, categories)

    with manifest_path.open("w") as f:
        json.dump(manifest, f, indent=2)
    print(f"[manifest] {manifest_path}")

    if update_pins:
        with sources_path.open("w") as f:
            json.dump(sources, f, indent=2)
            f.write("\n")
        print(f"[pins] updated {sources_path}; review the rule changes before committing it")
    return manifest


def main() -> int:
    here = Path(__file__).resolve().parent
    default_sources = here.parent / "assets" / "sources.json"
    default_rules = here.parent / "rules"

    parser = argparse.ArgumentParser(description="Fetch the YARA rules declared in sources.json.")
    parser.add_argument("--sources", type=Path, default=default_sources,
                        help=f"Path to sources.json (default: {default_sources})")
    parser.add_argument("--rules-dir", type=Path, default=default_rules,
                        help=f"Output rules directory (default: {default_rules})")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--require-pinned", action="store_true",
                      help="fail unless every source is fully pinned")
    mode.add_argument("--update-pins", action="store_true",
                      help="re-pin every source to its latest upstream version and rewrite sources.json")
    args = parser.parse_args()

    if not args.sources.exists():
        print(f"[error] sources file not found: {args.sources}", file=sys.stderr)
        return 1

    try:
        fetch(args.sources, args.rules_dir, require_pinned=args.require_pinned, update_pins=args.update_pins)
    except FetchError as e:
        print(f"[error] {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
