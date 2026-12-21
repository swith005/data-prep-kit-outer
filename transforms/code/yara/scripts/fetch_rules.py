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
# Fetch the YARA rules declared in sources.json into
# <rules-dir>/<sanitized_source_name>/, preserving each source repo's subpath
# layout, and write <rules-dir>/MANIFEST.json for provenance.
#
# Pinning: a source entry may pin
#   "commit":       the full 40-character git commit to fetch, and
#   "rules_sha256": a sha256 over the fetched rule files (see rules_digest()).
# A pinned source is fetched at exactly that commit, and the build fails if the
# commit or the rule content differs from the pin. A source without a pin is
# fetched from the tip of its default branch, and a warning is printed.
#
#   --require-pinned  fail unless every source has both pins (used by the
#                     Dockerfiles, so images only contain reviewed rules)
#   --update-pins     re-pin every source to the current tip of its default
#                     branch and write the new pins back to sources.json.
#                     Review the rule changes before committing the result.
#
# Rule compile/match adapted from OmniScan (Dhilung Kirat, IBM Research).

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


GIT_TIMEOUT_SEC = 300
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class FetchError(Exception):
    """A source could not be fetched or did not match its pins."""


def sanitize(name: str) -> str:
    return re.sub(r"[-\s]+", "_", re.sub(r"[^\w\s-]", "", name)).lower()


def is_hidden(rel: Path) -> bool:
    return any(part.startswith(".") for part in rel.parts)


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


def copy_yara_files(src: Path, dest: Path) -> dict[str, str]:
    """Copy *.yar / *.yara files from src to dest. Returns {relative path: sha256}."""
    files: dict[str, str] = {}
    for pattern in ("*.yar", "*.yara"):
        for f in src.rglob(pattern):
            rel = f.relative_to(src)
            if is_hidden(rel) or not f.is_file():
                continue
            out = dest / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, out)
            files[rel.as_posix()] = hashlib.sha256(out.read_bytes()).hexdigest()
    return files


def rules_digest(files: dict[str, str]) -> str:
    """Deterministic sha256 over a set of rule files.

    Hashes the lines "<file sha256>  <relative path>\\n", sorted by path (the
    same format as `sha256sum` output), so renames, additions, removals and
    content changes all change the digest.
    """
    listing = "".join(f"{files[path]}  {path}\n" for path in sorted(files))
    return hashlib.sha256(listing.encode("utf-8")).hexdigest()


def validate_pins(source: dict) -> tuple[str | None, str | None]:
    commit = source.get("commit")
    expected = source.get("rules_sha256")
    if commit is not None and not COMMIT_RE.match(commit):
        raise FetchError(f"'commit' must be a full 40-character lowercase git commit id, got {commit!r}")
    if expected is not None and not SHA256_RE.match(expected):
        raise FetchError(f"'rules_sha256' must be 64 lowercase hex characters, got {expected!r}")
    return commit, expected


def fetch_source(source: dict, rules_dir: Path, update_pins: bool) -> dict:
    name = source["name"]
    git_url = source.get("git_url") or source.get("giturl")
    if not git_url:
        raise FetchError("no git_url")
    commit, expected_digest = validate_pins(source)
    if update_pins:
        commit, expected_digest = None, None

    slug = sanitize(name)
    out_dir = rules_dir / slug
    if out_dir.exists():
        shutil.rmtree(out_dir)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp) / slug
        print(f"[fetch] {name} <- {git_url} @ {commit or 'default branch tip (UNPINNED)'}")
        try:
            resolved = checkout(git_url, tmp_path, commit)
        except subprocess.CalledProcessError as e:
            raise FetchError(f"git failed: {e.stderr.decode(errors='replace').strip()}") from e
        except subprocess.TimeoutExpired as e:
            raise FetchError(f"git timed out after {GIT_TIMEOUT_SEC}s") from e
        files = copy_yara_files(tmp_path, out_dir)

    digest = rules_digest(files)
    if expected_digest is not None and digest != expected_digest:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise FetchError(
            f"rule content does not match the pin: rules_sha256 is {digest}, expected {expected_digest}"
        )
    if commit is None and not update_pins:
        print(f"[warn] {name}: not pinned; fetched {resolved}. Pin it with --update-pins.", file=sys.stderr)

    print(f"[done] {name}: {len(files)} rule files @ {resolved} (rules_sha256 {digest}) -> {out_dir}")
    return {
        "name": name,
        "slug": slug,
        "url": source.get("url"),
        "git_url": git_url,
        "license": source.get("license"),
        "commit": resolved,
        "pinned": commit is not None and expected_digest is not None,
        "rules_sha256": digest,
        "file_count": len(files),
        "files": dict(sorted(files.items())),
    }


def fetch(sources_path: Path, rules_dir: Path, require_pinned: bool = False, update_pins: bool = False) -> dict:
    with sources_path.open() as f:
        sources = json.load(f)

    yara_sources = [s for s in sources if s.get("type") == "yara"]
    if require_pinned and not update_pins:
        unpinned = [s["name"] for s in yara_sources if not (s.get("commit") and s.get("rules_sha256"))]
        if unpinned:
            raise FetchError(
                "--require-pinned: these sources have no 'commit' and 'rules_sha256' pin: " + ", ".join(unpinned)
            )

    rules_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "sources_file": str(sources_path),
        "sources": [],
    }
    errors = []
    for source in yara_sources:
        try:
            entry = fetch_source(source, rules_dir, update_pins)
        except FetchError as e:
            errors.append(f"{source.get('name')}: {e}")
            print(f"[error] {source.get('name')}: {e}", file=sys.stderr)
            continue
        manifest["sources"].append(entry)
        if update_pins:
            source["commit"] = entry["commit"]
            source["rules_sha256"] = entry["rules_sha256"]

    if errors:
        raise FetchError(f"{len(errors)} source(s) failed:\n  " + "\n  ".join(errors))

    manifest_path = rules_dir / "MANIFEST.json"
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
                      help="fail unless every source pins 'commit' and 'rules_sha256'")
    mode.add_argument("--update-pins", action="store_true",
                      help="re-pin every source to its default branch tip and rewrite sources.json")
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
