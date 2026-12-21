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
"""Hermetic tests for the yara-forge source type of scripts/fetch_rules.py.

A synthetic YARA Forge package is served from a local file:// URL.
"""

import hashlib
import importlib.util
import json
import zipfile
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "fetch_rules.py"
spec = importlib.util.spec_from_file_location("fetch_rules", SCRIPT)
fetch_rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch_rules)

MIT = """Copyright (c) 2020 Example

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND."""
APACHE = """                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/"""
BSD2 = """Copyright (c) 2021 Example
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:"""
BSD3 = BSD2 + """
3. Neither the name of the copyright holder nor the names of its contributors"""
DRL = """Detection Rule License (DRL) 1.1

Permission is hereby granted, free of charge, to any person obtaining a copy of
this rule set and associated documentation files (the "Rules")"""
GPL3 = """                    GNU GENERAL PUBLIC LICENSE
                       Version 3, 29 June 2007"""


def _block(repo: str, license_text: str, rules: str) -> str:
    lines = "\n".join(f" * {line}" if line else " * " for line in license_text.splitlines())
    return (
        "/*\n * YARA Rule Set\n"
        f" * Repository Name: {repo}\n"
        f" * Repository: https://example.com/{repo}\n"
        " * Retrieval Date: 2026-12-20\n"
        " * Git Commit: 0123456789abcdef0123456789abcdef01234567\n"
        " * Number of Rules: 1\n"
        " * Skipped: 0 (age), 0 (quality), 0 (score), 0 (importance)\n"
        " *\n * \n * LICENSE\n * \n"
        f"{lines}\n */\n\n{rules}\n"
    )


PACKAGE = (
    "/*\n * YARA-Forge YARA Rule Package\n */\n"
    'import "pe"\n\n'
    + _block("Permissive One", MIT, 'rule PERMISSIVE_One : FILE { meta: author = "Alice" strings: $a = "alpha-marker" condition: $a }')
    + "\n"
    + _block("Copyleft", GPL3, 'rule COPYLEFT_One { strings: $a = "beta-marker" condition: $a }')
    + "\n"
    + _block("Unlicensed", "NO LICENSE SET", 'rule UNLICENSED_One { strings: $a = "gamma-marker" condition: $a }')
    + "\n"
    + _block("Sigma Like", DRL, 'rule DRL_One { meta: author = "Bob" strings: $a = "delta-marker" condition: $a and pe.number_of_sections >= 0 or $a }')
)


def _make_package(tmp_path: Path, text: str = PACKAGE, package: str = "extended") -> tuple[Path, str]:
    zpath = tmp_path / "forge.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr(f"packages/{package}/yara-rules-{package}.yar", text)
    return zpath, hashlib.sha256(zpath.read_bytes()).hexdigest()


def _write_sources(tmp_path: Path, zpath: Path, **fields) -> Path:
    entry = {
        "type": "yara-forge",
        "name": "YARA Forge",
        "package": "extended",
        "asset_url": zpath.as_uri(),
        "allowed_licenses": ["Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "DRL-1.1", "MIT"],
        **fields,
    }
    sources = tmp_path / "sources.json"
    sources.write_text(json.dumps([entry]))
    return sources


@pytest.mark.parametrize(
    "text,expected",
    [
        (MIT, "MIT"),
        (APACHE, "Apache-2.0"),
        (BSD2, "BSD-2-Clause"),
        (BSD3, "BSD-3-Clause"),
        (DRL, "DRL-1.1"),
        (GPL3, "GPL-3.0"),
        ("NO LICENSE SET", "NONE"),
        ("", "NONE"),
        ("All rights reserved.", "UNKNOWN"),
    ],
)
def test_classify_license(text, expected):
    assert fetch_rules.classify_license(text) == expected


def test_split_forge_package():
    imports, blocks = fetch_rules.split_forge_package(PACKAGE)
    assert imports == ['import "pe"']
    assert [(b.repository, b.license, b.rule_count) for b in blocks] == [
        ("Permissive One", "MIT", 1),
        ("Copyleft", "GPL-3.0", 1),
        ("Unlicensed", "NONE", 1),
        ("Sigma Like", "DRL-1.1", 1),
    ]
    assert blocks[0].commit == "0123456789abcdef0123456789abcdef01234567"


def test_split_rejects_unrecognised_format():
    with pytest.raises(fetch_rules.FetchError, match="unrecognised"):
        fetch_rules.split_forge_package('rule X { condition: true }')


def test_forge_fetch_keeps_only_allowed_licenses(tmp_path):
    zpath, sha = _make_package(tmp_path)
    sources = _write_sources(tmp_path, zpath, release="20261220", asset_sha256=sha)
    rules = tmp_path / "rules"
    manifest = fetch_rules.fetch(sources, rules)

    entry = manifest["sources"][0]
    assert entry["categories"] == ["yara_forge_permissive_one", "yara_forge_sigma_like"]
    assert sorted(d.name for d in rules.iterdir() if d.is_dir()) == entry["categories"]
    assert [(e["repository"], e["license"]) for e in entry["excluded"]] == [("Copyleft", "GPL-3.0"), ("Unlicensed", "NONE")]
    assert entry["rule_count"] == 2
    assert entry["pinned"] is False  # no rules_sha256 yet

    kept = (rules / "yara_forge_sigma_like" / "rules.yar").read_text()
    assert kept.startswith('import "pe"\n')
    assert "Detection Rule License (DRL) 1.1" in kept  # license text stays with the rules
    assert "COPYLEFT_One" not in "".join(p.read_text() for p in rules.rglob("*.yar"))


def test_forge_pinned_fetch_and_tamper_detection(tmp_path):
    zpath, sha = _make_package(tmp_path)
    probe = fetch_rules.fetch(_write_sources(tmp_path, zpath, release="r1", asset_sha256=sha), tmp_path / "probe")
    digest = probe["sources"][0]["rules_sha256"]

    sources = _write_sources(tmp_path, zpath, release="r1", asset_sha256=sha, rules_sha256=digest)
    manifest = fetch_rules.fetch(sources, tmp_path / "rules", require_pinned=True)
    assert manifest["sources"][0]["pinned"] is True

    # A different package under the same pins is rejected before anything is written.
    _make_package(tmp_path, PACKAGE.replace("alpha-marker", "evil-marker"))
    with pytest.raises(fetch_rules.FetchError, match="package sha256"):
        fetch_rules.fetch(sources, tmp_path / "rules2", require_pinned=True)
    assert not (tmp_path / "rules2" / "MANIFEST.json").exists()


def test_forge_rules_digest_mismatch_fails(tmp_path):
    zpath, sha = _make_package(tmp_path)
    sources = _write_sources(tmp_path, zpath, release="r1", asset_sha256=sha, rules_sha256="0" * 64)
    with pytest.raises(fetch_rules.FetchError, match="rules_sha256"):
        fetch_rules.fetch(sources, tmp_path / "rules")
    assert not list((tmp_path / "rules").glob("yara_forge_*"))


def test_forge_require_pinned(tmp_path):
    zpath, sha = _make_package(tmp_path)
    sources = _write_sources(tmp_path, zpath, release="r1", asset_sha256=sha)
    with pytest.raises(fetch_rules.FetchError, match="not fully pinned"):
        fetch_rules.fetch(sources, tmp_path / "rules", require_pinned=True)


def test_forge_rejects_unknown_allowed_license(tmp_path):
    zpath, sha = _make_package(tmp_path)
    sources = _write_sources(tmp_path, zpath, release="r1", asset_sha256=sha, allowed_licenses=["WTFPL"])
    with pytest.raises(fetch_rules.FetchError, match="unrecognised ids"):
        fetch_rules.fetch(sources, tmp_path / "rules")


def test_refetch_removes_categories_from_previous_manifest(tmp_path):
    zpath, sha = _make_package(tmp_path)
    rules = tmp_path / "rules"
    fetch_rules.fetch(_write_sources(tmp_path, zpath, release="r1", asset_sha256=sha), rules)
    assert (rules / "yara_forge_sigma_like").is_dir()

    sources = _write_sources(tmp_path, zpath, release="r1", asset_sha256=sha, allowed_licenses=["MIT"])
    fetch_rules.fetch(sources, rules)
    assert not (rules / "yara_forge_sigma_like").exists()
    assert (rules / "yara_forge_permissive_one").is_dir()


def test_update_pins_records_release_and_digests(tmp_path, monkeypatch):
    zpath, sha = _make_package(tmp_path)
    monkeypatch.setattr(fetch_rules, "latest_forge_release", lambda package: ("20991231", sha))
    sources = _write_sources(tmp_path, zpath)
    fetch_rules.fetch(sources, tmp_path / "rules", update_pins=True)
    entry = json.loads(sources.read_text())[0]
    assert entry["release"] == "20991231"
    assert entry["asset_sha256"] == sha
    assert len(entry["rules_sha256"]) == 64
    fetch_rules.fetch(sources, tmp_path / "rules2", require_pinned=True)


def test_compile_check_rejects_broken_rules(tmp_path):
    pytest.importorskip("yara")
    broken = PACKAGE.replace("condition: $a }", "condition: $undefined }", 1)
    zpath, sha = _make_package(tmp_path, broken)
    with pytest.raises(fetch_rules.FetchError, match="do not compile"):
        fetch_rules.fetch(_write_sources(tmp_path, zpath, release="r1", asset_sha256=sha), tmp_path / "rules")
    assert not (tmp_path / "rules" / "MANIFEST.json").exists()
