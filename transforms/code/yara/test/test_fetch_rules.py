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
"""Hermetic tests for scripts/fetch_rules.py pinning, using a local git repo."""

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "fetch_rules.py"
spec = importlib.util.spec_from_file_location("fetch_rules", SCRIPT)
fetch_rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch_rules)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is required")

RULE_V1 = 'rule Test_One { strings: $a = "one" condition: $a }\n'
RULE_V2 = 'rule Test_One { strings: $a = "two" condition: $a }\n'


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        cwd=repo, check=True, capture_output=True,
    )
    return out.stdout.decode().strip()


def _commit_rule(repo: Path, content: str, path: str = "rules/test.yar") -> str:
    f = repo / path
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(content)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "update")
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def upstream(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-q")
    return repo


def _write_sources(tmp_path: Path, upstream: Path, **pins) -> Path:
    sources = tmp_path / "sources.json"
    entry = {"type": "yara", "name": "Test Source", "git_url": upstream.as_uri(), "license": "MIT", **pins}
    sources.write_text(json.dumps([entry]))
    return sources


def test_unpinned_fetch_records_resolved_commit(tmp_path, upstream):
    head = _commit_rule(upstream, RULE_V1)
    sources = _write_sources(tmp_path, upstream)
    manifest = fetch_rules.fetch(sources, tmp_path / "rules")
    entry = manifest["sources"][0]
    assert entry["commit"] == head
    assert entry["pinned"] is False
    assert entry["file_count"] == 1
    assert (tmp_path / "rules" / "test_source" / "rules" / "test.yar").read_text() == RULE_V1


def test_pinned_fetch_ignores_newer_upstream_commits(tmp_path, upstream):
    pinned = _commit_rule(upstream, RULE_V1)
    first = fetch_rules.fetch(_write_sources(tmp_path, upstream), tmp_path / "probe")
    digest = first["sources"][0]["rules_sha256"]
    _commit_rule(upstream, RULE_V2)  # upstream moves on

    sources = _write_sources(tmp_path, upstream, commit=pinned, rules_sha256=digest)
    manifest = fetch_rules.fetch(sources, tmp_path / "rules", require_pinned=True)
    entry = manifest["sources"][0]
    assert entry["commit"] == pinned
    assert entry["pinned"] is True
    assert (tmp_path / "rules" / "test_source" / "rules" / "test.yar").read_text() == RULE_V1


def test_digest_mismatch_fails_and_writes_no_manifest(tmp_path, upstream):
    pinned = _commit_rule(upstream, RULE_V1)
    sources = _write_sources(tmp_path, upstream, commit=pinned, rules_sha256="0" * 64)
    with pytest.raises(fetch_rules.FetchError, match="does not match the pin"):
        fetch_rules.fetch(sources, tmp_path / "rules", require_pinned=True)
    assert not (tmp_path / "rules" / "MANIFEST.json").exists()
    assert not (tmp_path / "rules" / "test_source").exists()


def test_require_pinned_rejects_unpinned_source(tmp_path, upstream):
    _commit_rule(upstream, RULE_V1)
    with pytest.raises(fetch_rules.FetchError, match="require-pinned"):
        fetch_rules.fetch(_write_sources(tmp_path, upstream), tmp_path / "rules", require_pinned=True)


def test_unknown_commit_fails(tmp_path, upstream):
    _commit_rule(upstream, RULE_V1)
    sources = _write_sources(tmp_path, upstream, commit="1" * 40, rules_sha256="0" * 64)
    with pytest.raises(fetch_rules.FetchError):
        fetch_rules.fetch(sources, tmp_path / "rules")


def test_short_commit_is_rejected(tmp_path, upstream):
    head = _commit_rule(upstream, RULE_V1)
    sources = _write_sources(tmp_path, upstream, commit=head[:7], rules_sha256="0" * 64)
    with pytest.raises(fetch_rules.FetchError, match="40-character"):
        fetch_rules.fetch(sources, tmp_path / "rules")


def test_update_pins_rewrites_sources(tmp_path, upstream):
    _commit_rule(upstream, RULE_V1)
    head = _commit_rule(upstream, RULE_V2)
    sources = _write_sources(tmp_path, upstream, commit="1" * 40, rules_sha256="0" * 64)
    fetch_rules.fetch(sources, tmp_path / "rules", update_pins=True)
    entry = json.loads(sources.read_text())[0]
    assert entry["commit"] == head
    # the new pins must then satisfy a strict fetch
    manifest = fetch_rules.fetch(sources, tmp_path / "rules2", require_pinned=True)
    assert manifest["sources"][0]["rules_sha256"] == entry["rules_sha256"]


def test_rules_digest_changes_on_rename_and_content():
    base = fetch_rules.rules_digest({"a.yar": "1" * 64})
    assert base == fetch_rules.rules_digest({"a.yar": "1" * 64})
    assert base != fetch_rules.rules_digest({"b.yar": "1" * 64})
    assert base != fetch_rules.rules_digest({"a.yar": "2" * 64})
