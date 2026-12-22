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
"""Rule compilation: one combined ruleset, categories from namespaces, fallback."""

from pathlib import Path

import pyarrow as pa
import pytest
from dpk_yara.transform import YaraTransform


def _rule(name: str, marker: str, author: str | None = None) -> str:
    meta = f'meta: author = "{author}" ' if author else ""
    return f'rule {name} {{ {meta}strings: $a = "{marker}" condition: $a }}\n'


@pytest.fixture
def rules_dir(tmp_path: Path) -> Path:
    for category, content in {
        "alpha": _rule("Shared_Name", "alpha-marker", "Alice"),
        "beta": _rule("Shared_Name", "beta-marker"),  # same rule name, other category
        "gamma": _rule("Gamma_Rule", "gamma-marker", "Carol"),
    }.items():
        (tmp_path / category).mkdir()
        (tmp_path / category / "rules.yar").write_text(content)
    return tmp_path


def _scan(transform: YaraTransform, *docs: bytes) -> dict:
    table = pa.table({"binary_contents": pa.array(list(docs), type=pa.binary())})
    out, _ = transform.transform(table)
    return out[0].to_pydict()


def test_combined_ruleset_reports_categories_and_authors(rules_dir):
    t = YaraTransform({"yara_rules_dir": str(rules_dir)})
    assert len(t._compiled) == 1
    out = _scan(t, b"alpha-marker beta-marker", b"gamma-marker", b"nothing")
    assert out["yara_categories"] == [["alpha", "beta"], ["gamma"], []]
    assert sorted(zip(out["yara_rules"][0], out["yara_authors"][0])) == [("Shared_Name", ""), ("Shared_Name", "Alice")]
    assert out["yara_authors"][1] == ["Carol"]
    assert out["yara_matched"] == [True, True, False]


def test_broken_category_falls_back_to_per_category(rules_dir):
    (rules_dir / "beta" / "rules.yar").write_text("rule Broken { condition: $missing }\n")
    t = YaraTransform({"yara_rules_dir": str(rules_dir)})
    assert len(t._compiled) == 2  # alpha and gamma; beta skipped
    out = _scan(t, b"alpha-marker gamma-marker")
    assert out["yara_categories"] == [["alpha", "gamma"]]


def test_broken_category_fails_when_requested(rules_dir):
    (rules_dir / "beta" / "rules.yar").write_text("rule Broken { condition: $missing }\n")
    with pytest.raises(RuntimeError, match="compile error"):
        YaraTransform({"yara_rules_dir": str(rules_dir), "yara_fail_on_compile_error": True})


def test_category_restriction(rules_dir):
    t = YaraTransform({"yara_rules_dir": str(rules_dir), "yara_category": "gamma"})
    out = _scan(t, b"alpha-marker gamma-marker")
    assert out["yara_categories"] == [["gamma"]]


def test_not_scanned_rows_are_counted(rules_dir):
    t = YaraTransform({"yara_rules_dir": str(rules_dir)})
    table = pa.table({"binary_contents": pa.array([b"alpha-marker", b"", None], type=pa.binary())})
    _, metadata = t.transform(table)
    assert metadata["docs_infected"] == 1
    assert metadata["docs_not_scanned"] == 2
    assert metadata["docs_clean"] == 2  # unscanned rows are still reported as clean


def test_summary_stats_record_rule_provenance(tmp_path):
    from dpk_yara.transform import add_summary_stats

    (tmp_path / "MANIFEST.json").write_text(
        '{"fetched_at": "2026-12-21T20:32:22+00:00", "sources": [{"name": "YARA Forge", "type": "yara-forge",'
        ' "package": "extended", "release": "20261220", "pinned": true, "rules_sha256": "030d", "rule_count": 8450,'
        ' "files": {"x": "y"}, "included": []}]}'
    )
    stats = {"total_docs": 4, "docs_clean": 3, "docs_infected": 1}
    add_summary_stats(stats, {"yara_rules_dir": str(tmp_path)})
    assert stats["pct_docs_infected"] == 25.0
    assert stats["yara_rules"] == {
        "rules_dir": str(tmp_path),
        "fetched_at": "2026-12-21T20:32:22+00:00",
        "sources": [
            {"name": "YARA Forge", "type": "yara-forge", "package": "extended", "release": "20261220",
             "pinned": True, "rules_sha256": "030d", "rule_count": 8450},
        ],
    }
    stats = {}
    add_summary_stats(stats, {"yara_rules_dir": str(tmp_path / "none"), "yara_category": "eicar"})
    assert stats["yara_rules"] == {"rules_dir": str(tmp_path / "none"), "category": "eicar", "manifest": "not found"}
