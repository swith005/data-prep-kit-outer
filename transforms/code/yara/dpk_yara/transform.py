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
# YARA compile and scan logic adapted from OmniScan
# (https://github.ibm.com/AI-Code-Security/omniscan) by Dhilung Kirat,
# IBM Research. Used under Apache-2.0 with attribution.

import json
import os
from argparse import ArgumentParser, Namespace
from pathlib import Path
from typing import Any, Optional

import pyarrow as pa
from data_processing.transform import AbstractTableTransform, TransformConfiguration
from data_processing.utils import CLIArgumentProvider, get_dpk_logger
from data_processing.utils.transform_utils import TransformUtils


logger = get_dpk_logger()

shortname = "yara"
cli_prefix = f"{shortname}_"

INPUT_COLUMN_KEY = "yara_input_column"
RULES_DIR_KEY = "yara_rules_dir"
CATEGORY_KEY = "yara_category"
MATCHED_COLUMN_KEY = "yara_matched_column"
RULES_COLUMN_KEY = "yara_rules_column"
TAGS_COLUMN_KEY = "yara_tags_column"
CATEGORIES_COLUMN_KEY = "yara_categories_column"
AUTHORS_COLUMN_KEY = "yara_authors_column"
FAIL_ON_COMPILE_KEY = "yara_fail_on_compile_error"

DEFAULT_INPUT_COLUMN = "binary_contents"
DEFAULT_MATCHED_COLUMN = "yara_matched"
DEFAULT_RULES_COLUMN = "yara_rules"
DEFAULT_TAGS_COLUMN = "yara_tags"
DEFAULT_CATEGORIES_COLUMN = "yara_categories"
DEFAULT_AUTHORS_COLUMN = "yara_authors"
DEFAULT_FAIL_ON_COMPILE = False


def _is_hidden(rel: Path) -> bool:
    return any(part.startswith(".") for part in rel.parts)


def resolve_rules_dir(explicit: Optional[str]) -> Path:
    """Resolve rules directory in order: CLI arg, env var, baked image path, source-tree default."""
    if explicit:
        return Path(explicit)
    env = os.environ.get("DPK_YARA_RULES_DIR")
    if env:
        return Path(env)
    baked = Path("/app/rules")
    if baked.exists():
        return baked
    return Path(__file__).resolve().parent.parent / "rules"


def rules_provenance(rules_dir: Path, category: Optional[str] = None) -> dict[str, Any]:
    """Describe the rules in use, from the MANIFEST.json that fetch_rules.py writes."""
    info: dict[str, Any] = {"rules_dir": str(rules_dir)}
    if category:
        info["category"] = category
    manifest = rules_dir / "MANIFEST.json"
    try:
        data = json.loads(manifest.read_text())
    except (OSError, ValueError):
        info["manifest"] = "not found"
        return info
    info["fetched_at"] = data.get("fetched_at")
    keys = ("name", "type", "package", "release", "commit", "pinned", "rules_sha256", "rule_count", "file_count")
    info["sources"] = [{k: e[k] for k in keys if k in e} for e in data.get("sources", [])]
    return info


def add_summary_stats(stats: dict[str, Any], params: dict[str, Any]) -> None:
    """Add job-level statistics once, after the per-file statistics are summed.

    Strings cannot go into the per-file statistics (the runtime adds those up),
    so the rule provenance is added here.
    """
    total = stats.get("total_docs", 0)
    if total > 0:
        stats["pct_docs_infected"] = round(100.0 * stats.get("docs_infected", 0) / total, 2)
        stats["pct_docs_clean"] = round(100.0 * stats.get("docs_clean", 0) / total, 2)
    stats["yara_rules"] = rules_provenance(resolve_rules_dir(params.get(RULES_DIR_KEY)), params.get(CATEGORY_KEY))


class YaraTransform(AbstractTableTransform):
    """Scan a bytes/string column with YARA rules and annotate matches."""

    def __init__(self, config: dict[str, Any]):
        super().__init__(config)
        import yara  # noqa: F401  (surface ImportError early)

        self.input_column = config.get(INPUT_COLUMN_KEY, DEFAULT_INPUT_COLUMN)
        self.rules_dir = resolve_rules_dir(config.get(RULES_DIR_KEY))
        self.category = config.get(CATEGORY_KEY)
        self.matched_column = config.get(MATCHED_COLUMN_KEY, DEFAULT_MATCHED_COLUMN)
        self.rules_column = config.get(RULES_COLUMN_KEY, DEFAULT_RULES_COLUMN)
        self.tags_column = config.get(TAGS_COLUMN_KEY, DEFAULT_TAGS_COLUMN)
        self.categories_column = config.get(CATEGORIES_COLUMN_KEY, DEFAULT_CATEGORIES_COLUMN)
        self.authors_column = config.get(AUTHORS_COLUMN_KEY, DEFAULT_AUTHORS_COLUMN)
        self.fail_on_compile = bool(config.get(FAIL_ON_COMPILE_KEY, DEFAULT_FAIL_ON_COMPILE))

        self._compiled = self._compile_rules()
        if not self._compiled:
            msg = f"No YARA rules compiled from {self.rules_dir}"
            if self.fail_on_compile:
                raise RuntimeError(msg)
            logger.warning(msg)

    def _compile_rules(self) -> list:
        """Compile the rules under rules_dir into as few YARA rulesets as possible.

        Each top-level subdirectory is one category. Every rule file gets its
        own namespace "<category>/<n>", so rule names may repeat across files
        and the category of a match is recovered from its namespace.

        All categories are first compiled together into a single ruleset,
        which scans each document once instead of once per category. If that
        fails, each category is compiled on its own so that one broken source
        does not disable the others (unless yara_fail_on_compile_error is set).

        Adapted from OmniScan's YaraScanner.prepare().
        """
        import yara

        if not self.rules_dir.exists():
            logger.warning(f"YARA rules directory not found: {self.rules_dir}")
            return []

        source_dirs = (
            [self.rules_dir / self.category]
            if self.category
            else sorted(d for d in self.rules_dir.iterdir() if d.is_dir() and not d.name.startswith("."))
        )

        by_category: dict[str, dict[str, str]] = {}
        for source_dir in source_dirs:
            if not source_dir.exists():
                logger.warning(f"Rule directory not found: {source_dir}")
                continue
            rule_files = sorted(
                f
                for f in source_dir.rglob("*.yar*")
                if f.is_file() and not _is_hidden(f.relative_to(source_dir))
            )
            if rule_files:
                by_category[source_dir.name] = {
                    f"{source_dir.name}/{i}": str(f) for i, f in enumerate(rule_files)
                }
        if not by_category:
            return []

        all_files = {ns: path for files in by_category.values() for ns, path in files.items()}
        logger.info(f"Compiling {len(all_files)} YARA rule files from {len(by_category)} categories")
        try:
            return [yara.compile(filepaths=all_files)]
        except yara.Error as e:
            msg = f"YARA compile error: {e}"
            if self.fail_on_compile:
                raise RuntimeError(msg) from e
            logger.error(f"{msg}; compiling each category separately")

        compiled = []
        for category, files in by_category.items():
            try:
                compiled.append(yara.compile(filepaths=files))
            except yara.Error as e:
                logger.error(f"YARA compile error in {category}, skipping it: {e}")
        return compiled

    @staticmethod
    def _to_bytes(value: Any) -> bytes:
        if value is None:
            return b""
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        return str(value).encode("utf-8", errors="replace")

    def transform(self, table: pa.Table, file_name: str = None) -> tuple[list[pa.Table], dict[str, Any]]:
        if self.input_column not in table.column_names:
            raise ValueError(
                f"Input column '{self.input_column}' not found in table. "
                f"Available: {table.column_names}"
            )

        values = table[self.input_column].to_pylist()
        matched, rules_out, tags_out, cats_out, authors_out = [], [], [], [], []
        not_scanned = 0

        for value in values:
            data = self._to_bytes(value)
            hit_rules: list[str] = []
            hit_tags: set = set()
            hit_cats: list[str] = []
            hit_authors: list[str] = []
            if not data:
                not_scanned += 1
            else:
                for compiled in self._compiled:
                    for m in compiled.match(data=data):
                        hit_rules.append(m.rule)
                        hit_tags.update(m.tags)
                        hit_cats.append(m.namespace.split("/", 1)[0])
                        # Some rule licenses (e.g. DRL 1.1) require the author
                        # to be kept with match output.
                        hit_authors.append(str(m.meta.get("author", "")))
            matched.append(bool(hit_rules))
            rules_out.append(hit_rules)
            authors_out.append(hit_authors)
            tags_out.append(sorted(hit_tags))
            cats_out.append(sorted(set(hit_cats)))

        table = TransformUtils.add_column(
            table, self.matched_column, pa.array(matched, type=pa.bool_())
        )
        table = TransformUtils.add_column(
            table, self.rules_column, pa.array(rules_out, type=pa.list_(pa.string()))
        )
        table = TransformUtils.add_column(
            table, self.tags_column, pa.array(tags_out, type=pa.list_(pa.string()))
        )
        table = TransformUtils.add_column(
            table, self.categories_column, pa.array(cats_out, type=pa.list_(pa.string()))
        )
        table = TransformUtils.add_column(
            table, self.authors_column, pa.array(authors_out, type=pa.list_(pa.string()))
        )

        from collections import Counter

        nrows = table.num_rows
        infected = sum(matched)
        total_rule_hits = sum(len(r) for r in rules_out)
        unique_rules = set(r for row in rules_out for r in row)

        metadata = {
            "total_docs": nrows,
            "docs_clean": nrows - infected,
            "docs_infected": infected,
            "docs_not_scanned": not_scanned,
            "total_rule_hits": total_rule_hits,
            "unique_rules_matched": len(unique_rules),
        }

        for cat in sorted(set(c for row in cats_out for c in row)):
            metadata[f"docs_infected_by_{cat}"] = sum(1 for row in cats_out if cat in row)

        rule_counts = Counter(r for row in rules_out for r in row)
        for rule, count in rule_counts.most_common(10):
            metadata[f"rule_{rule}"] = count

        logger.debug(f"YARA: {infected}/{nrows} docs matched, {total_rule_hits} total rule hits")
        return [table], metadata


class YaraTransformConfiguration(TransformConfiguration):
    """CLI + configuration binding for YaraTransform."""

    def __init__(self):
        super().__init__(name=shortname, transform_class=YaraTransform)

    def add_input_params(self, parser: ArgumentParser) -> None:
        parser.add_argument(
            f"--{INPUT_COLUMN_KEY}",
            type=str,
            default=DEFAULT_INPUT_COLUMN,
            help="name of the column to scan (bytes or string)",
        )
        parser.add_argument(
            f"--{RULES_DIR_KEY}",
            type=str,
            default=None,
            help="root directory containing per-source subdirs of .yar/.yara files "
                 "(defaults to $DPK_YARA_RULES_DIR, then /app/rules, then <pkg>/../rules)",
        )
        parser.add_argument(
            f"--{CATEGORY_KEY}",
            type=str,
            default=None,
            help="restrict scanning to a single source subdirectory by name",
        )
        parser.add_argument(
            f"--{MATCHED_COLUMN_KEY}",
            type=str,
            default=DEFAULT_MATCHED_COLUMN,
            help="output bool column name",
        )
        parser.add_argument(
            f"--{RULES_COLUMN_KEY}",
            type=str,
            default=DEFAULT_RULES_COLUMN,
            help="output list<string> column name for matched rule names",
        )
        parser.add_argument(
            f"--{TAGS_COLUMN_KEY}",
            type=str,
            default=DEFAULT_TAGS_COLUMN,
            help="output list<string> column name for matched rule tags",
        )
        parser.add_argument(
            f"--{CATEGORIES_COLUMN_KEY}",
            type=str,
            default=DEFAULT_CATEGORIES_COLUMN,
            help="output list<string> column name for source categories that matched",
        )
        parser.add_argument(
            f"--{AUTHORS_COLUMN_KEY}",
            type=str,
            default=DEFAULT_AUTHORS_COLUMN,
            help="output list<string> column name for the author of each matched rule "
                 "(parallel to the rules column; empty string when a rule has no author)",
        )
        parser.add_argument(
            f"--{FAIL_ON_COMPILE_KEY}",
            type=lambda v: str(v).lower() in ("true", "1", "yes", "on"),
            default=DEFAULT_FAIL_ON_COMPILE,
            help="raise on rule compile error instead of logging and continuing",
        )

    def apply_input_params(self, args: Namespace) -> bool:
        captured = CLIArgumentProvider.capture_parameters(args, cli_prefix, True)
        self.params = self.params | captured
        logger.info(f"yara parameters are : {self.params}")
        return True
