# YARA Transform

The YARA Transform scans a bytes (or string) column using [YARA](https://virustotal.github.io/yara/) rules and annotates each row with match metadata. It is the natural downstream of `folder2parquet`: ingest arbitrary files into a parquet with a `binary_contents` column, then run YARA over those bytes to flag rows that match known indicators of malicious or unwanted software.

YARA is a pattern-matching engine, not an antivirus. It can only find what its rules describe, so its coverage is only as broad and as current as the rule sets you give it. Read [What a match does and does not mean](#what-a-match-does-and-does-not-mean) before relying on the output.

Please see the set of
[transform project conventions](../../README.md#transform-project-conventions)
for details on general project conventions, transform configuration,
testing and IDE set up. The following runtimes are available:

* [python](./dpk_yara/transform.py) — base Python implementation
* [ray](./dpk_yara/ray/runtime.py) — the base transform running under Ray

## Contributors

- Dhilung Kirat (dkirat@us.ibm.com)
- Shalisha Witherspoon (shalisha.witherspoon@ibm.com)

## Summary

For each row, the transform scans the value of `yara_input_column` (default `binary_contents`) against every rule in every source subdirectory of the configured rules directory, and appends four columns:

| Column | Type | Meaning |
|---|---|---|
| `yara_matched` | bool | Any rule matched |
| `yara_rules` | list<string> | Matched rule names |
| `yara_tags` | list<string> | Union of tags across matches |
| `yara_categories` | list<string> | Source subdirectories that contributed a match |

The transform accepts either binary or string columns. Strings are encoded UTF-8 (with `errors="replace"`). Nulls and empty values are not scanned and are reported as `yara_matched = false`.

## What a match does and does not mean

**A match** (`yara_matched = true`) means the row contains a pattern that one of the bundled rules describes. That might be malware, but the rules also cover other things, such as code-signing certificates known to have signed malware and cryptocurrency miners. Check `yara_rules` and `yara_categories` to see why a row was flagged.

**No match** (`yara_matched = false`) only means that none of the bundled rules matched. It is not a guarantee that the row is safe:

* **Known threats only.** YARA rules are signatures written after a threat has been analyzed. New, unknown (zero-day) or deliberately obfuscated malware is not detected unless a rule already describes it.
* **Coverage depends on rule freshness.** The default rule sources are not actively updated (see [Rule sources](#rule-sources)), so threats that appeared after their last update are not covered.
* **Unscanned rows look clean.** Null or empty values are never scanned, but are still reported as `yara_matched = false`.
* **A failed ruleset is skipped silently.** Each source is compiled as one ruleset. If any file in a source fails to compile, that whole source is skipped and an error is logged, but the job keeps running unless `yara_fail_on_compile_error` is `true`. Check the logs for `YARA compile error` and `No YARA rules compiled`.

* **Files that fail to process are skipped, not flagged.** If the transform raises an error on a file (for example, `yara_input_column` is missing from it), the DPK runtime logs a warning, adds 1 to `transform execution exception` in `metadata.json`, and writes **no output for that file**. The job still completes, so that file's rows silently disappear from later steps. Check `transform execution exception` in `metadata.json` and compare the input and output file counts after every run.

Treat this transform as one layer of defense, not proof that data is free of malware. It is meant to be combined with other scanners, such as the [malware (ClamAV) transform](../malware/README.md).

## Rules

Rules are organized as `<rules_dir>/<source_name>/<preserved/subpaths>/*.yar`. Each top-level subdirectory is compiled as an independent ruleset so `yara_categories` can attribute matches back to their upstream source.

### Rule sources

Rule sources are declared in [`assets/sources.json`](./assets/sources.json). Each entry:

```json
{
  "type": "yara",
  "name": "ReversingLabs YARA Rules",
  "git_url": "https://github.com/reversinglabs/reversinglabs-yara-rules.git",
  "license": "MIT",
  "commit": "e0a0be54aa1e11ccfd6854e4f19e9476f328fd84",
  "rules_sha256": "e521bfa9fb720555d1fdcbf56c413c85b969b762f7e6d05b3d3664ee3d1edf2a"
}
```

To add a new source, add an entry without `commit` and `rules_sha256`, run `python scripts/fetch_rules.py --update-pins` to fill them in, review the fetched rules, and rebuild the image. See [Pinning and verification](#pinning-and-verification).

#### Current default sources

Snapshot taken in December 2026. Counts are approximate and change whenever the rules are re-fetched.

| Source | Approx. rules | What the rules cover | Upstream status |
|---|---|---|---|
| ReversingLabs YARA Rules | ~1,240 | Mostly a code-signing certificate blocklist (~930 rules), plus ransomware (~250), backdoors, trojans, infostealers, viruses, and single rules for a rootkit, an exploit, a downloader and a potentially unwanted application (PUA) | Not archived, but last updated November 2025 |
| Trellix ATR YARA Rules | ~170 | Ransomware, tooling from APT (state-sponsored) campaigns, common malware families, credential stealers and cryptocurrency miners | **Archived (read-only)** by its owner. The last change was in March 2025, and most rules date from 2022 or earlier |

Neither source is actively maintained, so neither covers threats that appeared after its last update. Pick and maintain rule sources that suit your risk tolerance.

### Bootstrapping rules

Rules are **not committed** — they are fetched at build time. Docker images bake them into `/app/rules` via `scripts/fetch_rules.py`. For local development:

```bash
python scripts/fetch_rules.py
# or:
make fetch-rules
```

`make venv` runs this automatically.

#### Pinning and verification

Each source in `sources.json` pins two values:

| Field | Meaning |
|---|---|
| `commit` | The full 40-character git commit to fetch |
| `rules_sha256` | A sha256 over the fetched rule files. It hashes the lines `<file sha256>  <relative path>`, sorted by path, so any added, removed, renamed or changed rule file changes it. |

`fetch_rules.py` checks out exactly the pinned commit and fails if the rule content does not match `rules_sha256`. A new commit or a tampered upstream repository therefore cannot change the rules in an image without a reviewed change to `sources.json`. The Docker images run it with `--require-pinned`, so the build also fails if any source has no pin. A source without pins is still accepted outside the image build (for example when trying out a new source), but it is fetched from the tip of its default branch with a warning.

`<rules_dir>/MANIFEST.json` records, for every source, the commit that was fetched, whether it was pinned, its `rules_sha256`, and the sha256 of every rule file.

To move to newer upstream rules:

```bash
python scripts/fetch_rules.py --update-pins   # re-pin each source to its current upstream tip
git diff assets/sources.json                   # review the new pins
diff -r <old rules dir> rules/                 # review the rule changes themselves
```

Commit the updated `sources.json` only after reviewing the rule changes, then rebuild the image. Nothing updates the rules automatically. Whoever builds and publishes the image decides when to re-pin.

### Rules directory resolution

The transform resolves `yara_rules_dir` in this order:

1. `--yara_rules_dir` CLI arg / `yara_rules_dir` config key
2. `$DPK_YARA_RULES_DIR`
3. `/app/rules` (baked into the Docker image)
4. `<package_dir>/../rules` (populated by `fetch_rules.py` in source tree)

## Configuration and Command Line Options

| Key | Default | Description |
|---|---|---|
| `yara_input_column` | `binary_contents` | Column to scan (bytes or string) |
| `yara_rules_dir` | auto-resolve | Root of rule source subdirectories |
| `yara_category` | `None` | Restrict scanning to one source subdirectory |
| `yara_matched_column` | `yara_matched` | Output bool column |
| `yara_rules_column` | `yara_rules` | Output list<string> of matched rule names |
| `yara_tags_column` | `yara_tags` | Output list<string> of tags |
| `yara_categories_column` | `yara_categories` | Output list<string> of source categories |
| `yara_fail_on_compile_error` | `false` | Raise on rule compile failure instead of logging |

## Metadata Fields

The transform writes a `metadata.json` to the output folder. Its `job_output_stats` block contains these statistics, summed across all input files:

* `total_docs` — rows scanned (including null or empty rows, which are never matched).
* `docs_clean` — rows with no rule match. As described [above](#what-a-match-does-and-does-not-mean), this means "nothing detected", not "verified safe".
* `docs_infected` — rows that matched at least one rule. This includes certificate-blocklist and miner rules, not only malware.
* `total_rule_hits` — total rule matches across all rows. One row can match several rules.
* `unique_rules_matched` — number of distinct rule names matched. This is computed per input table and then added up across files, so the same rule matched in two files is counted twice.
* `docs_infected_by_<source>` — rows matched by each rule source, for example `docs_infected_by_reversinglabs_yara_rules`.
* `rule_<rule name>` — match counts for the **10 most frequent rules in each input table**, added up across files. Rules that are rare in every file can be missing. For a complete per-rule count, count the values in the `yara_rules` column.
* `pct_docs_infected` / `pct_docs_clean` — computed once from the totals above and rounded to 2 decimal places. Very low match rates can show as `0.0`, so use `docs_infected` for exact numbers.

> **`metadata.json` describes one run only.** The data-access layer always writes `{output_folder}/metadata.json`. If you process a dataset over several runs into the same output folder (for example with `--data_checkpointing True`, where a re-run skips files that already have output), each run overwrites the previous `metadata.json`. The last file then only describes the files that run processed. The per-row columns in the output parquet files are not affected, so recompute dataset-wide statistics from them.

## Pipeline example

```
folder2parquet  →  yara  →  filter (keep rows where yara_matched = false)
```

`folder2parquet` produces `binary_contents`, `file_name`, `document_uuid`. `yara` annotates it. The [filter transform](../../universal/filter/README.md) can then keep only the rows with no match (criterion `yara_matched = false`), or keep only matched rows for review (criterion `yara_matched = true`).

## Running

### Locally

```bash
make venv               # creates venv, installs deps, fetches rules
source venv/bin/activate
python -m dpk_yara.local_python
```

### Tests

```bash
make test
```

Tests use `test-rules/eicar/eicar.yar` (committed) so they run hermetically without network access.

### Docker

```bash
make image
```

Produces the Python and Ray images, with the rules fetched at build time baked in under `/app/rules` and `DPK_YARA_RULES_DIR` pre-set. The committed EICAR test rule is **not** part of `/app/rules`, so it is not used in production scans. The Ray image also copies `test-rules/` for its in-image tests, but the transform never loads it by default.

## Credits

Bundled rule sources (fetched at build time from `assets/sources.json`):

| Source | License | URL |
|---|---|---|
| ReversingLabs YARA Rules | MIT | https://github.com/reversinglabs/reversinglabs-yara-rules |
| Trellix ATR YARA Rules | Apache-2.0 | https://github.com/advanced-threat-research/Yara-Rules |
