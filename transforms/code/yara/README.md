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

For each row, the transform scans the value of `yara_input_column` (default `binary_contents`) against every rule in every category (top-level subdirectory) of the configured rules directory, and appends five columns:

| Column | Type | Meaning |
|---|---|---|
| `yara_matched` | bool | Any rule matched |
| `yara_rules` | list<string> | Matched rule names |
| `yara_tags` | list<string> | Union of tags across matches |
| `yara_categories` | list<string> | Categories (rules subdirectories) that contributed a match |
| `yara_authors` | list<string> | Author of each matched rule, in the same order as `yara_rules` (empty string if the rule has no author). Required for attribution, see [Rule licenses and attribution](#rule-licenses-and-attribution) |

The transform accepts either binary or string columns. Strings are encoded UTF-8 (with `errors="replace"`). Nulls and empty values are not scanned and are reported as `yara_matched = false`.

## What a match does and does not mean

**A match** (`yara_matched = true`) means the row contains a pattern that one of the bundled rules describes. That might be malware, but the rules also cover other things, such as code-signing certificates known to have signed malware, hacking tools, cryptocurrency miners and some suspicious-but-legitimate patterns. Some matches will be false positives. Check `yara_rules` and `yara_categories` to see why a row was flagged.

**No match** (`yara_matched = false`) only means that none of the bundled rules matched. It is not a guarantee that the row is safe:

* **Known threats only.** YARA rules are signatures written after a threat has been analyzed. New, unknown (zero-day) or deliberately obfuscated malware is not detected unless a rule already describes it.
* **Coverage depends on rule freshness.** The rules are pinned to one YARA Forge release (see [Pinning and verification](#pinning-and-verification)), so threats that appeared after that release are not covered until the rules are re-pinned and the image rebuilt.
* **Only permissively licensed rules are included.** Repositories with no license or a copyleft license are left out (see [Rule sources](#rule-sources)), including some large ones, so coverage is narrower than the full YARA Forge package.
* **Unscanned rows look clean.** Null or empty values are never scanned, but are still reported as `yara_matched = false`.
* **A category that fails to compile is skipped.** All categories are compiled together. If that fails, the transform logs a `YARA compile error`, compiles each category separately, and skips any category that still fails, logging another error. The job keeps running unless `yara_fail_on_compile_error` is `true`. Check the logs for `YARA compile error` and `No YARA rules compiled`. The pinned rules are compile-checked when they are fetched, so this mainly affects custom rules directories.

* **Files that fail to process are skipped, not flagged, but they are named.** If the transform raises an error on a file (for example, `yara_input_column` is missing from it), the DPK runtime logs a warning, adds 1 to `transform execution exception` in `metadata.json`, and writes **no output for that file**. The job still completes, so that file's rows are missing from later steps. Each such file is listed under `failed_files` in `metadata.json`, with the stage that failed (`read`, `transform`, `flush` or `write`) and the error, and the list is also logged as a warning at the end of the job. Check `failed_files` after every run. A re-run with `--data_checkpointing True` processes only files that have no output yet, so it retries exactly these files.

Treat this transform as one layer of defense, not proof that data is free of malware. It is meant to be combined with other scanners, such as the [malware (ClamAV) transform](../malware/README.md).

## Rules

Rules are organized as `<rules_dir>/<category>/<preserved/subpaths>/*.yar`. Each top-level subdirectory is one category, and `yara_categories` reports which categories a row matched. All categories are compiled into a single YARA ruleset, so each row is scanned once. Every rule file gets its own namespace, so rule names may repeat across files.

### Rule sources

Rule sources are declared in [`assets/sources.json`](./assets/sources.json). The default is a single [YARA Forge](https://github.com/YARAHQ/yara-forge) source:

```json
{
  "type": "yara-forge",
  "name": "YARA Forge",
  "url": "https://github.com/YARAHQ/yara-forge",
  "package": "extended",
  "allowed_licenses": ["Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "DRL-1.1", "MIT"],
  "release": "20261220",
  "asset_sha256": "da53c3fc8441e2a0b265290f868141df70aaa937053c3f3afa2b6a065a5267e7",
  "rules_sha256": "030da0c8387ad2fa20bd2a035f05a4250673d9ebf753d3aef40feae98a98d1b7"
}
```

YARA Forge collects rules from many public YARA repositories, checks and de-duplicates them, and publishes them weekly as `core`, `extended` and `full` packages. `extended` (the default here) includes more rules than `core`, accepting somewhat lower-scoring ones. `full` includes everything and is more prone to false positives.

Each upstream repository in a package keeps its own license. `fetch_rules.py` reads the license text in the package and keeps only repositories whose license is in `allowed_licenses`. Repositories with no license, a copyleft license (GPL) or a license it does not recognise are always excluded. Recognised ids are `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `DRL-1.1`, `GPL-2.0`, `GPL-3.0` and `MIT`. Each kept repository is written to its own category, named `yara_forge_<repository>` (for example `yara_forge_signature_base`), and its license text is kept at the top of its rule file.

A git repository of `.yar`/`.yara` files can also be used as a source, written to one category named after the source:

```json
{
  "type": "yara",
  "name": "My Rules",
  "git_url": "https://github.com/example/my-yara-rules.git",
  "license": "MIT",
  "commit": "<40-character commit id>",
  "rules_sha256": "<sha256>"
}
```

To add a new source, add an entry without its pins, run `python scripts/fetch_rules.py --update-pins` to fill them in, review the fetched rules, and rebuild the image. See [Pinning and verification](#pinning-and-verification). Check the license of any source you add, since the rules are redistributed inside the Docker images.

#### Current default rules

YARA Forge release `20261220`, `extended` package. Of its 39 repositories (10,867 rules), 18 repositories (8,450 rules) have an allowed license and are kept:

| Category | License | Rules | Upstream |
|---|---|---|---|
| `yara_forge_signature_base` | DRL-1.1 | 4,328 | https://github.com/Neo23x0/signature-base |
| `yara_forge_ditekshen` | BSD-2-Clause | 1,321 | https://github.com/ditekshen/detection |
| `yara_forge_reversinglabs` | MIT | 1,238 | https://github.com/reversinglabs/reversinglabs-yara-rules |
| `yara_forge_sekoia` | DRL-1.1 | 727 | https://github.com/SEKOIA-IO/Community |
| `yara_forge_volexity` | BSD-2-Clause | 156 | https://github.com/volexity/threat-intel |
| `yara_forge_fireeye_rt` | BSD-2-Clause | 155 | https://github.com/mandiant/red_team_tool_countermeasures |
| `yara_forge_eset` | BSD-2-Clause | 126 | https://github.com/eset/malware-ioc |
| `yara_forge_trellix_arc` | Apache-2.0 | 118 | https://github.com/advanced-threat-research/Yara-Rules |
| `yara_forge_gcti` | Apache-2.0 | 89 | https://github.com/chronicle/GCTI |
| `yara_forge_binaryalert` | Apache-2.0 | 77 | https://github.com/airbnb/binaryalert |
| `yara_forge_jpcertcc` | BSD-2-Clause | 29 | https://github.com/JPCERTCC/MalConfScan |
| `yara_forge_withsecurelabs` | BSD-2-Clause | 25 | https://github.com/WithSecureLabs/iocs |
| `yara_forge_loldrivers` | Apache-2.0 | 21 | https://github.com/magicsword-io/LOLDrivers |
| `yara_forge_elceef` | MIT | 18 | https://github.com/elceef/yara-rulz |
| `yara_forge_cod3nym` | DRL-1.1 | 8 | https://github.com/cod3nym/detection-rules |
| `yara_forge_telekom_security` | MIT | 6 | https://github.com/telekom-security/malware_analysis |
| `yara_forge_dr4k0nia` | DRL-1.1 | 5 | https://github.com/dr4k0nia/yara-rules |
| `yara_forge_synacktiv` | DRL-1.1 | 3 | https://github.com/synacktiv/synacktiv-rules |

The 21 excluded repositories (2,417 rules) have no license (19, including Malpedia with 1,647 rules) or are GPL-3.0 (2). `rules/MANIFEST.json` lists every kept and excluded repository with its license and rule count.

The rules cover malware families, ransomware, APT (state-sponsored) tooling, webshells, hacking tools, vulnerable drivers, and code-signing certificates known to have signed malware. They are only as current as the pinned release. YARA Forge publishes a new release every week, but the image keeps the pinned one until someone re-pins it.

#### Rule licenses and attribution

The rules are not committed to this repository. They are downloaded when the image is built, so each image redistributes them. The allowed licenses all permit this, with conditions:

* **MIT, BSD and Apache-2.0** require the license and copyright notice to be kept with the rules. `fetch_rules.py` keeps each repository's license text at the top of its rule file.
* **DRL 1.1** (Detection Rule License) also requires that when the rules are used, for example to scan data, the match output keeps the rule's author. The `yara_authors` column does this: it lists the `author` of each matched rule, in the same order as `yara_rules`. Keep that column with any output you share. Most of the default rules (over 5,000) are DRL 1.1, mainly from Signature Base and SEKOIA.

### Bootstrapping rules

Rules are **not committed**. They are fetched at build time, and the Docker images bake them into `/app/rules` with `scripts/fetch_rules.py`. For local development:

```bash
python scripts/fetch_rules.py
# or:
make fetch-rules
```

`make venv` runs this automatically.

#### Pinning and verification

A YARA Forge source pins three values:

| Field | Meaning |
|---|---|
| `release` | The YARA Forge release tag to download |
| `asset_sha256` | The sha256 of the downloaded package zip. `--update-pins` takes it from the digest GitHub publishes for the release asset. |
| `rules_sha256` | A sha256 over the rule files written to the rules directory, after license filtering. It hashes the lines `<file sha256>  <relative path>`, sorted by path, so any added, removed, renamed or changed rule file changes it. |

A git source pins `commit` (the full 40-character commit id) and `rules_sha256`.

`fetch_rules.py` downloads exactly the pinned version and fails if the package or the rules differ from the pins. A new upstream release or a tampered download therefore cannot change the rules in an image without a reviewed change to `sources.json`. If `yara-python` is installed, it also compiles the rules and fails if they do not compile. The Docker images run it with `--require-pinned`, so the build also fails if any source is not fully pinned. A source without pins is still accepted outside the image build (for example when trying out a new source), but its latest version is fetched, with a warning.

`<rules_dir>/MANIFEST.json` records, for every source, what was fetched (release or commit), whether it was pinned, the package and rule digests, the kept and excluded repositories, and the sha256 of every rule file.

To move to newer upstream rules:

```bash
cp -r rules /tmp/rules.old                     # keep the current rules for comparison
python scripts/fetch_rules.py --update-pins   # re-pin each source to its latest release or commit
git diff assets/sources.json                   # review the new pins
diff -r /tmp/rules.old rules/                  # review the rule changes themselves
```

Also check that no new repository was excluded or included unexpectedly (the `--update-pins` output lists both). Commit the updated `sources.json` only after reviewing the rule changes, then rebuild the image. Nothing updates the rules automatically. Whoever builds and publishes the image decides when to re-pin.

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
| `yara_category` | `None` | Restrict scanning to one category (rules subdirectory) |
| `yara_matched_column` | `yara_matched` | Output bool column |
| `yara_rules_column` | `yara_rules` | Output list<string> of matched rule names |
| `yara_tags_column` | `yara_tags` | Output list<string> of tags |
| `yara_categories_column` | `yara_categories` | Output list<string> of source categories |
| `yara_authors_column` | `yara_authors` | Output list<string> of matched rule authors |
| `yara_fail_on_compile_error` | `false` | Raise on rule compile failure instead of logging |

## Metadata Fields

The transform writes a `metadata.json` to the output folder. Its `job_output_stats` block contains these statistics, summed across all input files:

* `total_docs` — rows scanned (including null or empty rows, which are never matched).
* `docs_not_scanned` — null or empty rows. They are never scanned and are also counted in `docs_clean`.
* `docs_clean` — rows with no rule match. As described [above](#what-a-match-does-and-does-not-mean), this means "nothing detected", not "verified safe".
* `docs_infected` — rows that matched at least one rule. This includes certificate-blocklist and miner rules, not only malware.
* `total_rule_hits` — total rule matches across all rows. One row can match several rules.
* `unique_rules_matched` — number of distinct rule names matched. This is computed per input table and then added up across files, so the same rule matched in two files is counted twice.
* `docs_infected_by_<category>` — rows matched by each category, for example `docs_infected_by_yara_forge_signature_base`.
* `rule_<rule name>` — match counts for the **10 most frequent rules in each input table**, added up across files. Rules that are rare in every file can be missing. For a complete per-rule count, count the values in the `yara_rules` column.
* `pct_docs_infected` / `pct_docs_clean` — computed once from the totals above and rounded to 2 decimal places. Very low match rates can show as `0.0`, so use `docs_infected` for exact numbers.
* `yara_rules` — the rule set the job used, read from `MANIFEST.json` in the rules directory: for each source its `name`, `type`, `package`, `release` or `commit`, `pinned`, `rules_sha256`, `rule_count` and `file_count`. If the rules directory has no manifest (for example hand-placed rules), it records `"manifest": "not found"`.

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

Produces the Python and Ray images, with the rules fetched at build time baked in under `/app/rules` and `DPK_YARA_RULES_DIR` pre-set. The committed EICAR test rule is **not** part of `/app/rules`, so it is not used in production scans. The default rules do include an EICAR rule of their own (`TRELLIX_ARC_Malw_Eicar`), so the EICAR test string can be used to check that a built image detects something. The Ray image also copies `test-rules/` for its in-image tests, but the transform never loads it by default.

## Credits

The rules are fetched at build time from [YARA Forge](https://github.com/YARAHQ/yara-forge), which is maintained by the YARA HQ project. Each rule keeps the author and license of its upstream repository. See [Current default rules](#current-default-rules) for the upstream repositories and their licenses, and `rules/MANIFEST.json` in a built image for the exact list.
