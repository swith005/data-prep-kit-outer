# SPDX-License-Identifier: Apache-2.0
# (C) Copyright IBM Corp. 2024.
# Licensed under the Apache License, Version 2.0 (the “License”);
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#  http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an “AS IS” BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
################################################################################

import json
import logging
import sys
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from data_processing.runtime.pure_python import (
    PythonTransformLauncher,
    PythonTransformRuntimeConfiguration,
)
from data_processing.test_support.transform.noop_transform import (
    NOOPTransform,
    NOOPTransformConfiguration,
)
from data_processing.utils import FAILED_FILES_KEY, ParamsUtils, failed_file_entry, log_failed_files


class FailingOnBadTransform(NOOPTransform):
    """NOOP transform that raises on any file whose name contains 'bad'."""

    def transform(self, table: pa.Table, file_name: str = None) -> tuple[list[pa.Table], dict[str, Any]]:
        if file_name is not None and "bad" in file_name:
            raise ValueError("column 'contents' not found")
        return [table], {"nfiles": 1}


class FailingOnBadPythonConfiguration(PythonTransformRuntimeConfiguration):
    def __init__(self):
        super().__init__(transform_config=NOOPTransformConfiguration(clazz=FailingOnBadTransform))


def _run(tmp_path, num_processors: int) -> dict[str, Any]:
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "output"
    input_dir.mkdir()
    table = pa.table({"contents": ["a", "b"]})
    for name in ("good1", "bad1", "good2", "bad2"):
        pq.write_table(table, input_dir / f"{name}.parquet")
    # A file that is not parquet at all fails while converting bytes to a table
    (input_dir / "corrupt.parquet").write_bytes(b"not a parquet file")
    params = {
        "data_local_config": ParamsUtils.convert_to_ast(
            {"input_folder": str(input_dir), "output_folder": str(output_dir)}
        ),
        "noop_sleep_sec": 0,
        "runtime_num_processors": num_processors,
    }
    sys.argv = ParamsUtils.dict_to_req(d=params)
    rc = PythonTransformLauncher(FailingOnBadPythonConfiguration()).launch()
    assert rc == 0, "a failed file must not fail the job"
    metadata = json.loads((output_dir / "metadata.json").read_text())
    return metadata["job_output_stats"]


@pytest.mark.parametrize("num_processors", [0, 2])
def test_failed_files_are_named_in_metadata(tmp_path, num_processors):
    stats = _run(tmp_path, num_processors)
    failed = stats[FAILED_FILES_KEY]
    by_name = {entry["file"].rsplit("/", 1)[-1]: entry for entry in failed}
    assert sorted(by_name) == ["bad1.parquet", "bad2.parquet", "corrupt.parquet"]
    assert by_name["bad1.parquet"]["stage"] == "transform"
    assert by_name["corrupt.parquet"]["stage"] == "read"
    assert stats["failed_reads"] == 1
    bad = [entry for entry in failed if "bad1" in entry["file"]][0]
    assert bad["error"] == "ValueError: column 'contents' not found"
    assert stats["transform execution exception"] == 2
    assert stats["result_files"] == 2


def test_no_failed_files_key_when_nothing_fails(tmp_path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    pq.write_table(pa.table({"contents": ["a"]}), input_dir / "good.parquet")
    params = {
        "data_local_config": ParamsUtils.convert_to_ast(
            {"input_folder": str(input_dir), "output_folder": str(tmp_path / "output")}
        ),
        "noop_sleep_sec": 0,
    }
    sys.argv = ParamsUtils.dict_to_req(d=params)
    assert PythonTransformLauncher(FailingOnBadPythonConfiguration()).launch() == 0
    stats = json.loads((tmp_path / "output" / "metadata.json").read_text())["job_output_stats"]
    assert FAILED_FILES_KEY not in stats


def test_failed_file_entry_truncates_long_errors():
    entry = failed_file_entry("f.parquet", "transform", "x" * 1000)
    assert len(entry["error"]) == 300
    assert entry["error"].endswith("...")
    assert "error" not in failed_file_entry("f.parquet", "read")


def test_log_failed_files_summarizes(caplog):
    logger = logging.getLogger("test_failed_files")
    stats = {FAILED_FILES_KEY: [failed_file_entry(f"f{i}.parquet", "transform", "boom") for i in range(25)]}
    with caplog.at_level(logging.WARNING, logger="test_failed_files"):
        log_failed_files(stats, logger)
    text = caplog.text
    assert "25 file(s) failed" in text
    assert "f19.parquet" in text and "f20.parquet" not in text
    assert "and 5 more" in text
