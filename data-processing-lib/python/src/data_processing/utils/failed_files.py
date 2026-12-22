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

from typing import Any


# Statistics key holding one entry per file that failed to read, transform or write.
# It is a list, so TransformStatistics concatenates it across workers instead of summing it.
FAILED_FILES_KEY = "failed_files"
_MAX_ERROR_LENGTH = 300
_MAX_LOGGED_FAILED_FILES = 20


def failed_file_entry(file: str, stage: str, error: str = None) -> dict[str, Any]:
    """
    Build one failed_files entry
    :param file: input file (or folder) name
    :param stage: where processing failed: read, transform, flush or write
    :param error: short error description
    :return: entry
    """
    entry = {"file": file, "stage": stage}
    if error:
        entry["error"] = error if len(error) <= _MAX_ERROR_LENGTH else error[: _MAX_ERROR_LENGTH - 3] + "..."
    return entry


def log_failed_files(stats: dict[str, Any], logger) -> None:
    """
    Log a summary of the files that failed during the job, so they are visible without reading metadata.json
    :param stats: job output statistics
    :param logger: logger
    :return: None
    """
    failed = stats.get(FAILED_FILES_KEY) or []
    if len(failed) == 0:
        return
    logger.warning(
        f"{len(failed)} file(s) failed and produced no output. They are listed under "
        f"'{FAILED_FILES_KEY}' in metadata.json:"
    )
    for entry in failed[:_MAX_LOGGED_FAILED_FILES]:
        logger.warning(f"  {entry.get('stage')}: {entry.get('file')} {entry.get('error', '')}".rstrip())
    if len(failed) > _MAX_LOGGED_FAILED_FILES:
        logger.warning(f"  ... and {len(failed) - _MAX_LOGGED_FAILED_FILES} more")
