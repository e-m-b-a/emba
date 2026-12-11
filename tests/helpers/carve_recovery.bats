# EMBA - EMBEDDED LINUX ANALYZER
#
# Copyright 2026-2026 Siemens Energy AG
#
# EMBA comes with ABSOLUTELY NO WARRANTY. This is free software, and you are
# welcome to redistribute it under the terms of the GNU General Public License.
# See LICENSE file for usage of this software.
#
# EMBA is licensed under GPLv3
# SPDX-License-Identifier: GPL-3.0-only
# Author(s): Mihai Macarie

# shellcheck disable=SC1091,SC2034,SC2317

load ../setup.bash

setup() {
  setup_emba_test_env
  source "${HELP_DIR}/helpers_emba_print.sh"
  source "${HELP_DIR}/helpers_emba_extractors.sh"

  export CARVE_DIR="${TMP_DIR}/carve_dir"
  export LOG_FILE="${LOG_DIR}/carve_test.log"
  mkdir -p "${CARVE_DIR}"

  print_output() { :; }
  print_error() { :; }
  sub_module_title() { :; }
}

teardown() {
  teardown_emba_test_env
}

@test "carve recovery removes tiny and zero-filled blocks" {
  printf '' >"${CARVE_DIR}/tiny.raw"
  head -c 8192 /dev/zero >"${CARVE_DIR}/zeros.raw"
  head -c 8192 /dev/urandom >"${CARVE_DIR}/data.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ ! -e "${CARVE_DIR}/tiny.raw" ]
  [ ! -e "${CARVE_DIR}/zeros.raw" ]
  [ -f "${CARVE_DIR}/data.raw" ]
}

@test "carve recovery deduplicates identical blocks" {
  head -c 65536 /dev/urandom >"${CARVE_DIR}/keep.raw"
  cp "${CARVE_DIR}/keep.raw" "${CARVE_DIR}/duplicate.raw"
  cp "${CARVE_DIR}/keep.raw" "${CARVE_DIR}/duplicate2.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ "$(find "${CARVE_DIR}" -type f -name "*.raw" | wc -l)" -eq 1 ]
}

@test "carve recovery moves filesystem and container blocks into carve_recovered" {
  printf '\x1f\x8b\x08\x00gzipdata' >"${CARVE_DIR}/block_gzip.raw"
  head -c 1048576 /dev/urandom >"${CARVE_DIR}/block_unknown.raw"
  head -c 524288 /dev/urandom >>"${CARVE_DIR}/block_gzip.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ -f "${CARVE_DIR}/carve_recovered/block_gzip.gz" ]
  [ -f "${CARVE_DIR}/block_unknown.raw" ]
}
