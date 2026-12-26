#!/usr/bin/env bats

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
#

load ../setup.bash

module_log_init() { :; }
module_title() { :; }
pre_module_reporter() { :; }
module_end_log() { :; }
print_output() { :; }
print_ln() { :; }
print_path() { printf '%s' "${1:-}"; }
indent() { printf '%s' "${1:-}"; }
write_log() { :; }
write_link() { :; }

write_csv_log() {
  local lCSV_LINE=""
  printf -v lCSV_LINE '%s;' "$@"
  printf '%s\n' "${lCSV_LINE}" >>"${CSV_CAPTURE_FILE}"
}

setup() {
  setup_emba_test_env
  export FIRMWARE_PATH="${LOG_DIR}/firmware"
  export EXCL_FIND=()
  export ETC_PATHS=("${FIRMWARE_PATH}/etc")
  export EXCLUDE_PATHS=()
  export GTFO_CFG="${CONFIG_DIR}/gtfobins_urls.cfg"
  export CSV_CAPTURE_FILE="${TMP_DIR}/s40_csv_capture.log"
  mkdir -p "${FIRMWARE_PATH}/etc"
  # shellcheck source=helpers/helpers_emba_path.sh
  source "${HELP_DIR}/helpers_emba_path.sh"
  # shellcheck source=modules/S40_weak_perm_check.sh
  source "${MOD_DIR}/S40_weak_perm_check.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "S40 reports a world-writable file whose name contains a space" {
  local lWEAK_FILE="${FIRMWARE_PATH}/etc/weak file"
  printf 'secret\n' >"${lWEAK_FILE}"
  chmod 666 "${lWEAK_FILE}"

  S40_weak_perm_check

  grep -F -x -q "world-writable;${lWEAK_FILE};NA;" "${CSV_CAPTURE_FILE}"
  run grep -F -x "world-writable;${FIRMWARE_PATH}/etc/weak;NA;" "${CSV_CAPTURE_FILE}"
  [ "${status}" -eq 1 ]
}
