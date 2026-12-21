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

# shellcheck disable=SC2034

load ../setup.bash

sub_module_title() { :; }
write_csv_log() { :; }
write_json_module_log_entry() {
  local lJSON_LINE=""
  printf -v lJSON_LINE '%s;' "$@"
  printf '%s\n' "${lJSON_LINE}" >>"${JSON_CAPTURE_FILE}"
}
print_path() { echo "${1}"; }
indent() { echo "${1}"; }
print_output() { echo "${1}"; }

setup() {
  setup_emba_test_env
  # shellcheck source=helpers/helpers_emba_path.sh
  source "${HELP_DIR}/helpers_emba_path.sh"
  # shellcheck source=modules/S85_ssh_check.sh
  source "${MOD_DIR}/S85_ssh_check.sh"

  FIRMWARE_PATH="${LOG_DIR}/firmware"
  ETC_PATHS=("${FIRMWARE_PATH}/etc" "${FIRMWARE_PATH}/etc_ro")
  EXCLUDE_PATHS=()
  P99_CSV_LOG="${LOG_DIR}/p99.csv"
  JSON_CAPTURE_FILE="${TMP_DIR}/s85_json_capture.log"
  SQUID_VUL_CNT=0
  mkdir -p "${ETC_PATHS[@]}"
  touch "${P99_CSV_LOG}"
}

teardown() {
  teardown_emba_test_env
}

@test "check_squid finds squid.conf in etc/squid with multiple etc dirs" {
  mkdir -p "${FIRMWARE_PATH}/etc/squid"
  echo "acl localnet src 10.0.0.0/8" >"${FIRMWARE_PATH}/etc/squid/squid.conf"

  run check_squid
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[+] Found squid config: "*"${FIRMWARE_PATH}/etc/squid"* ]]
  [[ "${output}" != *"No squid configuration found"* ]]
  grep -F -x -q "EMBA module name=S85_ssh_check;finding=Squid config;file=${FIRMWARE_PATH}/etc/squid/squid.conf;detail=NA;" "${JSON_CAPTURE_FILE}"
}

@test "check_squid reports a missing squid config" {
  run check_squid
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[-] No squid configuration found."* ]]
  [ ! -s "${JSON_CAPTURE_FILE}" ]
}
