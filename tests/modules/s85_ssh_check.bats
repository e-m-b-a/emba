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
}

@test "check_squid reports a missing squid config" {
  run check_squid
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"[-] No squid configuration found."* ]]
}
