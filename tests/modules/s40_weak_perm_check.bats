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

module_end_log() {
  LAST_MODULE_END_LOG_RESULT="${1}:${2}"
}

setup() {
  setup_emba_test_env
  # shellcheck source=helpers/helpers_emba_path.sh
  source "${HELP_DIR}/helpers_emba_path.sh"
  # shellcheck source=modules/S40_weak_perm_check.sh
  source "${MOD_DIR}/S40_weak_perm_check.sh"

  FIRMWARE_PATH="${LOG_DIR}/firmware"
  CSV_CAPTURE_FILE="${TMP_DIR}/s40_csv_capture.log"
  GTFO_CFG="${TMP_DIR}/gtfo.cfg"
  LAST_MODULE_END_LOG_RESULT=""
  EXCL_FIND=()
  EXCLUDE_PATHS=()
  ETC_PATHS=()

  mkdir -p "${FIRMWARE_PATH}" "${LOG_DIR}/scanner/external/nvd-json-data-feeds"
  touch "${GTFO_CFG}"
  cd "${LOG_DIR}/scanner"
  printf '{}\n' >external/nvd-json-data-feeds/CVE-test.json
  printf 'unrelated file\n' >shadow-outside
  chmod 644 external/nvd-json-data-feeds/CVE-test.json shadow-outside
  if [[ "${EUID}" -eq 0 ]]; then
    chown 65534 external/nvd-json-data-feeds/CVE-test.json shadow-outside
  fi
}

teardown() {
  teardown_emba_test_env
}

create_etc_fixture() {
  mkdir -p "${FIRMWARE_PATH}/etc/"{rc.d,init.d}
  printf 'test shadow file\n' >"${FIRMWARE_PATH}/etc/shadow"
  printf 'test rc script\n' >"${FIRMWARE_PATH}/etc/rc.d/rc.test"
  printf 'test init script\n' >"${FIRMWARE_PATH}/etc/init.d/init.test"
  chmod 644 "${FIRMWARE_PATH}/etc/shadow"
  if [[ "${EUID}" -eq 0 ]]; then
    chown 65534 "${FIRMWARE_PATH}/etc/rc.d/rc.test" "${FIRMWARE_PATH}/etc/init.d/init.test"
  fi
}

@test "S40 does not search the working directory when firmware has no etc directory" {
  local lWRITABLE_FILE="${FIRMWARE_PATH}/writable"
  printf 'writable firmware file\n' >"${lWRITABLE_FILE}"
  chmod 666 "${lWRITABLE_FILE}"
  set_etc_path
  [[ "${#ETC_PATHS[@]}" -eq 0 ]]

  set -euo pipefail
  S40_weak_perm_check

  [[ "${LAST_MODULE_END_LOG_RESULT}" = "S40_weak_perm_check:1" ]]
  grep -F -x -q "world-writable;${lWRITABLE_FILE};NA;" "${CSV_CAPTURE_FILE}"
  [[ "$(wc -l <"${CSV_CAPTURE_FILE}")" -eq 2 ]]
}

@test "S40 does not search the working directory when all etc paths are excluded" {
  create_etc_fixture
  set_etc_path
  EXCLUDE_PATHS=("${FIRMWARE_PATH}/etc")
  EXCL_FIND=(-not \( -path "${FIRMWARE_PATH}/etc" -prune \))

  set -euo pipefail
  S40_weak_perm_check

  [[ "${LAST_MODULE_END_LOG_RESULT}" = "S40_weak_perm_check:0" ]]
  [[ "$(wc -l <"${CSV_CAPTURE_FILE}")" -eq 1 ]]
}

@test "S40 skips excluded rc.d and init.d directories while checking shadow files" {
  create_etc_fixture
  set_etc_path
  EXCLUDE_PATHS=("${FIRMWARE_PATH}/etc/rc.d" "${FIRMWARE_PATH}/etc/init.d")
  EXCL_FIND=(-not \( -path "${FIRMWARE_PATH}/etc/rc.d" -prune -o -path "${FIRMWARE_PATH}/etc/init.d" -prune \))

  set -euo pipefail
  S40_weak_perm_check

  [[ "${LAST_MODULE_END_LOG_RESULT}" = "S40_weak_perm_check:1" ]]
  grep -F -x -q "weak shadow;${FIRMWARE_PATH}/etc/shadow;NA;" "${CSV_CAPTURE_FILE}"
  [[ "$(wc -l <"${CSV_CAPTURE_FILE}")" -eq 2 ]]
}

@test "S40 reports weak permissions within valid etc directories" {
  create_etc_fixture
  set_etc_path

  set -euo pipefail
  S40_weak_perm_check

  [[ "${LAST_MODULE_END_LOG_RESULT}" = "S40_weak_perm_check:3" ]]
  grep -F -x -q "weak shadow;${FIRMWARE_PATH}/etc/shadow;NA;" "${CSV_CAPTURE_FILE}"
  grep -F -x -q "rc.d not root-owned;${FIRMWARE_PATH}/etc/rc.d/rc.test;NA;" "${CSV_CAPTURE_FILE}"
  grep -F -x -q "init.d not root-owned;${FIRMWARE_PATH}/etc/init.d/init.test;NA;" "${CSV_CAPTURE_FILE}"
  [[ "$(wc -l <"${CSV_CAPTURE_FILE}")" -eq 4 ]]
}
