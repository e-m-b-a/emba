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

module_log_init() {
  export LOG_PATH_MODULE="${LOG_DIR}/s60_cert_file_check"
  mkdir -p "${LOG_PATH_MODULE}"
  LOG_FILE="${LOG_DIR}/s60_cert_file_check.txt"
}

module_end_log() {
  LAST_MODULE_END_LOG_RESULT="${1}:${2}"
}

module_title() { :; }
pre_module_reporter() { :; }
print_output() { :; }
print_ln() { :; }
print_path() { printf '%s' "${1:-}"; }

write_log() {
  printf '%b\n' "${1:-}" >>"${2:-${LOG_FILE}}"
}

write_csv_log() {
  local lCSV_LINE=""
  printf -v lCSV_LINE '%s;' "$@"
  printf '%s\n' "${lCSV_LINE}" >>"${CSV_CAPTURE_FILE}"
}

write_json_module_log_entry() {
  local lJSON_LINE=""
  printf -v lJSON_LINE '%s;' "$@"
  printf '%s\n' "${lJSON_LINE}" >>"${JSON_CAPTURE_FILE}"
}

config_find() {
  printf '%s\n' "${TEST_CERT_FILES_ARR[@]}"
}

create_test_cert() {
  # $1: certificate file, $2: validity in days
  mkdir -p "$(dirname "${1}")"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "${TMP_DIR}/test_cert.key" \
    -out "${1}" -subj "/CN=emba-s60-test" -days "${2}" 2>/dev/null
}

csv_expired_state() {
  awk -F ';' -v cert="${1}" '$1 == cert {print $3}' "${CSV_CAPTURE_FILE}"
}

setup() {
  setup_emba_test_env
  # shellcheck source=modules/S60_cert_file_check.sh
  source "${MOD_DIR}/S60_cert_file_check.sh"

  export CSV_CAPTURE_FILE="${TMP_DIR}/s60_csv_capture.log"
  export JSON_CAPTURE_FILE="${TMP_DIR}/s60_json_capture.log"
  TEST_CERT_FILES_ARR=()
}

teardown() {
  teardown_emba_test_env
}

@test "S60 checks certificate files with the same file name separately" {
  command -v openssl >/dev/null || skip "openssl not available"

  local lCERT_LONG="${LOG_DIR}/firmware/etc/ssl/cert.pem"
  local lCERT_SHORT="${LOG_DIR}/firmware/usr/share/app/cert.pem"
  create_test_cert "${lCERT_LONG}" 3650
  create_test_cert "${lCERT_SHORT}" 30
  TEST_CERT_FILES_ARR=("${lCERT_LONG}" "${lCERT_SHORT}")

  S60_cert_file_check

  [ "${LAST_MODULE_END_LOG_RESULT}" = "S60_cert_file_check:2" ]
  [ "$(csv_expired_state "${lCERT_LONG}")" = "no" ]
  [ "$(csv_expired_state "${lCERT_SHORT}")" = "expires within 2 years" ]
  grep -q "EMBA module name=S60_cert_file_check;Certificate file=${lCERT_LONG};Certificate expire on=[0-9]*;Certificate expired=no;" "${JSON_CAPTURE_FILE}"
  grep -q "EMBA module name=S60_cert_file_check;Certificate file=${lCERT_SHORT};Certificate expire on=[0-9]*;Certificate expired=expires within 2 years;" "${JSON_CAPTURE_FILE}"
  [ "$(wc -l <"${JSON_CAPTURE_FILE}")" -eq 2 ]
}
