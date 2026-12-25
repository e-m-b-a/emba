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

sub_module_title() { :; }
print_output() { :; }
print_path() { printf '%s' "${1:-}"; }
indent() { printf '%s' "${1:-}"; }
orange() { printf '%s' "${1:-}"; }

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

setup() {
  setup_emba_test_env
  # shellcheck source=helpers/helpers_emba_path.sh
  source "${HELP_DIR}/helpers_emba_path.sh"
  # shellcheck source=modules/S50_authentication_check.sh
  source "${MOD_DIR}/S50_authentication_check.sh"

  export CSV_CAPTURE_FILE="${TMP_DIR}/s50_csv_capture.log"
  export JSON_CAPTURE_FILE="${TMP_DIR}/s50_json_capture.log"
  mkdir -p "${LOG_DIR}/firmware/etc"
}

teardown() {
  teardown_emba_test_env
}

@test "search_shadow reports yescrypt and bcrypt 2b hashes with their hash type" {
  local lSHADOW_FILE="${LOG_DIR}/firmware/etc/shadow"
  local lSHADOW_ENTRIES_ARR=()
  # format examples only - no real password hashes
  cat >"${lSHADOW_FILE}" <<'EOF'
# nosemgrep
root:$y$j9T$zWiTwe8cQ8HgAgcQM6eq96$er.RfWrBNsWuEWODoDzqEza9jH.h/owQIAFUkTf248S:19700:0:99999:7:::
# nosemgrep
admin:$2b$12$Vpvpmw9nDi406s/bcgz9aIrNC9/IE4G1bh0K4Sb1HznrgHQ1Yekd3:19700:0:99999:7:::
# nosemgrep
user:$6$GxYECckUDA61Bayv$UZTVQNTaT4zLSCXk.YAIrRym4bzDIJeN1RMzYvCP2h1M9QGBsDUzPJil5B8in13kwcqDxvTuDDTH/wZalkHF2P:19700:0:99999:7:::
daemon:*:19700:0:99999:7:::
EOF
  mapfile -t lSHADOW_ENTRIES_ARR < <(grep -v '^#' "${lSHADOW_FILE}")

  search_shadow

  grep -F -x -q "shadow hash;${lSHADOW_FILE};NA;${lSHADOW_ENTRIES_ARR[0]};yescrypt;" "${CSV_CAPTURE_FILE}"
  grep -F -x -q "shadow hash;${lSHADOW_FILE};NA;${lSHADOW_ENTRIES_ARR[1]};Blowfish;" "${CSV_CAPTURE_FILE}"
  grep -F -x -q "shadow hash;${lSHADOW_FILE};NA;${lSHADOW_ENTRIES_ARR[2]};SHA-512;" "${CSV_CAPTURE_FILE}"
  [ "$(wc -l <"${CSV_CAPTURE_FILE}")" -eq 3 ]
  grep -F -x -q "EMBA module name=S50_authentication_check;issue type=shadow hash;file=${lSHADOW_FILE};account/detail=NA;hash=${lSHADOW_ENTRIES_ARR[0]};hashtype=yescrypt;" "${JSON_CAPTURE_FILE}"
  grep -F -x -q "EMBA module name=S50_authentication_check;issue type=shadow hash;file=${lSHADOW_FILE};account/detail=NA;hash=${lSHADOW_ENTRIES_ARR[1]};hashtype=Blowfish;" "${JSON_CAPTURE_FILE}"
  grep -F -x -q "EMBA module name=S50_authentication_check;issue type=shadow hash;file=${lSHADOW_FILE};account/detail=NA;hash=${lSHADOW_ENTRIES_ARR[2]};hashtype=SHA-512;" "${JSON_CAPTURE_FILE}"
  [ "$(wc -l <"${JSON_CAPTURE_FILE}")" -eq 3 ]
  [ "$(cat "${TMP_DIR}/S50_AUTH_ISSUES.tmp")" -eq 3 ]
}

@test "user_zero reports UID 0 accounts in CSV and JSON" {
  local lPASSWD_FILE="${LOG_DIR}/firmware/etc/passwd"
  cat >"${lPASSWD_FILE}" <<'EOF'
# nosemgrep
root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
backdoor:x:0:0::/:/bin/sh
EOF
  ETC_PATHS=("${LOG_DIR}/firmware/etc")
  EXCLUDE_PATHS=()

  user_zero

  grep -F -x -q "UID 0 account;${lPASSWD_FILE};backdoor:0;NA;NA;" "${CSV_CAPTURE_FILE}"
  grep -F -x -q "EMBA module name=S50_authentication_check;issue type=UID 0 account;file=${lPASSWD_FILE};account/detail=backdoor:0;hash=NA;hashtype=NA;" "${JSON_CAPTURE_FILE}"
}

@test "search_pam_testing_libs finds pam_pwquality.so under firmware PAM directories" {
  export FIRMWARE_PATH="${LOG_DIR}/firmware"
  export EXCL_FIND=()
  export S50_OUTPUT="${TMP_DIR}/s50_pam_output.txt"
  mkdir -p "${FIRMWARE_PATH}/lib/security" "${FIRMWARE_PATH}/usr/lib/x86_64-linux-gnu/security"
  touch "${FIRMWARE_PATH}/lib/security/pam_pwquality.so"
  print_output() { printf '%s\n' "${1:-}" >>"${S50_OUTPUT}"; }

  search_pam_testing_libs

  grep -F -q "[+] Found pam_pwquality.so (password quality control PAM)" "${S50_OUTPUT}"
  grep -F -q "[+] pam_pwquality.so found" "${S50_OUTPUT}"
  grep -F -q "[-] pam_cracklib.so not found" "${S50_OUTPUT}"
}
