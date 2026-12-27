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
sub_module_title() { :; }
print_ln() { :; }
print_path() { printf '%s' "${1:-}"; }
copy_and_link_file() {
  cp "${1}" "${2}"
}
max_pids_protection() { :; }
wait_for_pid() { wait; }
luacheck() { :; }
strip_color_codes() { printf '%s' "${1:-}"; }

print_output() {
  printf '%s\n' "${1:-}" >>"${S23_OUTPUT}"
}

write_log() {
  printf '%s\n' "${1:-}" >>"${2:-${LOG_FILE}}"
}

write_csv_log() {
  local lCSV_LINE=""
  printf -v lCSV_LINE '%s;' "$@"
  printf '%s\n' "${lCSV_LINE}" >>"${S23_CSV_LOG}"
}

setup() {
  setup_emba_test_env
  export FIRMWARE_PATH="${LOG_DIR}/firmware"
  export LOG_PATH_MODULE="${LOG_DIR}/s23_lua_check"
  export P99_CSV_LOG="${LOG_DIR}/p99.csv"
  export S23_CSV_LOG="${CSV_DIR}/s23_lua_check.csv"
  export S23_OUTPUT="${TMP_DIR}/s23_output.txt"
  export AI_OPTION=0
  export BASE_LINUX_FILES="${TMP_DIR}/no_such_base_linux_files"
  export ORANGE=""
  export GREEN=""
  export NC=""
  export RED=""
  export CYAN=""
  mkdir -p "${FIRMWARE_PATH}" "${LOG_PATH_MODULE}"
  : >"${P99_CSV_LOG}"
  # shellcheck source=modules/S23_lua_check.sh
  source "${MOD_DIR}/S23_lua_check.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "S23 counts every lua security finding in the summary" {
  local lLUA_FILE="${FIRMWARE_PATH}/handler.lua"
  cat >"${lLUA_FILE}" <<'EOF'
local cmd = cgilua.QUERY.cmd
local file = cgilua.QUERY.file
os.execute(cmd)
os.execute(file)
EOF

  S23_lua_check

  grep -F -q "Found 2 possible security issues" "${S23_OUTPUT}"
  grep -F -q "[*] Statistics:0:2:1" "${LOG_FILE}"
}
