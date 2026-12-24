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

setup() {
  setup_emba_test_env
  export S45_OUTPUT="${LOG_DIR}/s45_output.txt"
  export FIRMWARE_PATH="${LOG_DIR}/firmware"
  export EXCL_FIND=()
  mkdir -p "${FIRMWARE_PATH}/etc"
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=helpers/helpers_emba_path.sh
  source "${HELP_DIR}/helpers_emba_path.sh"
  # shellcheck source=modules/S45_pass_file_check.sh
  source "${MOD_DIR}/S45_pass_file_check.sh"

  module_log_init() { :; }
  module_title() { :; }
  pre_module_reporter() { :; }
  module_end_log() { :; }
  print_ln() { :; }
  write_log() { :; }
  write_csv_log() { :; }
  print_path() { printf '%s' "${1:-}"; }
  indent() { printf '%s' "${1:-}"; }
  green() { printf '%s' "${1:-}"; }
  orange() { printf '%s' "${1:-}"; }
  print_output() { printf '%s\n' "${1:-}" >>"${S45_OUTPUT}"; }
}

teardown() {
  teardown_emba_test_env
}

@test "S45 reports bcrypt shadow hashes" {
  local lSHADOW_FILE="${FIRMWARE_PATH}/etc/shadow"
  # format examples only - no real password hashes
  cat >"${lSHADOW_FILE}" <<'EOF'
# nosemgrep
root:$6$GxYECckUDA61Bayv$UZTVQNTaT4zLSCXk.YAIrRym4bzDIJeN1RMzYvCP2h1M9QGBsDUzPJil5B8in13kwcqDxvTuDDTH/wZalkHF2P:19700:0:99999:7:::
# nosemgrep
admin:$2b$12$Vpvpmw9nDi406s/bcgz9aIrNC9/IE4G1bh0K4Sb1HznrgHQ1Yekd3:19700:0:99999:7:::
daemon:*:19700:0:99999:7:::
EOF

  S45_pass_file_check

  grep -F -q 'root:$6$' "${S45_OUTPUT}"
  grep -F -q 'admin:$2b$' "${S45_OUTPUT}"
}
