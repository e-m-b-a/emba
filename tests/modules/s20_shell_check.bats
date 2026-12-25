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
print_output() { :; }
print_ln() { :; }
print_path() { printf '%s' "${1:-}"; }
write_log() { :; }
write_csv_log() { :; }
semgrep() { :; }

setup() {
  setup_emba_test_env
  export SHELLCHECK=1
  export THREADED=0
  export AI_OPTION=0
  export LOG_PATH_MODULE="${LOG_DIR}/s20_shell_check"
  export P99_CSV_LOG="${LOG_DIR}/p99.csv"
  mkdir -p "${LOG_PATH_MODULE}" "${LOG_DIR}/firmware"
  # shellcheck source=modules/S20_shell_check.sh
  source "${MOD_DIR}/S20_shell_check.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "S20 checks ash, dash and UTF-8 shell scripts from the P99 log" {
  local lPOSIX="${LOG_DIR}/firmware/posix.sh"
  local lASH="${LOG_DIR}/firmware/ash.sh"
  local lDASH="${LOG_DIR}/firmware/dash.sh"
  local lUTF8="${LOG_DIR}/firmware/utf8.sh"
  local lPYTHON="${LOG_DIR}/firmware/app.py"

  printf '#!/bin/sh\necho hi\n' >"${lPOSIX}"
  printf '#!/bin/ash\necho hi\n' >"${lASH}"
  printf '#!/bin/dash\necho hi\n' >"${lDASH}"
  printf '#!/bin/sh\necho café\n' >"${lUTF8}"
  printf '#!/usr/bin/python3\nprint("hi")\n' >"${lPYTHON}"
  chmod +x "${lPOSIX}" "${lASH}" "${lDASH}" "${lUTF8}" "${lPYTHON}"

  cat >"${P99_CSV_LOG}" <<EOF
P99;${lPOSIX};NA;NA;NA;NA;NA;NA;POSIX shell script, ASCII text executable;md5a;
P99;${lASH};NA;NA;NA;NA;NA;NA;Neil Brown's ash script, ASCII text executable;md5b;
P99;${lDASH};NA;NA;NA;NA;NA;NA;a /bin/dash script, ASCII text executable;md5c;
P99;${lUTF8};NA;NA;NA;NA;NA;NA;POSIX shell script, Unicode text, UTF-8 text executable;md5d;
P99;${lPYTHON};NA;NA;NA;NA;NA;NA;Python script, ASCII text executable;md5e;
EOF

  S20_shell_check

  [ -f "${LOG_PATH_MODULE}/shellchecker_posix.sh.txt" ]
  [ -f "${LOG_PATH_MODULE}/shellchecker_ash.sh.txt" ]
  [ -f "${LOG_PATH_MODULE}/shellchecker_dash.sh.txt" ]
  [ -f "${LOG_PATH_MODULE}/shellchecker_utf8.sh.txt" ]
  [ ! -f "${LOG_PATH_MODULE}/shellchecker_app.py.txt" ]
}
