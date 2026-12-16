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

load ../setup.bash

sub_module_title() { :; }
indent() { printf '%s' "${1:-}"; }
orange() { printf '%s' "${1:-}"; }
print_output() { printf '%s\n' "${1:-}" >>"${LOG_DIR}/s36_output.txt"; }

setup() {
  setup_emba_test_env
  export ORANGE=""
  export NC=""
  # shellcheck source=modules/S36_lighttpd.sh
  source "${MOD_DIR}/S36_lighttpd.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "S36 reports the document root and a root directory exposing the filesystem" {
  local lCFG="${LOG_DIR}/lighttpd.conf"
  printf '%s\n' 'var.server_root = "/srv/www"' 'server.document-root = "/"' >"${lCFG}"

  lighttpd_config_analysis "${lCFG}"

  grep -F -q "Web server using the following root directory" "${LOG_DIR}/s36_output.txt"
  grep -F -q "Web server exposes filesystem" "${LOG_DIR}/s36_output.txt"
  grep -F -x -q 'server.document-root = "/"' "${LOG_DIR}/s36_output.txt"
}

@test "S36 does not report a sub directory as exposing the filesystem" {
  local lCFG="${LOG_DIR}/lighttpd.conf"
  printf '%s\n' '#server.document-root = "/"' 'server.document-root = "/www/"' >"${lCFG}"

  lighttpd_config_analysis "${lCFG}"

  grep -F -q "Web server using the following root directory" "${LOG_DIR}/s36_output.txt"
  run grep -F "Web server exposes filesystem" "${LOG_DIR}/s36_output.txt"
  [ "${status}" -eq 1 ]
}
