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

setup() {
  setup_emba_test_env
  # shellcheck source=modules/S22_php_check.sh
  source "${MOD_DIR}/S22_php_check.sh"
}

teardown() {
  teardown_emba_test_env
}

# iniscan pads the columns, e.g.:
# FAIL   | WARNING  |             | 128M          | memory_limit                  | ...
check_line() {
  local lLINE="${1}"
  local lARR=()
  IFS='|' read -ra lARR <<<"${lLINE}"
  add_recommendations "${lARR[3]}" "${lARR[4]}"
}

@test "S22 flags a padded memory_limit above 50M from iniscan output" {
  run check_line 'FAIL   | WARNING  |             | 128M          | memory_limit                  | The standard memory limit should not be too high'
  [ "${status}" -eq 1 ]
}

@test "S22 flags a padded post_max_size above 20M from iniscan output" {
  run check_line 'FAIL   | WARNING  |             | 64M           | post_max_size                 | The max upload size should not be too high'
  [ "${status}" -eq 1 ]
}

@test "S22 does not flag small padded limits" {
  run check_line 'PASS   | WARNING  |             | 32M           | memory_limit                  | The standard memory limit should not be too high'
  [ "${status}" -eq 0 ]
  run check_line 'FAIL   | WARNING  |             | 8M            | post_max_size                 | The max upload size should not be too high'
  [ "${status}" -eq 0 ]
}
