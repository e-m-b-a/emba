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

# shellcheck disable=SC1091

load ../setup.bash

setup() {
  setup_emba_test_env
  # shellcheck disable=SC1091
  source "${INVOCATION_PATH}/installer/helpers.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "print_help documents the default installation" {
  run print_help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"-d"* ]]
  [[ "${output}" == *"-r"* ]]
}

@test "print_help does not document removed installation modes" {
  run print_help
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"-F"* ]]
  [[ "${output}" != *"-l"* ]]
  [[ "${output}" != *"-D"* ]]
}

@test "print_help_docker documents the docker image installation" {
  run print_help_docker
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"-s"* ]]
  [[ "${output}" == *"-h"* ]]
}
