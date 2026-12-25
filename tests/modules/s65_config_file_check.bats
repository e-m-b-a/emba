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
print_path() { printf '%s' "${1:-}"; }
print_ln() { :; }
print_output() { printf '%s\n' "${1:-}" >>"${LOG_DIR}/s65_output.txt"; }

setup() {
  setup_emba_test_env
  export ETC_PATHS=("${FIRMWARE_PATH}/etc")
  export EXCL_FIND=()
  export EXCLUDE_PATHS=()
  export LOG_FILE_NAME="s65_config_file_check.txt"
  mkdir -p "${FIRMWARE_PATH}/etc"
  # shellcheck source=helpers/helpers_emba_path.sh
  source "${HELP_DIR}/helpers_emba_path.sh"
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=modules/S65_config_file_check.sh
  source "${MOD_DIR}/S65_config_file_check.sh"
}

teardown() {
  teardown_emba_test_env
  rm -rf "${FIRMWARE_PATH}"
}

@test "S65 reports the fstab path when the file contains username or password" {
  printf '%s\n' '# /etc/fstab' '//nas/share /mnt/share cifs username=admin,password=secret 0 0' '/dev/sda1 / ext4 defaults 0 1' >"${FIRMWARE_PATH}/etc/fstab"

  check_fstab

  local lCSV="${CSV_DIR}/s65_config_file_check.csv"
  grep -F -q "fstab user details;${FIRMWARE_PATH}/etc/fstab;" "${lCSV}"
  grep -F -q "fstab password;${FIRMWARE_PATH}/etc/fstab;" "${lCSV}"
  run grep -F "username=admin" "${lCSV}"
  [ "${status}" -eq 1 ]
}

@test "S65 does not report an fstab without credentials" {
  printf '%s\n' '/dev/sda1 / ext4 defaults 0 1' >"${FIRMWARE_PATH}/etc/fstab"

  check_fstab

  grep -F -q "No fstab files with user details found" "${LOG_FILE}"
  grep -F -q "No fstab files with passwords found" "${LOG_FILE}"
}
