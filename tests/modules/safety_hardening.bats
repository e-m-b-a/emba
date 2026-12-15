#!/usr/bin/env bats

bats_require_minimum_version 1.5.0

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
  export ARCHIVE_PATH="${TMP_DIR}"
  export TAPDEV_0="tap0_test"
  export IMAGE_NAME="image_test"
  export LOG_PATH_MODULE="${LOG_DIR}"
  # shellcheck source=helpers/helpers_emba_system_emulation.sh
  source "${HELP_DIR}/helpers_emba_system_emulation.sh"
  # shellcheck source=helpers/helpers_emba_helpers.sh
  source "${HELP_DIR}/helpers_emba_helpers.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "write_script_exec writes executable command to script output" {
  local lOUT_FILE="${TMP_DIR}/write_script_exec.out"
  local lSCRIPT_FILE="${TMP_DIR}/run.sh"

  write_script_exec "printf 'ok' > \"${lOUT_FILE}\"" "${lSCRIPT_FILE}" 0

  [ -f "${lSCRIPT_FILE}" ]
  grep -q "printf 'ok'" "${lSCRIPT_FILE}"
  bash "${lSCRIPT_FILE}"
  [ "$(cat "${lOUT_FILE}")" = "ok" ]
}

@test "get_csv_rule keeps shell pipeline behavior" {
  local lRULE_OUT=""

  lRULE_OUT="$(get_csv_rule "OpenWrt 23.05.2" "sed -E 's/(OpenWrt) ([0-9.]+)/:\\1:openwrt:\\2/'")"

  [ "${lRULE_OUT}" = ":OpenWrt:openwrt:23.05.2" ]
}

@test "sanitize_kernel_config removes shell injection constructs" {
  local lTEST_CONFIG="${TMP_DIR}/test_config.cfg"
  local lSANITIZED_CONFIG="${TMP_DIR}/sanitized_config.cfg"

  cat >"${lTEST_CONFIG}" <<EOF
CONFIG_ABC=value
CONFIG_INITRAMFS_SOURCE="\$(rm -rf /)"
CONFIG_VALID=something
CONFIG_BACKTICK=\`whoami\`
CONFIG_BRACE=\${HOME}
CONFIG_NESTED="\$(echo \$(whoami))"
EOF

  source "${HELP_DIR}/helpers_emba_print.sh"
  sanitize_kernel_config "${lTEST_CONFIG}" "${lSANITIZED_CONFIG}"

  [ -f "${lSANITIZED_CONFIG}" ]

  grep -q "CONFIG_ABC=value" "${lSANITIZED_CONFIG}"
  grep -q "CONFIG_VALID=something" "${lSANITIZED_CONFIG}"
  run ! grep -q 'CONFIG_INITRAMFS_SOURCE' "${lSANITIZED_CONFIG}"
  run ! grep -q 'CONFIG_BACKTICK' "${lSANITIZED_CONFIG}"
  run ! grep -q 'CONFIG_BRACE' "${lSANITIZED_CONFIG}"
  run ! grep -q 'CONFIG_NESTED' "${lSANITIZED_CONFIG}"
}
