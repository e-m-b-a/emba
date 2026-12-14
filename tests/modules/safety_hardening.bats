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

@test "L10 network identification sanitizes forged VLAN ID command injection in serial log" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=modules/L10_system_emulation.sh
  source "${MOD_DIR}/L10_system_emulation.sh"

  print_output() { :; }
  print_ln() { :; }
  sub_module_title() { :; }
  color_qemu_log() { :; }
  write_network_config_to_filesystem() { :; }
  ifconfig() { :; }
  ip() { :; }

  export D_END="eb"
  export L10_DEBUG_MODE=0
  export L10_CSV_LOG="${TMP_DIR}/l10.csv"
  export IPS_INT_VLAN=()
  export SERVICES_STARTUP=()
  export UDP_SERVICES_STARTUP=()
  export TCP_SERVICES_STARTUP=()
  export PANICS=()
  export MISSING_FILES=()
  export NVRAMS=()

  local lMARKER="${TMP_DIR}/l10_vlan_rce_marker"
  cat >"${LOG_PATH_MODULE}/qemu.initial.serial.log" <<EOF
[    1.000000] __inet_insert_ifa[PID: 139 (ifconfig)]: device:br0 ifa:0xc0a80001
[    1.100000] br_add_if[PID: 246 (brctl)]: br:br0 dev:eth1.1\$(touch\${IFS}${lMARKER})
[    1.200000] br_add_if[PID: 247 (brctl)]: br:br0 dev:eth0.200
EOF

  get_networking_details_emulation "test_img"
  [ "${#IPS_INT_VLAN[@]}" -gt 0 ]

  local lCFG=""
  local lFOUND_VALID_VLAN=0
  for lCFG in "${IPS_INT_VLAN[@]}"; do
    [[ "${lCFG}" != *'$('* ]]
    if [[ "${lCFG}" == *";eth0;200;bridge" ]]; then
      lFOUND_VALID_VLAN=1
    fi
    setup_network_emulation "${lCFG}"
  done
  [ "${lFOUND_VALID_VLAN}" -eq 1 ]
  sleep 0.2
  [ ! -e "${lMARKER}" ]
}
