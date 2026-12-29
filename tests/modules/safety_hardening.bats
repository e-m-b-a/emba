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

@test "sanitize_kernel_config removes backslash escaped shell injection constructs" {
  local lTEST_CONFIG="${TMP_DIR}/test_config.cfg"
  local lSANITIZED_CONFIG="${TMP_DIR}/sanitized_config.cfg"

  cat >"${lTEST_CONFIG}" <<'EOF'
CONFIG_ABC=value
CONFIG_ESC_PAREN="$\(shell touch /tmp/x)"
CONFIG_ESC_DOUBLE="$\\(shell touch /tmp/x)"
CONFIG_ESC_BRACE="$\{HOME\}"
CONFIG_ESC_BACKTICK="\`whoami\`"
CONFIG_PLAIN_PAREN="$(shell touch /tmp/x)"
CONFIG_PLAIN_BRACE="${HOME}"
CONFIG_PLAIN_BACKTICK="`whoami`"
CONFIG_BACKSLASH="console=ttyS0 root=\"/dev/sda1\" path\\name (test)"
CONFIG_VALID=something
EOF

  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  run sanitize_kernel_config "${lTEST_CONFIG}" "${lSANITIZED_CONFIG}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Removed 7 lines with potential shell injection"* ]]

  [ "$(wc -l <"${lSANITIZED_CONFIG}")" -eq 3 ]
  grep -q "CONFIG_ABC=value" "${lSANITIZED_CONFIG}"
  grep -q "CONFIG_VALID=something" "${lSANITIZED_CONFIG}"
  grep -qF 'CONFIG_BACKSLASH="console=ttyS0 root=\"/dev/sda1\" path\\name (test)"' "${lSANITIZED_CONFIG}"
  run ! grep -q 'CONFIG_ESC_' "${lSANITIZED_CONFIG}"
  run ! grep -q 'CONFIG_PLAIN_' "${lSANITIZED_CONFIG}"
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

@test "sanitize_shell_input removes command injection characters" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"

  local lINPUT=""
  local lSANITIZED=""

  lINPUT="test; rm -rf /"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "testrm-rf/" ]

  lINPUT="test\$(cat /etc/passwd)"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "testcat/etc/passwd" ]

  lINPUT="test\`whoami\`"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "testwhoami" ]

  lINPUT="test$(printf '\n')newline"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "testnewline" ]

  lINPUT=$'test\nnewline'
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "testnewline" ]

  lINPUT="valid_name-123.conf"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "valid_name-123.conf" ]

  lINPUT="path/to/file.sh"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "path/to/file.sh" ]

  lINPUT="ip with spaces"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "ipwithspaces" ]

  lINPUT=$'tab\there'
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "tabhere" ]
}

@test "sanitize_shell_input handles edge cases" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"

  local lINPUT=""
  local lSANITIZED=""

  lINPUT=""
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ -z "${lSANITIZED}" ]

  lINPUT="!!!@@@"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ -z "${lSANITIZED}" ]

  lINPUT="a;b;c\$(d)\`e\`"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "abcde" ]

  lINPUT="mixed_VALID-name.123/path"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "mixed_VALID-name.123/path" ]
}

@test "L10 network identification sanitizes command injection in interface names" {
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

  local lMARKER="${TMP_DIR}/l10_ifname_rce_marker"
  cat >"${LOG_PATH_MODULE}/qemu.initial.serial.log" <<EOF
[    1.000000] __inet_insert_ifa[PID: 139 (ifconfig)]: device:br0 ifa:0xc0a80001
[    1.100000] br_add_if[PID: 246 (brctl)]: br:br0 dev:eth0\$(touch\${IFS}${lMARKER})
[    1.200000] br_add_if[PID: 247 (brctl)]: br:br0 dev:eth1
EOF

  get_networking_details_emulation "test_img"
  [ "${#IPS_INT_VLAN[@]}" -gt 0 ]

  local lCFG=""
  local lFOUND_VALID_IFACE=0
  echo "=== IPS_INT_VLAN contents ===" >&3
  for lCFG in "${IPS_INT_VLAN[@]}"; do
    echo "CFG: ${lCFG}" >&3
    [[ "${lCFG}" != *'$('* ]]
    if [[ "${lCFG}" == *";eth1;NONE;bridge" ]]; then
      lFOUND_VALID_IFACE=1
    fi
    setup_network_emulation "${lCFG}"
  done
  [ "${lFOUND_VALID_IFACE}" -eq 1 ]
  sleep 0.2
  [ ! -e "${lMARKER}" ]
}

@test "sanitize_shell_input preserves valid characters for network configs" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"

  local lINPUT=""
  local lSANITIZED=""

  lINPUT="192.168.1.1"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "192.168.1.1" ]

  lINPUT="eth0.100"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "eth0.100" ]

  lINPUT="br-lan"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "br-lan" ]

  lINPUT="tap0"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "tap0" ]

  lINPUT="1234"
  lSANITIZED="$(sanitize_shell_input "${lINPUT}")"
  [ "${lSANITIZED}" = "1234" ]
}

@test "reset_network_emulation sanitizes HOSTNETDEV_0 and TAPDEV_0 before write_script_exec" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"

  print_output() { :; }
  pkill() { :; }
  ip() { :; }

  local lMARKER_HOST="${TMP_DIR}/reset_net_host_rce"
  local lMARKER_TAP="${TMP_DIR}/reset_net_tap_rce"

  export RESTART=0
  export HOSTNETDEV_0="tap0;touch ${lMARKER_HOST}"
  export TAPDEV_0="tap0\$(touch\${IFS}${lMARKER_TAP})"
  printf '#!/bin/bash -p\n' >"${ARCHIVE_PATH}/run.sh"

  reset_network_emulation "img\$(touch\${IFS}${lMARKER_TAP})" 1
  sleep 0.2

  [ ! -e "${lMARKER_HOST}" ]
  [ ! -e "${lMARKER_TAP}" ]
  run ! grep -F ';touch' "${ARCHIVE_PATH}/run.sh"
  run ! grep -F '$(' "${ARCHIVE_PATH}/run.sh"
}

@test "reset_network_emulation preserves valid TAP and VLAN device names" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"

  print_output() { :; }
  pkill() { :; }
  ip() { :; }

  export RESTART=0
  export TAPDEV_0="tap42_0"
  export HOSTNETDEV_0="tap42_0.200"
  printf '#!/bin/bash -p\n' >"${ARCHIVE_PATH}/run.sh"

  reset_network_emulation "firmware_img" 0

  grep -q "ip route flush dev tap42_0.200" "${ARCHIVE_PATH}/run.sh"
  grep -q "ip link set tap42_0 down" "${ARCHIVE_PATH}/run.sh"
  grep -q "ip link delete tap42_0.200" "${ARCHIVE_PATH}/run.sh"
  grep -q "ip tuntap del dev tap42_0 mode tap" "${ARCHIVE_PATH}/run.sh"
}

@test "L10 service and port extraction sanitizes forged serial log entries" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=modules/L10_system_emulation.sh
  source "${MOD_DIR}/L10_system_emulation.sh"

  print_output() { :; }
  print_ln() { :; }
  sub_module_title() { :; }
  color_qemu_log() { :; }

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

  cat >"${LOG_PATH_MODULE}/qemu.initial.serial.log" <<'EOF'
[    1.000000] inet_bind[PID: 101 (httpd)]: proto:SOCK_STREAM, port:80
[    1.100000] inet_bind[PID: 102 (evil;rm -rf /)]: proto:SOCK_STREAM, port:8080$(id)
[    1.200000] inet_bind[PID: 103 (dnsmasq)]: proto:SOCK_DGRAM, port:53`id`
EOF

  get_networking_details_emulation "test_img"

  local lENTRY=""
  for lENTRY in "${SERVICES_STARTUP[@]}" "${TCP_SERVICES_STARTUP[@]}" "${UDP_SERVICES_STARTUP[@]}"; do
    [[ "${lENTRY}" != *';'* ]]
    [[ "${lENTRY}" != *'$('* ]]
    [[ "${lENTRY}" != *'`'* ]]
  done
  printf '%s\n' "${SERVICES_STARTUP[@]}" | grep -qx "httpd"
  printf '%s\n' "${TCP_SERVICES_STARTUP[@]}" | grep -qx "80"
}

@test "nvram_searcher_emulation sanitizes forged NVRAM keys" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=modules/L10_system_emulation.sh
  source "${MOD_DIR}/L10_system_emulation.sh"

  print_output() { :; }

  mkdir -p "${LOG_PATH_MODULE}/nvram"
  local lSAMPLE="${TMP_DIR}/nvram_defaults.txt"
  printf 'lan_ipaddr=192.168.0.1\n' >"${lSAMPLE}"

  export NVRAMS=("lan_ipaddr" "bad;key\$(id)\`whoami\`")

  nvram_searcher_emulation "${lSAMPLE}"

  [ -f "${LOG_PATH_MODULE}/nvram/nvram_keys.log" ]
  grep -qx "lan_ipaddr" "${LOG_PATH_MODULE}/nvram/nvram_keys.log"
  run ! grep -F ';key' "${LOG_PATH_MODULE}/nvram/nvram_keys.log"
  run ! grep -F '$(' "${LOG_PATH_MODULE}/nvram/nvram_keys.log"
  run ! grep -F '`' "${LOG_PATH_MODULE}/nvram/nvram_keys.log"
}
