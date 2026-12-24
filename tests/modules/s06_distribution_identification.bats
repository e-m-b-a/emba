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
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=modules/S06_distribution_identification.sh
  source "${MOD_DIR}/S06_distribution_identification.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "run_distri_identifier_pattern executes config grep command" {
  local lID_FILE="${TMP_DIR}/os-release"
  cat >"${lID_FILE}" <<'EOF'
ID=openwrt
VERSION_ID=23.05.2
EOF

  local lOUT
  lOUT="$(run_distri_identifier_pattern "grep -a -o -E -e '^ID=.*' -e '^VERSION_ID=.*'" "${lID_FILE}")"

  [[ "${lOUT}" == *"ID=openwrt"* ]]
  [[ "${lOUT}" == *"VERSION_ID=23.05.2"* ]]
}

@test "normalize_distri_identifier applies configured transform pipeline" {
  local lOUT
  lOUT="$(normalize_distri_identifier "ID=openwrt VERSION_ID=23.05.2" "sed 's/VERSION_ID=//g' | sed 's/ID=//g'")"

  [ "${lOUT}" = "openwrt 23.05.2" ]
}

@test "run_distri_identifier_pattern returns empty output for missing inputs" {
  local lOUT

  lOUT="$(run_distri_identifier_pattern "" "${TMP_DIR}/os-release")"
  [ -z "${lOUT}" ]

  lOUT="$(run_distri_identifier_pattern "grep -a ID=" "")"
  [ -z "${lOUT}" ]
}

@test "get_csv_rule_distri maps a QNX Neutrino release" {
  local lOUT
  lOUT="$(get_csv_rule_distri "QNX Neutrino 6.5.0-sp1")"

  [ "${lOUT}" = ":qnx:neutrino_rtos:6.5.0-sp1" ]
}

@test "get_csv_rule_distri maps a dotted Ubuntu VERSION_ID" {
  local lOUT
  # os-release and lsb-release use 22.04, not 22,04
  lOUT="$(get_csv_rule_distri "ubuntu 22.04")"

  [ "${lOUT}" = ":ubuntu_linux:ubuntu:22.04" ]
}

@test "os-release Ubuntu identification produces the Ubuntu CSV rule" {
  local lCONFIG=""
  local lPATTERN=""
  local lSED_COMMAND=""
  local lOUT=""
  lCONFIG="$(grep "^os-release-Linux;" "${CONFIG_DIR}/distri_id.cfg" | head -1)"
  lPATTERN="$(cut -d ';' -f3 <<<"${lCONFIG}")"
  lSED_COMMAND="$(cut -d ';' -f4 <<<"${lCONFIG}")"
  printf 'ID=ubuntu\nVERSION_ID="22.04"\n' >"${TMP_DIR}/os-release"

  lOUT="$(run_distri_identifier_pattern "${lPATTERN}" "${TMP_DIR}/os-release")"
  lOUT="${lOUT//$'\n'/ }"
  lOUT="${lOUT//\"/}"
  lOUT="$(normalize_distri_identifier "${lOUT}" "${lSED_COMMAND}")"
  lOUT="$(get_csv_rule_distri "${lOUT}")"

  [ "${lOUT}" = ":ubuntu_linux:ubuntu:22.04" ]
}

@test "QNX distri_id.cfg entry extracts the release from an IFS binary" {
  local lCONFIG=""
  local lPATTERN=""
  local lSED_COMMAND=""
  local lOUT=""
  lCONFIG="$(grep "^QNX;" "${CONFIG_DIR}/distri_id.cfg" | head -1)"
  lPATTERN="$(cut -d ';' -f3 <<<"${lCONFIG}")"
  lSED_COMMAND="$(cut -d ';' -f4 <<<"${lCONFIG}")"
  printf 'nto-qnx6.5.0-sp1 target\n' >"${TMP_DIR}/libc.so"

  lOUT="$(run_distri_identifier_pattern "${lPATTERN}" "${TMP_DIR}/libc.so")"
  lOUT="$(normalize_distri_identifier "${lOUT}" "${lSED_COMMAND}")"

  [ "${lOUT}" = "QNX Neutrino 6.5.0-sp1" ]
}
