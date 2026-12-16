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

print_output() { :; }
write_log() { printf '%s\n' "${1:-}" >>"${2:-${LOG_FILE}}"; }

write_csv_log() {
  printf '%s;' "$@" >>"${LOG_DIR}/s118_verified.csv"
  printf '\n' >>"${LOG_DIR}/s118_verified.csv"
}

setup() {
  setup_emba_test_env
  # shellcheck source=modules/S118_busybox_verifier.sh
  source "${MOD_DIR}/S118_busybox_verifier.sh"

  export LOG_PATH_MODULE="${LOG_DIR}/s118_busybox_verifier"
  export NVD_DIR="${LOG_DIR}/nvd"
  export ORANGE_=""
  export NC_=""
  mkdir -p "${LOG_PATH_MODULE}" "${NVD_DIR}/CVE-2099/CVE-2099-12xxx"
}

teardown() {
  teardown_emba_test_env
}

write_nvd_summary() {
  jq -n --arg summary "${1}" '{descriptions: [{lang: "en", value: $summary}]}' >"${NVD_DIR}/CVE-2099/CVE-2099-12xxx/CVE-2099-12345.json"
}

@test "S118 does not verify the which applet from a summary with ', which allows'" {
  write_nvd_summary "A heap overflow in the tar applet, which allows attackers to execute code."
  BB_VERIFIED_APPLETS=("tar" "which")

  busybox_vuln_testing_threader "a,b,CVE-2099-12345" 1 1 ":busybox:busybox:1.30.1"

  run cat "${LOG_DIR}/s118_verified.csv"
  [[ "${output}" == *";tar;CVE-2099-12345;"* ]]
  [[ "${output}" != *";which;CVE-2099-12345;"* ]]
}

@test "S118 still verifies the which applet when the summary is about it" {
  write_nvd_summary "A buffer overflow in the which applet allows local users to crash the shell."
  BB_VERIFIED_APPLETS=("which")

  busybox_vuln_testing_threader "a,b,CVE-2099-12345" 1 1 ":busybox:busybox:1.30.1"

  run cat "${LOG_DIR}/s118_verified.csv"
  [[ "${output}" == *";which;CVE-2099-12345;"* ]]
}
