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
# Author(s): Mihai Macarie

# shellcheck disable=SC1091,SC2034,SC2317

load ../setup.bash

setup() {
  setup_emba_test_env
  source "${HELP_DIR}/helpers_emba_path.sh"
  source "${HELP_DIR}/helpers_emba_prepare.sh"
  source "${MOD_DIR}/P50_binwalk_extractor.sh"

  export FIRMWARE_PATH_BAK="${TMP_DIR}/fw.bin"
  export LOG_PATH_MODULE="${LOG_DIR}/p50_binwalk_extractor"
  export CAPTURE_FILE="${TMP_DIR}/p50-populate-capture"
  export END_FILE="${TMP_DIR}/p50-module-end"
  export RTOS=1
  export UEFI_VERIFIED=0
  export DJI_DETECTED=0
  export WINDOWS_EXE=0
  export BINWALK_DISABLE=0
  export FULL_EMULATION=0

  touch "${FIRMWARE_PATH_BAK}"

  module_log_init() { :; }
  module_title() { :; }
  pre_module_reporter() { :; }
  sub_module_title() { :; }
  print_output() { :; }
  print_ln() { :; }
  write_module_log_entry() { :; }
  detect_root_dir_helper() { :; }
  linux_basic_identification() { printf '0\n'; }
  binwalker_matryoshka() {
    mkdir -p "${2}"
    printf 'first' >"${2}/first.bin"
    printf 'second' >"${2}/line"$'\n'"break.bin"
    printf 'raw' >"${2}/ignored.raw"
  }
  populate_p99_backend() {
    printf '%s;%s\n' "$2" "$3" >"${CAPTURE_FILE}"
    while IFS= read -r -d '' lFILE; do
      printf '%q\n' "${lFILE}" >>"${CAPTURE_FILE}"
    done <"$1"
  }
  module_end_log() { printf '%s\n' "$2" >"${END_FILE}"; }
}

teardown() {
  teardown_emba_test_env
}

@test "P50 populates the binwalk backend through the bounded batched worker pool and skips raw files" {
  P50_binwalk_extractor

  [ "$(sed -n '1p' "${CAPTURE_FILE}")" = "P50_binwalk_extractor;2" ]
  [ "$(wc -l <"${CAPTURE_FILE}")" -eq 3 ]
  grep -Fqx "$(printf '%q' "${LOG_DIR}/firmware/binwalk_extracted/first.bin")" "${CAPTURE_FILE}"
  grep -Fqx "$(printf '%q' "${LOG_DIR}/firmware/binwalk_extracted/line_break.bin")" "${CAPTURE_FILE}"
  [ "$(<"${END_FILE}")" -eq 2 ]
}

@test "P50 reports zero files when the binwalk extraction directory is missing" {
  binwalker_matryoshka() { :; }

  P50_binwalk_extractor

  [ ! -e "${CAPTURE_FILE}" ]
  [ "$(<"${END_FILE}")" -eq 0 ]
}

@test "P50 backend failure stops identification and module completion" {
  populate_p99_backend() { return 27; }
  linux_basic_identification() { touch "${CAPTURE_FILE}"; }
  module_end_log() { touch "${END_FILE}"; }

  run P50_binwalk_extractor

  [ "${status}" -eq 27 ]
  [ ! -e "${CAPTURE_FILE}" ]
  [ ! -e "${END_FILE}" ]
}
