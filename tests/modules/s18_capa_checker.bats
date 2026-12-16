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
print_error() { :; }
print_path() { printf "%s\n" "${1:-}"; }

setup() {
  setup_emba_test_env
  # shellcheck source=modules/S18_capa_checker.sh
  source "${MOD_DIR}/S18_capa_checker.sh"

  export P99_CSV_LOG="${CSV_DIR}/p99_prepare_analyzer.csv"
  export LOG_PATH_MODULE="${LOG_DIR}/s18_capa_checker"
  export CAPA_ARGS_LOG="${TMP_DIR}/capa_args.log"
  mkdir -p "${LOG_PATH_MODULE}"

  # capa stub: records the --os option it was called with and reports no capabilities
  export EXT_DIR="${TMP_DIR}/external"
  mkdir -p "${EXT_DIR}"
  cat >"${EXT_DIR}/capa" <<'EOT'
#!/bin/bash
printf "%s\n" "${2:-}" >>"${CAPA_ARGS_LOG}"
echo "no capabilities found"
EOT
  chmod +x "${EXT_DIR}/capa"
}

teardown() {
  teardown_emba_test_env
}

@test "capa_runner_fct uses the windows os for a PE32 binary whose path is a prefix of an ELF entry" {
  # /fw/app/tool.so sorts before /fw/app/tool and would be taken by a prefix match
  cat >"${P99_CSV_LOG}" <<'EOT'
P99_prepare_analyzer;/fw/app/tool.so;ELF32;LSB;Intel 80386;0;x86;ELF 32-bit LSB shared object, Intel 80386;md5so;
P99_prepare_analyzer;/fw/app/tool;NA;NA;NA;NA;NA;PE32 executable (console) Intel 80386, for MS Windows;md5pe;
EOT

  capa_runner_fct "/fw/app/tool"

  [ "$(cat "${CAPA_ARGS_LOG}")" = "windows" ]
}

@test "capa_runner_fct handles binary paths with regex characters" {
  cat >"${P99_CSV_LOG}" <<'EOT'
P99_prepare_analyzer;/fw/app/setup[1].exe;NA;NA;NA;NA;NA;PE32 executable (GUI) Intel 80386, for MS Windows;md5pe;
EOT

  capa_runner_fct "/fw/app/setup[1].exe"

  [ "$(cat "${CAPA_ARGS_LOG}")" = "windows" ]
}

@test "capa_runner_fct does not take a file type found in another path as the binary type" {
  # ELF is only part of the path of a text file next to the PE32 binary
  cat >"${P99_CSV_LOG}" <<'EOT'
P99_prepare_analyzer;/fw/app/tool;NA;NA;NA;NA;NA;PE32+ executable (console) x86-64, for MS Windows;md5pe;
P99_prepare_analyzer;/fw/app/tool_ELF_notes.txt;NA;NA;NA;NA;NA;ASCII text;md5txt;
EOT

  capa_runner_fct "/fw/app/tool"

  [ "$(cat "${CAPA_ARGS_LOG}")" = "windows" ]
}

@test "capa_runner_fct uses the linux os for an Intel ELF binary" {
  cat >"${P99_CSV_LOG}" <<'EOT'
P99_prepare_analyzer;/fw/bin/busybox;ELF32;LSB;Intel 80386;0;x86;ELF 32-bit LSB executable, Intel 80386;md5elf;
EOT

  capa_runner_fct "/fw/bin/busybox"

  [ "$(cat "${CAPA_ARGS_LOG}")" = "linux" ]
}

@test "capa_runner_fct skips binaries without a P99 entry" {
  cat >"${P99_CSV_LOG}" <<'EOT'
P99_prepare_analyzer;/fw/bin/busybox;ELF32;LSB;Intel 80386;0;x86;ELF 32-bit LSB executable, Intel 80386;md5elf;
EOT

  capa_runner_fct "/fw/bin/busy"

  [ ! -f "${CAPA_ARGS_LOG}" ]
}
