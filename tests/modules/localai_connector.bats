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
  # shellcheck source=helpers/helpers_emba_defaults.sh
  source "${HELP_DIR}/helpers_emba_defaults.sh"
  # shellcheck source=modules/Q03_localai_connector.sh
  source "${MOD_DIR}/Q03_localai_connector.sh"
  set_defaults
  export LOCAL_AI_IP="192.0.2.1"
}

teardown() {
  teardown_emba_test_env
}

@test "local_ai_api_url preserves the default endpoint" {
  result="$(local_ai_api_url "models")"
  [ "${result}" = "http://192.0.2.1:8080/v1/models" ]
}

@test "configuration template preserves the scan profile AI mode" {
  export AI_OPTION=2
  # shellcheck source=config/ai_config.env.template
  source "${CONFIG_DIR}/ai_config.env.template"

  [ "${AI_OPTION}" -eq 2 ]
  result="$(local_ai_api_url "models")"
  [ "${result}" = "http://192.168.111.1:8080/v1/models" ]
}

@test "local_ai_api_url uses configured endpoint components" {
  result="$(LOCAL_AI_SCHEME="https" LOCAL_AI_PORT="9443" LOCAL_AI_API_ENDPOINT="/custom" local_ai_api_url "chat/completions")"
  [ "${result}" = "https://192.0.2.1:9443/custom/chat/completions" ]
}

@test "local_ai_api_url normalizes endpoint separators" {
  result="$(LOCAL_AI_API_ENDPOINT="custom/" local_ai_api_url "/models")"
  [ "${result}" = "http://192.0.2.1:8080/custom/models" ]
}

@test "generate_prompt_binary adds the S12 protection details of the analysed binary" {
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  print_output() { :; }

  # set_defaults in setup() points LOG_DIR into the EMBA directory - use a temporary one
  LOG_DIR="$(mktemp -d /tmp/emba_test_XXXXXX)"
  export LOG_DIR
  export CSV_DIR="${LOG_DIR}/csv_logs"
  mkdir -p "${CSV_DIR}"

  # provides AI_MAX_CHARS_TO_ANALYSE for the prompt generation
  # shellcheck source=config/ai_config.env.template
  source "${CONFIG_DIR}/ai_config.env.template"
  export AI_PROMPT_DIR="${LOG_DIR}/q03_localai_connector/ai_prompt"
  export P99_LOG="${LOG_DIR}/p99_prepare_analyzer.txt"
  export S24_CSV_LOG="${CSV_DIR}/s24_kernel_bin_identifier.csv"
  export S12_CSV_LOG="${CSV_DIR}/s12_binary_protection.csv"
  mkdir -p "${AI_PROMPT_DIR}"

  # S12 writes the checksec results with write_csv_log - every row ends with the ; separator
  export LOG_FILE_NAME="s12_binary_protection.txt"
  write_csv_log "RELRO" "STACK CANARY" "NX" "PIE" "RPATH" "RUNPATH" "Symbols" "FORTIFY" "Fortified" "Fortifiable" "FILE"
  write_csv_log "Full RELRO;Canary found;NX disabled;PIE enabled;No RPATH;No RUNPATH;87 Symbols;Yes;2;3;/firmware/usr/sbin/busybox_helper"
  write_csv_log "Partial RELRO;No Canary found;NX enabled;No PIE;No RPATH;No RUNPATH;No Symbols;No;0;3;/firmware/bin/busybox"

  local lSCRIPT_PATH="${LOG_DIR}/s16_ghidra_decompile_checks/haruspex_busybox/main.c"
  mkdir -p "$(dirname "${lSCRIPT_PATH}")"
  printf 'int main(int argc, char **argv)\n{\n  return 0;\n}\n' >"${lSCRIPT_PATH}"

  generate_prompt_binary "${lSCRIPT_PATH}"

  local lPROMPT_FILE="${AI_PROMPT_DIR}/prompt_localai_busybox_main.txt"
  [ -f "${lPROMPT_FILE}" ]
  grep -F -q "RELRO security setting: Partial RELRO." "${lPROMPT_FILE}"
  grep -F -q "Stack Canaries security setting: No Canary found." "${lPROMPT_FILE}"
  grep -F -q "NX security setting: NX enabled." "${lPROMPT_FILE}"
  grep -F -q "The original binary has no symbols included." "${lPROMPT_FILE}"
}
