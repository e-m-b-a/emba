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
  source "${HELP_DIR}/helpers_emba_html_generator.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "strip_color_tags removes ANSI color codes" {
  result="$(strip_color_tags $'\033[0;32mhello\033[0m')"
  [ "${result}" = "hello" ]
}

@test "strip_color_tags handles plain text" {
  result="$(strip_color_tags "plain text")"
  [ "${result}" = "plain text" ]
}

@test "strip_color_tags removes multiple color codes" {
  result="$(strip_color_tags $'\033[0;31mERROR\033[0m: \033[0;32mOK\033[0m')"
  [ "${result}" = "ERROR: OK" ]
}

@test "strip_color_tags removes control characters" {
  result="$(strip_color_tags $'line1\007line2')"
  [ "${result}" = "line1line2" ]
}

@test "strip_color_tags handles empty input" {
  result="$(strip_color_tags "")"
  [ -z "${result}" ]
}

@test "escape_sed_pattern and escape_sed_replacement keep a title literal in sed -E" {
  local lTITLE='Users with UID zero (0) [*] a.b+c? x|y {1} ^$ &amp; \ @'
  result="$(sed -E "s@$(escape_sed_pattern "${lTITLE}")@<$(escape_sed_replacement "${lTITLE}")>@" <<<"pre ${lTITLE} post")"
  [ "${result}" = "pre <${lTITLE}> post" ]
}

@test "generate_report_file anchors module and sub-module titles with regex characters" {
  print_debug() { :; }
  wait_for_pid() { :; }
  add_link_to_index() { :; }
  export ABS_HTML_PATH="${LOG_DIR}/html-report"
  local lREPORT_FILE="${LOG_DIR}/s13_weak_func_check.txt"
  local lHTML_FILE="${ABS_HTML_PATH}/s13_weak_func_check.html"
  local lSUB_TITLE=""
  mkdir -p "${ABS_HTML_PATH}"

  printf '\n%s\n%s\n' $'[\033[0;34m+\033[0m] \033[0;36m\033[1mCheck binaries for weak functions (intense)\033[0m' \
    $'\033[1m=================================================================\033[0m' >"${lREPORT_FILE}"
  for lSUB_TITLE in "PHP script vulnerabilities (progpilot)" "Query NIS and NIS+ authentication support" \
    "AI analysis for getty@.service"; do
    printf '\n%s\n%s\n[*] some result\n' $'\033[0;34m==>\033[0m \033[0;36m'"${lSUB_TITLE}"$'\033[0m' \
      "-----------------------------------------------------------------" >>"${lREPORT_FILE}"
  done

  cd "${INVOCATION_PATH}"
  generate_report_file "${lREPORT_FILE}"

  # the navigation links to these anchors - they were missing as the titles were used as regex
  [ "$(grep -c '<a id="check_binaries_for_weak_functions_(intense)">Check binaries for weak functions (intense)</a>' "${lHTML_FILE}")" -eq 1 ]
  [ "$(grep -c '<a id="phpscriptvulnerabilitiesprogpilot">PHP script vulnerabilities (progpilot)</a>' "${lHTML_FILE}")" -eq 1 ]
  [ "$(grep -c '<a id="querynisandnisauthenticationsupport">Query NIS and NIS+ authentication support</a>' "${lHTML_FILE}")" -eq 1 ]
  # @ is stored as &commat; - the & must not be expanded to the matched text in the anchor or in the navigation
  [ "$(grep -c -F '<a id="aianalysisforgetty&commat;service">AI analysis for getty&commat;.service</a>' "${lHTML_FILE}")" -eq 1 ]
  [ "$(grep -c -F 'href="#aianalysisforgetty&commat;service" title="#aianalysisforgetty&commat;service" >AI analysis for getty&commat;.service</a>' "${lHTML_FILE}")" -eq 1 ]
}

@test "strip_color_tags handles bold ANSI codes" {
  result="$(strip_color_tags $'\033[1mBOLD\033[0m')"
  [ "${result}" = "BOLD" ]
}

@test "generate_report_file anchors a repeated sub-module title only once" {
  print_debug() { :; }
  wait_for_pid() { :; }
  export ABS_HTML_PATH="${LOG_DIR}/html-report"
  local lREPORT_FILE="${LOG_DIR}/p35_uefi_extractor.txt"
  local lHTML_FILE="${ABS_HTML_PATH}/p35_uefi_extractor.html"
  local lSEPARATOR="-----------------------------------------------------------------"
  local lFILE_ID=""
  mkdir -p "${ABS_HTML_PATH}"

  # P35 prints the "UEFI firmware-parser analysis" sub-module title for every analysed UEFI file
  for lFILE_ID in 1 2 3; do
    printf '\n%s\n%s\n[*] Analysed UEFI file %s\n' \
      $'\033[0;34m==>\033[0m \033[0;36mUEFI firmware-parser analysis\033[0m' "${lSEPARATOR}" "${lFILE_ID}" >>"${lREPORT_FILE}"
  done

  cd "${INVOCATION_PATH}"
  generate_report_file "${lREPORT_FILE}"

  # one anchor per title line (the anchor was nested once more for every duplicate) and one navigation link
  [ "$(grep -o 'id="uefifirmwareparseranalysis"' "${lHTML_FILE}" | wc -l)" -eq 3 ]
  [ "$(grep -c '<a id="uefifirmwareparseranalysis">UEFI firmware-parser analysis</a>' "${lHTML_FILE}")" -eq 3 ]
  [ "$(grep -o 'href="#uefifirmwareparseranalysis"' "${lHTML_FILE}" | wc -l)" -eq 1 ]
}

@test "generate_report_file keeps HTML-escaped URLs intact" {
  print_debug() { :; }
  wait_for_pid() { :; }
  add_link_to_index() { :; }
  disable_strict_mode() { :; }
  enable_strict_mode() { :; }
  export ABS_HTML_PATH="${LOG_DIR}/html-report"
  export STRICT_MODE=0
  local lREPORT_FILE="${LOG_DIR}/s50_authentication_check.txt"
  local lHTML_FILE="${ABS_HTML_PATH}/s50_authentication_check.html"
  local lPLAIN_URL="https://example.com/plain"
  local lAT_URL="http://user@example.com/login"
  mkdir -p "${ABS_HTML_PATH}/err"

  printf '\n%s\n%s\n[*] see %s\n[*] contact %s\n' \
    $'[\033[0;34m+\033[0m] \033[0;36m\033[1mCheck users\033[0m' \
    $'\033[1m=================================================================\033[0m' \
    "${lPLAIN_URL}" "${lAT_URL}" >"${lREPORT_FILE}"

  cd "${INVOCATION_PATH}"
  generate_report_file "${lREPORT_FILE}"

  # escape_html_attribute encodes / as &#x2F; and @ as &commat;. Those values are
  # inserted into sed replacements, so an unescaped & used to expand to the URL.
  grep -Fq "href=\"$(escape_html_attribute "${lPLAIN_URL}")\"" "${lHTML_FILE}"
  grep -Fq ">$(escape_html_attribute "${lPLAIN_URL}")</a>" "${lHTML_FILE}"
  grep -Fq "href=\"$(escape_html_attribute "${lAT_URL}")\"" "${lHTML_FILE}"
  grep -Fq ">$(escape_html_attribute "${lAT_URL}")</a>" "${lHTML_FILE}"
  [ "$(grep -c -F "LINK#x2F;" "${lHTML_FILE}" || true)" -eq 0 ]
}
