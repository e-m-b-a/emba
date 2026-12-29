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

@test "generate_report_file escapes @ from the log content" {
  print_debug() { :; }
  wait_for_pid() { :; }
  export ABS_HTML_PATH="${LOG_DIR}/html-report"
  local lREPORT_FILE="${LOG_DIR}/s50_authentication_check.txt"
  local lHTML_FILE="${ABS_HTML_PATH}/s50_authentication_check.html"
  mkdir -p "${ABS_HTML_PATH}"

  printf '%s\n' "[*] contact root@localhost" >"${lREPORT_FILE}"

  cd "${INVOCATION_PATH}"
  generate_report_file "${lREPORT_FILE}"

  grep -q -F 'contact root&commat;localhost' "${lHTML_FILE}"
  [ "$(grep -c -F 'root@localhost' "${lHTML_FILE}")" -eq 0 ]
}

@test "generate_report_file links urls with special characters literally" {
  print_debug() { :; }
  wait_for_pid() { :; }
  disable_strict_mode() { :; }
  enable_strict_mode() { :; }
  export ABS_HTML_PATH="${LOG_DIR}/html-report"
  local lREPORT_FILE="${LOG_DIR}/s50_authentication_check.txt"
  local lHTML_FILE="${ABS_HTML_PATH}/s50_authentication_check.html"
  local lURL='http:&#x2F;&#x2F;user&commat;host&#x2F;a+b?x=1&amp;y=2'
  mkdir -p "${ABS_HTML_PATH}"

  printf '%s\n' "[*] see http://user@host/a+b?x=1&y=2 for details" >"${lREPORT_FILE}"

  cd "${INVOCATION_PATH}"
  generate_report_file "${lREPORT_FILE}"

  grep -q -F "see <a href=\"${lURL}\" title=\"${lURL}\" target=\"_blank\" >${lURL}</a> for details" "${lHTML_FILE}"
}

# see https://github.com/e-m-b-a/emba/issues/2285
@test "add_link_tags does not execute sed commands from the log content" {
  print_debug() { :; }
  wait_for_pid() { :; }
  disable_strict_mode() { :; }
  enable_strict_mode() { :; }
  export ABS_HTML_PATH="${LOG_DIR}/html-report"
  local lREPORT_FILE="${LOG_DIR}/s22_php_check.txt"
  local lHTML_FILE="${ABS_HTML_PATH}/s22_php_check.html"
  local lRAW_FILE="${TMP_DIR}/raw.html"
  local lMARKER="${TMP_DIR}/marker"
  mkdir -p "${ABS_HTML_PATH}/err"

  # the urls can't include spaces -> we use a command without parameters
  printf '#!/bin/sh\ntouch %s_url\n' "${lMARKER}" >"${TMP_DIR}/payload.sh"
  chmod +x "${TMP_DIR}/payload.sh"

  printf '%s\n' \
    "[*] module reference" \
    "[REF] s25#@;e touch ${lMARKER}_module;: " \
    "@;e touch ${lMARKER}_external;#@" \
    "[REF] http://x" \
    "[*] http://a@b@;e${TMP_DIR}/payload.sh;#x" \
    "[ANC] @;e touch ${lMARKER}_anchor;: " \
    "[*] Exploit (Snyk: SNYK-@;e${TMP_DIR}/payload.sh;#x )" \
    "[*] Exploit (PSS: 1/@;e${TMP_DIR}/payload.sh;#x.html )" >"${lREPORT_FILE}"

  cd "${INVOCATION_PATH}"
  generate_report_file "${lREPORT_FILE}"

  [ -z "$(find "${TMP_DIR}" -name "marker*")" ]
  grep -q -F 'href="./s25_kernel_check.html#anchor_' "${lHTML_FILE}"
  [ "$(grep -c -F '@;e' "${lHTML_FILE}")" -eq 0 ]

  # add_link_tags has to be safe on its own - without the @ escaping of generate_report_file
  sed -e 's@^@<pre>@ ; s@$@</pre>@' "${lREPORT_FILE}" >"${lRAW_FILE}"
  add_link_tags "${lRAW_FILE}" "s22_php_check.html"

  [ -z "$(find "${TMP_DIR}" -name "marker*")" ]
  # all links are inserted without a sed error
  [ -z "$(find "${ABS_HTML_PATH}/err" -type f)" ]
}
