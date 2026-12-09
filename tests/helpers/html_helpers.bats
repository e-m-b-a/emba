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
  [ "$(grep -c -F '<a id="aianalysisforgettycommatservice">AI analysis for getty&commat;.service</a>' "${lHTML_FILE}")" -eq 1 ]
  [ "$(grep -c -F 'href="#aianalysisforgettycommatservice" title="#aianalysisforgettycommatservice" >AI analysis for getty&commat;.service</a>' "${lHTML_FILE}")" -eq 1 ]
}

@test "strip_color_tags handles bold ANSI codes" {
  result="$(strip_color_tags $'\033[1mBOLD\033[0m')"
  [ "${result}" = "BOLD" ]
}
