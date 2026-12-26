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

module_log_init() {
  export LOG_PATH_MODULE="${LOG_DIR}/s27_perl_check"
  mkdir -p "${LOG_PATH_MODULE}"
  LOG_FILE="${LOG_DIR}/s27_perl_check.txt"
}

module_end_log() { :; }
module_title() { :; }
pre_module_reporter() { :; }
print_output() { printf '%s\n' "${1:-}" >>"${LOG_FILE}"; }
print_error() { :; }
print_path() { printf '%s' "${1:-}"; }
orange() { printf '%s' "${1:-}"; }
indent() { printf '%s' "${1:-}"; }
strip_color_codes() { printf '%s' "${1:-}"; }
store_kill_pids() { :; }
max_pids_protection() { :; }
wait_for_pid() { wait; }

write_log() {
  printf '%b\n' "${1:-}" >>"${2:-${LOG_FILE}}"
}

write_csv_log() {
  local lCSV_LINE=""
  printf -v lCSV_LINE '%s;' "$@"
  printf '%s\n' "${lCSV_LINE}" >>"${CSV_CAPTURE_FILE}"
}

copy_and_link_file() {
  if ! [[ -f "${2}" ]]; then
    cp "${1}" "${2}" 2>/dev/null || true
  fi
}

setup() {
  setup_emba_test_env
  # shellcheck source=modules/S27_perl_check.sh
  source "${MOD_DIR}/S27_perl_check.sh"

  export CSV_CAPTURE_FILE="${TMP_DIR}/s27_csv_capture.log"
  export P99_CSV_LOG="${CSV_DIR}/p99_prepare_analyzer.csv"
  export EXT_DIR="${TMP_DIR}/external"
  export AI_OPTION=0
  export FULL_TEST=1
  export BASE_LINUX_FILES="${TMP_DIR}/no_such_base_linux_files"
  mkdir -p "${EXT_DIR}/zarn" "${FIRMWARE_PATH}/a" "${FIRMWARE_PATH}/b"

  # fake zarn: report the line that holds the MARKER comment as the vulnerable line
  cat >"${EXT_DIR}/zarn/zarn.pl" <<'EOF'
my ($src, $sarif);
for (my $i = 0; $i < @ARGV; $i++) {
  $src = $ARGV[$i + 1] if $ARGV[$i] eq '--source';
  $sarif = $ARGV[$i + 1] if $ARGV[$i] eq '--sarif';
}
open(my $fh, '<', $src) or die "cannot read $src";
my $line = 0;
my $found = 0;
while (my $l = <$fh>) {
  $line++;
  if ($l =~ /MARKER/) { $found = $line; last; }
}
close($fh);
print "[vuln] marker line $found in $src\n";
open(my $out, '>', $sarif) or die "cannot write $sarif";
print $out '{"runs":[{"results":[{"properties":{"title":"marker"},"message":{"text":"marker found"},"locations":[{"physicalLocation":{"region":{"startLine":' . $found . '}}}]}]}]}';
close($out);
EOF
}

teardown() {
  teardown_emba_test_env
}

csv_line_nr() {
  awk -F ';' -v p="${1}" '$1 == p {print $5}' "${CSV_CAPTURE_FILE}"
}

csv_issue_count() {
  awk -F ';' -v p="${1}" '$1 == p {print $2}' "${CSV_CAPTURE_FILE}"
}

@test "S27 reports the code line of each perl script when two scripts share a file name" {
  command -v perl >/dev/null || skip "perl not available"
  command -v jq >/dev/null || skip "jq not available"

  printf '#!/usr/bin/perl\nmy ALPHA = "ALPHA_MARKER";\n' >"${FIRMWARE_PATH}/a/check.pl"
  printf '#!/usr/bin/perl\n# pad\n# pad\n# pad\nmy BETA = "BETA_MARKER";\n' >"${FIRMWARE_PATH}/b/check.pl"
  printf 'P99;%s/a/check.pl;Perl script text executable\nP99;%s/b/check.pl;Perl script text executable\n' "${FIRMWARE_PATH}" "${FIRMWARE_PATH}" >"${P99_CSV_LOG}"

  S27_perl_check

  # the CSV line number of each script is the marker line of that script
  [ "$(csv_line_nr "${FIRMWARE_PATH}/a/check.pl")" = "2" ]
  [ "$(csv_line_nr "${FIRMWARE_PATH}/b/check.pl")" = "5" ]

  # each script has one finding, the zarn output of the other script is not counted
  [ "$(csv_issue_count "${FIRMWARE_PATH}/a/check.pl")" = "1" ]
  [ "$(csv_issue_count "${FIRMWARE_PATH}/b/check.pl")" = "1" ]

  # the reported code lines come from both scripts
  grep -rq 'ALPHA_MARKER' "${LOG_PATH_MODULE}"/zarn_*_details.txt
  grep -rq 'BETA_MARKER' "${LOG_PATH_MODULE}"/zarn_*_details.txt
}

@test "S27 keeps the result of a single perl script" {
  command -v perl >/dev/null || skip "perl not available"
  command -v jq >/dev/null || skip "jq not available"

  printf '#!/usr/bin/perl\nmy ALPHA = "ALPHA_MARKER";\n' >"${FIRMWARE_PATH}/a/check.pl"
  printf 'P99;%s/a/check.pl;Perl script text executable\n' "${FIRMWARE_PATH}" >"${P99_CSV_LOG}"

  S27_perl_check

  [ "$(csv_line_nr "${FIRMWARE_PATH}/a/check.pl")" = "2" ]
  [ "$(csv_issue_count "${FIRMWARE_PATH}/a/check.pl")" = "1" ]
  grep -rq 'ALPHA_MARKER' "${LOG_PATH_MODULE}"/zarn_*_details.txt
}
