#!/bin/bash -p

# EMBA - EMBEDDED LINUX ANALYZER
#
# Copyright 2020-2023 Siemens AG
# Copyright 2020-2026 Siemens Energy AG
#
# EMBA comes with ABSOLUTELY NO WARRANTY. This is free software, and you are
# welcome to redistribute it under the terms of the GNU General Public License.
# See LICENSE file for usage of this software.
#
# EMBA is licensed under GPLv3
# SPDX-License-Identifier: GPL-3.0-only
#
# Author(s): Michael Messner, Pascal Eckmann

# The documentation can be generated with pod2text modules/S05_firmware_details.sh
: <<'END_OF_DOCS'
=pod

=encoding UTF-8

=head1 S05_firmware_details

=head2 S05_firmware_details Short description

Summarizes the file and directory counts, release information, and extracted firmware tree in
the module logs.

=head2 S05_firmware_details Detailed description

The module uses the line count of C<$P99_CSV_LOG> as its file count and counts directories in
C<$LOG_DIR/firmware> without crossing filesystem boundaries. It needs the P99 CSV log; when that
file is missing, it reports an error and returns.

C<release_info> reads configured paths from C<config/release_files.cfg>. It prints non-empty
contents when a path is a text file. For configured paths that are not regular files, it prints
a C<Directory:> entry, including for paths that do not exist.

C<filesystem_tree> writes the extracted firmware tree to
C<$LOG_PATH_MODULE/filesystem_tree.log>. When the tree contains at most 100,000 lines, the module
appends it to the main log. Larger trees remain in the separate file, and the main log reports
that file as available.

The module also writes the file and directory counts to its CSV log.

=head2 S05_firmware_details 3rd party tools

tree - writes the extracted firmware directory tree
file - checks whether configured release paths contain text

=head2 S05_firmware_details Testfirmware

No dedicated test firmware is specified. The module requires the P99 file-analysis CSV produced
during the firmware scan.

=head2 S05_firmware_details Output

The count message has this format:

  [*] FILE_COUNT files and DIRECTORY_COUNT directories detected.

The module also writes C<filesystem_tree.log> in its module log directory. It appends trees of at
most 100,000 lines to the main log and keeps larger trees in that separate file.

=head2 S05_firmware_details License

EMBA module S05_firmware_details is licensed under GPLv3
SPDX-License-Identifier: GPL-3.0-only
Link to license document: https://github.com/e-m-b-a/emba/blob/master/LICENSE

=head2 S05_firmware_details Todo

None documented.

=head2 S05_firmware_details Known issues

None documented.

=head2 S05_firmware_details Author(s)

Michael Messner, Pascal Eckmann

=cut

END_OF_DOCS

S05_firmware_details() {
  module_log_init "${FUNCNAME[0]}"
  module_title "Firmware and testing details"

  pre_module_reporter "${FUNCNAME[0]}"

  if [[ ! -f "${P99_CSV_LOG}" ]]; then
    print_error "[-] Missing P99 CSV log file"
    return
  fi

  local lDETECTED_DIR=""

  lDETECTED_DIR=$(find "${LOG_DIR}/firmware" -xdev -type d 2>/dev/null | wc -l)

  local lFILE_CNT=0
  lFILE_CNT="$(wc -l <"${P99_CSV_LOG}" || true)"
  print_output "[*] ${ORANGE}${lFILE_CNT}${NC} files and ${ORANGE}${lDETECTED_DIR}${NC} directories detected."

  release_info
  filesystem_tree

  write_log ""
  write_log "[*] Statistics:${lFILE_CNT}:${lDETECTED_DIR}"
 # write_csv_log "Files" "Directories"
 # write_csv_log "${lFILE_CNT}" "${lDETECTED_DIR}"
  local lLOG_ARRAY_OUT=("EMBA module name=S05_firmware_details")
  lLOG_ARRAY_OUT+=("Files=${lFILE_CNT}")
  lLOG_ARRAY_OUT+=("Directories=${lDETECTED_DIR}")
  write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
  module_end_log "${FUNCNAME[0]}" "${lFILE_CNT}"
}

filesystem_tree() {
  sub_module_title "Filesystem information"
  write_anchor "file_dirs"
  local lLPATH="${LOG_DIR}/firmware"
  local lTREE_LOG_FILE="${LOG_PATH_MODULE}/filesystem_tree.log"

  # excluded paths will be also printed
  local lTREE_OPTS_ARR=(-p -s -a)
  if [[ "${FORMAT_LOG}" -eq 1 ]]; then
    lTREE_OPTS_ARR+=(-C)
  else
    lTREE_OPTS_ARR+=(-n)
  fi
  tree "${lTREE_OPTS_ARR[@]}" "${lLPATH}" >>"${lTREE_LOG_FILE}" || print_error "[-] Filesystem tree generation issue"
  if [[ "$(wc -l 2>/dev/null <"${lTREE_LOG_FILE}")" -gt 100000 ]]; then
    print_output "[*] Filesystem tree output available" "" "${lTREE_LOG_FILE}"
  else
    cat "${lTREE_LOG_FILE}" >>"${LOG_FILE}"
  fi
}

# Test source: http://linuxmafia.com/faq/Admin/release-files.html
release_info() {
  sub_module_title "Release/Version information"
  local lR_INFO=""
  local lRELEASE=""
  local lRELEASE_STUFF_ARR=()

  mapfile -t lRELEASE_STUFF_ARR < <(config_find "${CONFIG_DIR}""/release_files.cfg")
  if [[ "${lRELEASE_STUFF_ARR[0]-}" == "C_N_F" ]]; then
    print_output "[!] Config not found"
  elif [[ "${#lRELEASE_STUFF_ARR[@]}" -gt 0 ]]; then
    print_output "[+] Specific release/version information of target:"
    for lR_INFO in "${lRELEASE_STUFF_ARR[@]}"; do
      if [[ -f "${lR_INFO}" ]]; then
        if file "${lR_INFO}" | grep -a -q text; then
          print_output "\\n""$(print_path "${lR_INFO}")"
          lRELEASE="$(cat "${lR_INFO}")"
          if [[ "${lRELEASE}" ]]; then
            print_ln
            print_output "$(indent "$(magenta "${lRELEASE}")")"
          fi
        fi
      else
        print_output "\\n""$(magenta "Directory:")"" ""$(print_path "${lR_INFO}")""\\n"
      fi
    done
  else
    print_output "[-] No release/version information of target found"
  fi
}
