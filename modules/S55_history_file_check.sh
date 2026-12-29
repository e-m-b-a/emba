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

# The documentation can be generated with pod2text modules/S55_history_file_check.sh
: <<'END_OF_DOCS'
=pod

=encoding UTF-8

=head1 S55_history_file_check

=head2 S55_history_file_check Short description

Searches the extracted firmware for possible history files such as .bash_history.

=head2 S55_history_file_check Detailed description

The module passes C<config/history_files.cfg> to C<config_find>, which matches the configured
path patterns case-insensitively below C<$FIRMWARE_PATH>. The search stays on one filesystem and
honors the configured path exclusions. A matching symbolic link is reported by its resolved path,
and only if its target is a regular file inside C<$FIRMWARE_PATH>. Duplicate results are removed.

The module reports the matching paths. It does not read or analyze the contents of the files.

=head2 S55_history_file_check 3rd party tools

find - searches for the configured path patterns

=head2 S55_history_file_check Testfirmware

No dedicated test firmware is specified.

=head2 S55_history_file_check Output

Each match is listed in the module log with its file attributes and written to the module CSV log
under the C<history file> header. The log also contains the number of results, which
F50_base_aggregator uses for its summary:

  [*] Statistics:COUNT

=head2 S55_history_file_check License

EMBA module S55_history_file_check is licensed under GPLv3
SPDX-License-Identifier: GPL-3.0-only
Link to license document: https://github.com/e-m-b-a/emba/blob/master/LICENSE

=head2 S55_history_file_check Todo

None documented.

=head2 S55_history_file_check Known issues

If C<config/history_files.cfg> is missing, the module reports that the config was not found, but
the statistics line still shows a count of 1.

=head2 S55_history_file_check Author(s)

Michael Messner, Pascal Eckmann

=cut

END_OF_DOCS

S55_history_file_check() {
  module_log_init "${FUNCNAME[0]}"
  module_title "Search history files"
  pre_module_reporter "${FUNCNAME[0]}"

  local lHIST_FILES_ARR=()
  local lHIST_FILE=""

  mapfile -t lHIST_FILES_ARR < <(config_find "${CONFIG_DIR}""/history_files.cfg")

  write_csv_log "history file"

  if [[ "${lHIST_FILES_ARR[0]-}" == "C_N_F" ]]; then
    print_output "[!] Config not found"
  elif [[ "${#lHIST_FILES_ARR[@]}" -ne 0 ]]; then
    print_output "[+] Found history files:"
    for lHIST_FILE in "${lHIST_FILES_ARR[@]}"; do
      print_output "$(indent "$(orange "$(print_path "${lHIST_FILE}")")")"
      write_csv_log "${lHIST_FILE}"
    done
  else
    print_output "[-] No history files found"
  fi

  write_log ""
  write_log "[*] Statistics:${#lHIST_FILES_ARR[@]}"

  module_end_log "${FUNCNAME[0]}" "${#lHIST_FILES_ARR[@]}"
}
