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

# shellcheck disable=SC1091

load ../setup.bash

# Windows exe metadata of PuTTY 0.68 (official w64/putty.zip), as printed by exiftool.
# The Product Name "PuTTY suite" is not the CPE product (putty:putty), the Internal Name is.
putty_exif() {
  local lINTERNAL_NAME="${1:-}"
  cat <<EOF
Machine Type                    : AMD AMD64
File Version Number             : 0.68.0.0
Product Version Number          : 0.68.0.0
Company Name                    : Simon Tatham
Product Name                    : PuTTY suite
Internal Name                   : ${lINTERNAL_NAME}
Original File Name              : ${lINTERNAL_NAME}
File Version                    : Release 0.68
Product Version                 : Release 0.68
EOF
}

setup() {
  setup_emba_test_env
  source "${HELP_DIR}/helpers_emba_print.sh"
  source "${HELP_DIR}/helpers_emba_sbom_helpers.sh"
  source "${MOD_DIR}/S08_main_package_sbom.sh"
  source "${MOD_DIR}/S09_firmware_base_version_check.sh"
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_windows_exifparser.sh"
  export SBOM_LOG_PATH="${LOG_DIR}/sbom"
  export LOG_PATH_MODULE="${LOG_DIR}/s08"
  export S08_DUPLICATES_LOG="${LOG_PATH_MODULE}/SBOM_duplicates.log"
  export CPE_VERSION="2.3"
  mkdir -p "${LOG_PATH_MODULE}" "${LOG_DIR}/bin"

  # two executables of the suite with different content, and stub file/exiftool commands:
  # no real PE file and no exiftool needed
  printf 'putty binary' >"${LOG_DIR}/PUTTY.EXE"
  printf 'plink binary' >"${LOG_DIR}/PLINK.EXE"
  putty_exif "PuTTY" >"${LOG_DIR}/PUTTY.EXE.exif"
  putty_exif "Plink" >"${LOG_DIR}/PLINK.EXE.exif"
  printf '#!/bin/bash\necho "PE32+ executable for MS Windows 6.00 (GUI), x86-64, 6 sections"\n' >"${LOG_DIR}/bin/file"
  cat >"${LOG_DIR}/bin/exiftool" <<'EOF'
#!/bin/bash
cat "${1}.exif"
EOF
  chmod +x "${LOG_DIR}/bin/file" "${LOG_DIR}/bin/exiftool"
  export PATH="${LOG_DIR}/bin:${PATH}"
}

teardown() {
  teardown_emba_test_env
}

# prints the internal_name values of the putty_suite components, one per line
putty_internal_names() {
  jq -r '.properties[] | select(.name | endswith(":internal_name")) | .value' "${SBOM_LOG_PATH}"/windows_exe_putty_suite_*.json | tr -d "'" | sort
}

@test "windows exe parser adds the Internal Name with F17_INTERNAL_NAME_FALLBACK=1" {
  command -v jo >/dev/null || skip "jo is not installed"
  export F17_INTERNAL_NAME_FALLBACK=1
  windows_exifparser_threader "windows_exe" "" "${LOG_DIR}/PUTTY.EXE"
  jq -e '.name == "putty_suite" and .version == "0.68.0.0"' "${SBOM_LOG_PATH}"/windows_exe_putty_suite_*.json
  [ "$(putty_internal_names)" = "putty" ]
}

@test "windows exe parser adds no Internal Name with F17_INTERNAL_NAME_FALLBACK=0" {
  command -v jo >/dev/null || skip "jo is not installed"
  export F17_INTERNAL_NAME_FALLBACK=0
  windows_exifparser_threader "windows_exe" "" "${LOG_DIR}/PUTTY.EXE"
  jq -e '.name == "putty_suite"' "${SBOM_LOG_PATH}"/windows_exe_putty_suite_*.json
  [ -z "$(putty_internal_names)" ]
}

@test "windows exe parser keeps the Internal Name of an executable merged into the suite component" {
  command -v jo >/dev/null || skip "jo is not installed"
  export F17_INTERNAL_NAME_FALLBACK=1
  windows_exifparser_threader "windows_exe" "" "${LOG_DIR}/PUTTY.EXE"
  windows_exifparser_threader "windows_exe" "" "${LOG_DIR}/PLINK.EXE"
  # same product and version: one component for both executables
  [ "$(find "${SBOM_LOG_PATH}" -name 'windows_exe_putty_suite_*.json' | wc -l)" -eq 1 ]
  [ "$(putty_internal_names | paste -sd ' ')" = "plink putty" ]
}
