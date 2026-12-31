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

setup() {
  setup_emba_test_env
  source "${HELP_DIR}/helpers_emba_print.sh"
  source "${HELP_DIR}/helpers_emba_sbom_helpers.sh"
  source "${MOD_DIR}/S08_main_package_sbom.sh"
  source "${MOD_DIR}/S09_firmware_base_version_check.sh"
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_python_pipfile_lock.sh"
  export SBOM_LOG_PATH="${LOG_DIR}/sbom"
  export LOG_PATH_MODULE="${LOG_DIR}/s08"
  export S08_DUPLICATES_LOG="${LOG_PATH_MODULE}/SBOM_duplicates.log"
  export CPE_VERSION="2.3"
  mkdir -p "${LOG_PATH_MODULE}"
}

teardown() {
  teardown_emba_test_env
}

@test "Pipfile.lock parser builds a pypi purl without the distro" {
  command -v jo >/dev/null || skip "jo is not installed"
  local lPIPFILE="${LOG_DIR}/Pipfile.lock"
  printf '{"default":{"urllib3":{"version":"==2.3.0"}}}' >"${lPIPFILE}"
  python_pipfile_lock_threader "python_pipfile_lock" "debian-12" "${lPIPFILE}" 'urllib3,{"version":"==2.3.0"}'
  [ "$(jq -r .purl "${SBOM_LOG_PATH}"/python_pipfile_lock_urllib3_*.json)" = "pkg:pypi/urllib3@2.3.0" ]
}
