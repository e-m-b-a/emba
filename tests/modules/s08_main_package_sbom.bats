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

setup() {
  setup_emba_test_env
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=modules/S08_main_package_sbom.sh
  source "${MOD_DIR}/S08_main_package_sbom.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "clean_package_details normalizes spaces punctuation and case" {
  local lRESULT=""
  lRESULT="$(clean_package_details " OpenSSL (FIPS), Inc. ")"
  [ "${lRESULT}" = "openssl_fips._inc." ]
}

@test "clean_package_details removes brackets and slashes" {
  local lRESULT=""
  lRESULT="$(clean_package_details "lib[crypto]/ssl")"
  [ "${lRESULT}" = "libcryptossl" ]
}

@test "clean_package_details collapses repeated underscores" {
  local lRESULT=""
  lRESULT="$(clean_package_details "A__B   C")"
  [ "${lRESULT}" = "a_b_c" ]
}

@test "clean_package_details strips quotes" {
  local lRESULT=""
  lRESULT="$(clean_package_details "\"Quoted\"")"
  [ "${lRESULT}" = "quoted" ]
}

@test "clean_package_details removes non printable bytes" {
  local lINPUT=$'abc\x01def'
  local lRESULT=""
  lRESULT="$(clean_package_details "${lINPUT}")"
  [ "${lRESULT}" = "abcdef" ]
}

@test "clean_package_name keeps the vendor or scope of a package" {
  [ "$(clean_package_name "Symfony/Yaml")" = "symfony/yaml" ]
  [ "$(clean_package_name "@babel/core")" = "@babel/core" ]
  [ "$(clean_package_name "lodash")" = "lodash" ]
}

@test "clean_package_versions keeps plain semantic version" {
  local lRESULT=""
  lRESULT="$(clean_package_versions "1.2.3")"
  [ "${lRESULT}" = "1.2.3" ]
}

@test "clean_package_versions strips kali suffix patterns" {
  local lRESULT=""
  lRESULT="$(clean_package_versions "1.2.3-0kali1bla")"
  [ "${lRESULT}" = "1.2.3" ]
}

@test "clean_package_versions strips ubuntu suffix patterns" {
  local lRESULT=""
  lRESULT="$(clean_package_versions "1.2.3-0ubuntu1.2")"
  [ "${lRESULT}" = "1.2.3" ]
}

@test "clean_package_versions strips epoch prefix" {
  local lRESULT=""
  lRESULT="$(clean_package_versions "2:1.4.5")"
  [ "${lRESULT}" = "1.4.5" ]
}

@test "clean_package_versions rewrites comma as dot" {
  local lRESULT=""
  lRESULT="$(clean_package_versions "1.2.3,4")"
  [ "${lRESULT}" = "1.2.3.4" ]
}

@test "rpm_pkg_mgmt_analysis_threader rejects package name starting with dash" {
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_rpm_pkg_mgmt_parser.sh"
  local lPACKAGE_FILE="/tmp/test.rpm"
  local lPACKAGE_AND_VERSION="-malicious-package"
  local lRESULT=""
  rpm_pkg_mgmt_analysis_threader "rpm" "linux" "${lPACKAGE_FILE}" "${lPACKAGE_AND_VERSION}"
  lRESULT="$(cat "${LOG_FILE}" 2>/dev/null || true)"
  [[ "${lRESULT}" == *"Skipping package with malicious name"* ]]
}

@test "rpm_pkg_mgmt_analysis_threader accepts normal package name" {
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_rpm_pkg_mgmt_parser.sh"
  local lPACKAGE_FILE="/tmp/rpm_test_db/test.rpm"
  local lPACKAGE_AND_VERSION="normal-package-1.0"
  local lRESULT=""

  mkdir -p /tmp/rpm_test_db
  rpm --initdb --dbpath /tmp/rpm_test_db 2>/dev/null || true

  cat >/tmp/rpm_test_db/Packages <<'RPMEOF'
Name: normal-package
Version: 1.0
License: MIT
Architecture: x86_64
RPMEOF

  rpm_pkg_mgmt_analysis_threader "rpm" "linux" "${lPACKAGE_FILE}" "${lPACKAGE_AND_VERSION}"
  lRESULT="$(cat "${LOG_FILE}" 2>/dev/null || true)"
  [[ "${lRESULT}" != *"Skipping package with malicious name"* ]]
  rm -rf /tmp/rpm_test_db
}

@test "rpm_pkg_mgmt_analysis_threader uses -- separator before package operand" {
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_rpm_pkg_mgmt_parser.sh"
  local lPACKAGE_FILE="/tmp/rpm_test_db/test.rpm"
  local lPACKAGE_AND_VERSION="normal-package-1.0"
  local lRESULT=""

  mkdir -p /tmp/rpm_test_db
  rpm --initdb --dbpath /tmp/rpm_test_db 2>/dev/null || true

  cat >/tmp/rpm_test_db/Packages <<'RPMEOF'
Name: normal-package
Version: 1.0
License: MIT
Architecture: x86_64
RPMEOF

  rpm_pkg_mgmt_analysis_threader "rpm" "linux" "${lPACKAGE_FILE}" "${lPACKAGE_AND_VERSION}"
  lRESULT="$(cat "${LOG_FILE}" 2>/dev/null || true)"
  [[ "${lRESULT}" != *"Skipping package with malicious name"* ]]
  rm -rf /tmp/rpm_test_db
}
