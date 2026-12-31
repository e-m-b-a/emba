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
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_php_composer_lock.sh"
  export SBOM_LOG_PATH="${LOG_DIR}/sbom"
  export LOG_PATH_MODULE="${LOG_DIR}/s08"
  export S08_DUPLICATES_LOG="${LOG_PATH_MODULE}/SBOM_duplicates.log"
  export CPE_VERSION="2.3"
  mkdir -p "${LOG_PATH_MODULE}"
  printf '{}' >"${LOG_DIR}/composer.lock"
}

teardown() {
  teardown_emba_test_env
}

# $1: name, $2: version, $3: required packages
composer_package() {
  php_composer_lock_threader "php_composer_lock" "" "${LOG_DIR}/composer.lock" '{"name":"'"${1}"'","version":"'"${2}"'","description":"test","require":'"${3:-null}"'}'
}

@test "composer lock parser keeps the vendor of a package" {
  command -v jo >/dev/null || skip "jo is not installed"
  composer_package "phpmailer/phpmailer" "v5.2.9"
  jq -e '.name == "phpmailer/phpmailer" and .version == "5.2.9"' "${SBOM_LOG_PATH}"/php_composer_lock_*.json
  jq -e '.purl | startswith("pkg:composer/") and endswith("/phpmailer/phpmailer@5.2.9")' "${SBOM_LOG_PATH}"/php_composer_lock_*.json
  jq -e '.cpe == "cpe:2.3:a:phpmailer:phpmailer:5.2.9:*:*:*:*:*:*:*"' "${SBOM_LOG_PATH}"/php_composer_lock_*.json
}

@test "composer lock parser provides vendor and product for the CVE search" {
  command -v jo >/dev/null || skip "jo is not installed"
  composer_package "symfony/http-kernel" "v5.4.19"
  [ "$(jq -r '.properties[] | select(.name | endswith(":vendor_name")).value' "${SBOM_LOG_PATH}"/php_composer_lock_*.json)" = "'symfony'" ]
  [ "$(jq -r '.properties[] | select(.name | endswith(":product_name")).value' "${SBOM_LOG_PATH}"/php_composer_lock_*.json)" = "'http-kernel'" ]
}

@test "composer dependencies are linked in the dependency tree" {
  command -v jo >/dev/null || skip "jo is not installed"
  composer_package "symfony/cache" "3.0.0"
  composer_package "psr/cache" "3.0.0"
  composer_package "acme/portal" "1.0.0" '{"psr/cache":"^2.0 || ^3.0"}'
  create_comp_dep_tree_threader "$(find "${SBOM_LOG_PATH}" -name 'php_composer_lock_*portal_*.json')"
  [ "$(jq -r '.dependsOn[]' "${SBOM_LOG_PATH}"/SBOM_deps/*.json)" = "$(jq -r 'select(.name == "psr/cache") | ."bom-ref"' "${SBOM_LOG_PATH}"/php_composer_lock_*.json)" ]
}
