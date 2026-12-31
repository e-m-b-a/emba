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
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_nodejs_pcklockparser.sh"
  export SBOM_LOG_PATH="${LOG_DIR}/sbom"
  export LOG_PATH_MODULE="${LOG_DIR}/s08"
  export S08_DUPLICATES_LOG="${LOG_PATH_MODULE}/SBOM_duplicates.log"
  export CPE_VERSION="2.3"
  mkdir -p "${LOG_PATH_MODULE}"
  printf '{}' >"${LOG_DIR}/package-lock.json"
}

teardown() {
  teardown_emba_test_env
}

# $1: key of the package in package-lock.json, $2: version, $3: dependencies
npm_package() {
  node_js_package_lock_threader "node_js_lock" "" "${LOG_DIR}/package-lock.json" "${1}" "${2}" "MIT" "${3:-null}"
}

@test "npm lock parser keeps the scope of a package" {
  command -v jo >/dev/null || skip "jo is not installed"
  npm_package "node_modules/debug/node_modules/@babel/traverse" "7.22.0"
  jq -e '.name == "@babel/traverse" and .version == "7.22.0"' "${SBOM_LOG_PATH}"/node_js_lock_*.json
  jq -e '.purl | endswith("/%40babel/traverse@7.22.0")' "${SBOM_LOG_PATH}"/node_js_lock_*.json
  jq -e '.cpe == "cpe:2.3:a:babel:traverse:7.22.0:*:*:*:*:*:*:*"' "${SBOM_LOG_PATH}"/node_js_lock_*.json
}

@test "npm lock parser uses the name of a package without a scope as before" {
  command -v jo >/dev/null || skip "jo is not installed"
  npm_package "node_modules/send/node_modules/ms" "2.1.3"
  jq -e '.name == "ms" and .cpe == "cpe:2.3:a:ms:ms:2.1.3:*:*:*:*:*:*:*"' "${SBOM_LOG_PATH}"/node_js_lock_ms_*.json
}

@test "npm lock parser does not merge packages of different scopes" {
  command -v jo >/dev/null || skip "jo is not installed"
  npm_package "node_modules/@jest/types" "29.6.3"
  npm_package "node_modules/@babel/types" "29.6.3"
  [ "$(jq -r .name "${SBOM_LOG_PATH}"/node_js_lock_*.json | sort | paste -sd ' ')" = "@babel/types @jest/types" ]
}

@test "npm dependencies on a scoped package are linked in the dependency tree" {
  command -v jo >/dev/null || skip "jo is not installed"
  npm_package "node_modules/@babel/types" "7.22.5"
  npm_package "node_modules/@babel/traverse" "7.22.0" '{"@babel/types":"^7.22.0"}'
  create_comp_dep_tree_threader "$(find "${SBOM_LOG_PATH}" -name 'node_js_lock_*traverse_*.json')"
  [ "$(jq -r '.dependsOn[]' "${SBOM_LOG_PATH}"/SBOM_deps/*.json)" = "$(jq -r '."bom-ref"' "${SBOM_LOG_PATH}"/node_js_lock_*types_*.json)" ]
}
