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
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck disable=SC1091
  source "${HELP_DIR}/helpers_emba_sbom_helpers.sh"
  export SBOM_LOG_PATH="${LOG_DIR}/sbom"
  PROPERTIES_JSON_ARR=()
  unset SBOM_INCLUDE_LICENSE
}

teardown() {
  teardown_emba_test_env
}

@test "build_sbom_json_component_arr omits licenses by default" {
  command -v jo >/dev/null || skip "jo is not installed"
  build_sbom_json_component_arr "deb" "library" "curl" "7.68.0" "NA" "MIT" "NA" "NA" "NA"
  jq -e 'has("licenses") | not' "${SBOM_LOG_PATH}/deb_curl_${SBOM_COMP_BOM_REF}.json"
}

@test "build_sbom_json_component_arr includes a detected license when enabled" {
  command -v jo >/dev/null || skip "jo is not installed"
  SBOM_INCLUDE_LICENSE=true
  build_sbom_json_component_arr "deb" "library" "curl" "7.68.0" "NA" "MIT" "NA" "NA" "NA"
  jq -e '.licenses == [{"license": {"name": "MIT"}}]' "${SBOM_LOG_PATH}/deb_curl_${SBOM_COMP_BOM_REF}.json"
}

@test "build_sbom_json_component_arr preserves a license name with punctuation" {
  command -v jo >/dev/null || skip "jo is not installed"
  local lLICENSE='Custom "Dual" License'
  SBOM_INCLUDE_LICENSE=true
  build_sbom_json_component_arr "deb" "library" "curl" "7.68.0" "NA" "${lLICENSE}" "NA" "NA" "NA"
  jq -e --arg license "${lLICENSE}" '.licenses == [{"license": {"name": $license}}]' "${SBOM_LOG_PATH}/deb_curl_${SBOM_COMP_BOM_REF}.json"
}

@test "build_sbom_json_component_arr omits missing licenses" {
  command -v jo >/dev/null || skip "jo is not installed"
  local lLICENSE=""
  # The opt-in path serialized an empty value as {"license": {}}.
  SBOM_INCLUDE_LICENSE=true
  for lLICENSE in "" "NA" "null" "unknown"; do
    build_sbom_json_component_arr "deb" "library" "curl" "7.68.0" "NA" "${lLICENSE}" "NA" "NA" "NA"
    jq -e 'has("licenses") | not' "${SBOM_LOG_PATH}/deb_curl_${SBOM_COMP_BOM_REF}.json"
  done
}

@test "build_purl_identifier builds basic purl" {
  result="$(build_purl_identifier "NA" "deb" "curl" "7.68.0" "")"
  [ "${result}" = "pkg:deb/generic/curl@7.68.0" ]
}

@test "build_purl_identifier includes arch" {
  result="$(build_purl_identifier "NA" "deb" "curl" "7.68.0" "amd64")"
  [[ "${result}" == *"?arch=amd64"* ]]
}

@test "build_purl_identifier handles no version" {
  result="$(build_purl_identifier "NA" "deb" "curl" "" "")"
  [ "${result}" = "pkg:deb/generic/curl" ]
}

@test "build_purl_identifier replaces spaces in arch" {
  result="$(build_purl_identifier "NA" "deb" "curl" "1.0" "mips 32")"
  [[ "${result}" == *"?arch=mips-32"* ]]
}

@test "build_purl_identifier includes distro for non-generic" {
  result="$(build_purl_identifier "ubuntu" "deb" "curl" "7.68.0" "")"
  [[ "${result}" == *"distro=ubuntu"* ]]
}

@test "build_purl_identifier handles -based distro" {
  result="$(build_purl_identifier "debian-based" "deb" "curl" "7.0" "")"
  [[ "${result}" != *"distro"* ]]
}

@test "build_purl_identifier purl has correct prefix" {
  result="$(build_purl_identifier "ubuntu" "deb" "bash" "5.0" "amd64")"
  [[ "${result}" == "pkg:deb/ubuntu/bash@5.0?arch=amd64&distro=ubuntu" ]]
}

@test "build_purl_identifier starts the distro qualifier with ? for an unknown (NA) arch" {
  # the S08 submodules pass "${lAPP_ARCH:-NA}" if no architecture was identified
  result="$(build_purl_identifier "debian-12" "deb" "curl" "8.0" "NA")"
  [ "${result}" = "pkg:deb/debian/curl@8.0?distro=debian-12" ]
}

@test "build_purl_identifier does not add the distro to language packages" {
  local lPKG_TYPE=""
  for lPKG_TYPE in cargo composer conan cpan gem npm pypi; do
    [ "$(build_purl_identifier "debian-12" "${lPKG_TYPE}" "name" "1.2.3" "NA")" = "pkg:${lPKG_TYPE}/name@1.2.3" ]
    [ "$(build_purl_identifier "generic" "${lPKG_TYPE}" "name" "1.2.3" "NA")" = "pkg:${lPKG_TYPE}/name@1.2.3" ]
    [ "$(build_purl_identifier "NA" "${lPKG_TYPE}" "name" "" "")" = "pkg:${lPKG_TYPE}/name" ]
  done
}

@test "distri_check does not infer a distro from an os-release without ID" {
  FIRMWARE_PATH="${LOG_DIR}/firmware"
  export EXCL_FIND=()
  mkdir -p "${FIRMWARE_PATH}/etc"
  printf '%s\n' 'NAME="Custom Linux"' 'VERSION_ID="12"' >"${FIRMWARE_PATH}/etc/os-release"

  result="$(distri_check)"
  [ -z "${result}" ]
  [ "$(build_purl_identifier "${result:-NA}" "deb" "curl" "8.0" "amd64")" = "pkg:deb/generic/curl@8.0?arch=amd64" ]
}

@test "distri_check identifies QNX from the IFS boot directory" {
  FIRMWARE_PATH="${LOG_DIR}/firmware"
  export EXCL_FIND=()
  mkdir -p "${FIRMWARE_PATH}/proc/boot"
  printf '%s\n' '[+script] .script = {' 'procnto-smp-instr' >"${FIRMWARE_PATH}/proc/boot/.script"
  printf 'QNX Neutrino 6.5.0SP1 built with qnx6.5.0-sp1\n' >"${FIRMWARE_PATH}/proc/boot/libc.so"

  result="$(distri_check)"
  [ "${result}" = "qnx-6.5.0-sp1" ]
}

@test "distri_check falls back to the QNX marker without a release token" {
  FIRMWARE_PATH="${LOG_DIR}/firmware"
  export EXCL_FIND=()
  mkdir -p "${FIRMWARE_PATH}/proc/boot"
  printf '%s\n' '[+script] .script = {' >"${FIRMWARE_PATH}/proc/boot/.script"

  result="$(distri_check)"
  [ "${result}" = "qnx-neutrino" ]
}

@test "get_confidence_string maps 1 to very-low" {
  result="$(get_confidence_string 1)"
  [ "${result}" = "very-low" ]
}

@test "get_confidence_string maps 2 to low" {
  result="$(get_confidence_string 2)"
  [ "${result}" = "low" ]
}

@test "get_confidence_string maps 3 to medium" {
  result="$(get_confidence_string 3)"
  [ "${result}" = "medium" ]
}

@test "get_confidence_string maps 4 to high" {
  result="$(get_confidence_string 4)"
  [ "${result}" = "high" ]
}

@test "get_confidence_string returns NA for unknown" {
  result="$(get_confidence_string 99)"
  [ "${result}" = "NA" ]
}

@test "get_confidence_string defaults to medium for empty input" {
  result="$(get_confidence_string "")"
  [ "${result}" = "medium" ]
}

@test "get_confidence_value maps very-low to 1" {
  result="$(get_confidence_value "very-low")"
  [ "${result}" = "1" ]
}

@test "get_confidence_value maps low to 2" {
  result="$(get_confidence_value "low")"
  [ "${result}" = "2" ]
}

@test "get_confidence_value maps medium to 3" {
  result="$(get_confidence_value "medium")"
  [ "${result}" = "3" ]
}

@test "get_confidence_value maps high to 4" {
  result="$(get_confidence_value "high")"
  [ "${result}" = "4" ]
}

@test "get_confidence_value returns 99 for unknown" {
  result="$(get_confidence_value "critical")"
  [ "${result}" = "99" ]
}

@test "get_confidence_value returns 99 for empty input" {
  result="$(get_confidence_value "")"
  [ "${result}" = "99" ]
}

@test "validate_xml rejects DOCTYPE" {
  local lXML="${LOG_DIR}/test.xml"
  echo '<!DOCTYPE foo>' >"${lXML}"
  run validate_xml "${lXML}"
  [ "${status}" -eq 1 ]
}

@test "validate_xml rejects ENTITY" {
  local lXML="${LOG_DIR}/test.xml"
  echo '<!ENTITY foo>' >"${lXML}"
  run validate_xml "${lXML}"
  [ "${status}" -eq 1 ]
}

@test "validate_xml accepts clean xml" {
  local lXML="${LOG_DIR}/test.xml"
  echo '<root><item/></root>' >"${lXML}"
  run validate_xml "${lXML}"
  [ "${status}" -eq 0 ]
}

@test "validate_xml handles missing file" {
  run validate_xml "${LOG_DIR}/nonexistent.xml"
  [ "${status}" -eq 0 ]
}

# writes the component of a first detector for ${LOG_DIR}/putty.exe, without merge property
write_putty_component() {
  printf 'putty binary' >"${LOG_DIR}/putty.exe"
  build_sbom_json_properties_arr "source_path:${LOG_DIR}/putty.exe"
  build_sbom_json_hashes_arr "${LOG_DIR}/putty.exe" "putty" "0.80" "windows_exe"
  build_sbom_json_component_arr "windows_exe" "application" "putty" "0.80" "NA" "NA" "NA" "NA" "NA"
  PUTTY_COMPONENT="${SBOM_LOG_PATH}/windows_exe_putty_${SBOM_COMP_BOM_REF}.json"
}

@test "build_sbom_json_hashes_arr adds the merge property to an exact duplicate" {
  command -v jo >/dev/null || skip "jo is not installed"
  write_putty_component
  # the same file, name and version found by a second detector carrying an Internal Name
  run build_sbom_json_hashes_arr "${LOG_DIR}/putty.exe" "putty" "0.80" "windows_exe" "NA" "internal_name:plink"
  [ "${status}" -eq 1 ]
  jq -e '[.properties[] | select((.name | endswith(":internal_name")) and .value == "plink")] | length == 1' "${PUTTY_COMPONENT}"
}

@test "sbom_add_merge_property does not add a property the component already has" {
  command -v jo >/dev/null || skip "jo is not installed"
  write_putty_component
  sbom_add_merge_property "${PUTTY_COMPONENT}" "internal_name:plink"
  sbom_add_merge_property "${PUTTY_COMPONENT}" "internal_name:plink"
  # build_sbom_json_properties_arr writes quoted values
  jq '.properties += [{"name": "EMBA:sbom:9:internal_name", "value": "'"'"'pscp'"'"'"}]' "${PUTTY_COMPONENT}" >"${PUTTY_COMPONENT}.tmp"
  mv "${PUTTY_COMPONENT}.tmp" "${PUTTY_COMPONENT}"
  sbom_add_merge_property "${PUTTY_COMPONENT}" "internal_name:pscp"
  jq -e '[.properties[] | select(.name | endswith(":internal_name"))] | length == 2' "${PUTTY_COMPONENT}"
}

@test "sbom_add_merge_property leaves the component unchanged without a merge property" {
  command -v jo >/dev/null || skip "jo is not installed"
  write_putty_component
  cp "${PUTTY_COMPONENT}" "${LOG_DIR}/before.json"
  sbom_add_merge_property "${PUTTY_COMPONENT}" ""
  cmp "${PUTTY_COMPONENT}" "${LOG_DIR}/before.json"
}

@test "sbom_add_merge_property leaves an unreadable component unchanged" {
  local lCOMPONENT="${LOG_DIR}/broken.json"
  echo '{broken' >"${lCOMPONENT}"
  cp "${lCOMPONENT}" "${LOG_DIR}/before.json"
  run sbom_add_merge_property "${lCOMPONENT}" "internal_name:plink"
  [ "${status}" -eq 0 ]
  cmp "${lCOMPONENT}" "${LOG_DIR}/before.json"
  [ ! -e "${lCOMPONENT}.merge" ]
}
