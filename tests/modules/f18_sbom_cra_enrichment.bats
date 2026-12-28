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
# Author(s): Mihai Macarie

# shellcheck disable=SC1091,SC2016,SC2034,SC2317

load ../setup.bash
bats_require_minimum_version 1.5.0

setup() {
  setup_emba_test_env
  source "${HELP_DIR}/helpers_emba_print.sh"
  source "${HELP_DIR}/helpers_emba_sbom_cra.sh"
  source "${MOD_DIR}/F18_sbom_cra_enrichment.sh"

  export SBOM_LOG_PATH="${LOG_DIR}/SBOM"
  export FIRMWARE_PATH="${LOG_DIR}/firmware"
  export CRA_SBOM_ENRICH=1
  export END_FILE="${TMP_DIR}/f18-module-end"
  export CURL_CALLS="${TMP_DIR}/curl-calls"
  export FAIL_EXACT_VERSION=0
  ROOT_PATH=("${LOG_DIR}/firmware")

  mkdir -p "${SBOM_LOG_PATH}" "${TMP_DIR}/bin" "${LOG_DIR}/firmware/var/lib/dpkg" "${LOG_DIR}/firmware/lib/apk/db"

  # curl mock - dispatches on the URL and records invocations
  cat >"${TMP_DIR}/bin/curl" <<'EOF'
#!/bin/bash
echo "$@" >>"${CURL_CALLS}"
lURL="${@: -1}"
lOUT=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then lOUT="$2"; shift 2; continue; fi
  shift
done
lWRITE() {
  if [[ -n "${lOUT}" ]]; then
    printf '%s\n' "$@" >"${lOUT}"
  else
    printf '%s\n' "$@"
  fi
}
if [[ "${lURL}" == *"archlinux.org"* ]]; then
  lWRITE '{"results":[{"name":"test","licenses":["MIT","BSD-2-Clause"]}]}'
  exit 0
fi
if [[ "${lURL}" == *"pypi.org"* ]]; then
  lWRITE '{"info":{"name":"test","license_expression":"MIT OR Apache-2.0"}}'
  exit 0
fi
if [[ "${lURL}" == */ ]]; then
  lWRITE '<a href="adduser_3.138_copyright">adduser_3.138_copyright</a>'
  exit 0
fi
if [[ "${FAIL_EXACT_VERSION}" -eq 1 ]] && [[ "${lURL}" == *"_3.134_copyright" ]]; then
  exit 22
fi
lWRITE 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' 'Files: *' 'License: GPL-2+'
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/curl"
  export PATH="${TMP_DIR}/bin:${PATH}"

  printf '%s\n' \
    'Package: adduser' \
    'Status: install ok installed' \
    'Version: 3.134' \
    'Maintainer: Debian Adduser Developers <adduser@packages.debian.org>' \
    '' \
    'Package: apt-transport-https' \
    'Status: install ok installed' \
    'Version: 2.6.1' \
    'Source: apt (2.6.1)' \
    '' >"${LOG_DIR}/firmware/var/lib/dpkg/status"

  printf '%s\n' \
    'P:alpine-baselayout' \
    'V:3.6.5-r0' \
    'A:x86_64' \
    'L:LGPL-2.0-only' \
    'm:Natanael Copa <ncopa@alpinelinux.org>' \
    '' >"${LOG_DIR}/firmware/lib/apk/db/installed"

  module_log_init() { :; }
  module_title() { :; }
  pre_module_reporter() { :; }
  sub_module_title() { :; }
  print_output() { :; }
  print_dot() { :; }
  print_ln() { :; }
  write_csv_log() { :; }
  module_end_log() { printf '%s\n' "$2" >"${END_FILE}"; }
}

teardown() {
  teardown_emba_test_env
}

@test "F18 enriches Debian and Alpine components with licenses and supplier data" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}},
    {"bom-ref": "ref-apt-transport", "type": "library", "name": "apt-transport-https", "version": "2.6.1", "purl": "pkg:deb/debian/apt-transport-https@2.6.1?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}},
    {"bom-ref": "ref-alpine", "type": "library", "name": "alpine-baselayout", "version": "3.6.5-r0", "purl": "pkg:apk/alpine/alpine-baselayout@3.6.5-r0?arch=x86_64&distro=alpine-3.20", "supplier": {"name": "Unknown"}},
    {"bom-ref": "ref-unknown", "type": "library", "name": "untracked.bin", "version": "NA", "hashes": [{"alg": "MD5", "content": "hash"}], "supplier": {"name": "Unknown"}}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ "$(<"${END_FILE}")" -eq 3 ]
  [ -f "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json" ]
  [ -f "${SBOM_LOG_PATH}/CRA_SBOM_report.md" ]
  [ "$(jq -r '.components[] | select(.name == "adduser") | .licenses[0].license.id' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "GPL-2.0-or-later" ]
  [ "$(jq -r '.components[] | select(.name == "adduser") | .supplier.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "Debian Adduser Developers <adduser@packages.debian.org>" ]
  [ "$(jq -r '.components[] | select(.name == "adduser") | .properties[] | select(.name == "ema:cra:license-source") | .value' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "debian-copyright" ]
  [ "$(jq -r '.components[] | select(.name == "alpine-baselayout") | .licenses[0].license.id' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "LGPL-2.0-only" ]
  [ "$(jq -r '.components[] | select(.name == "alpine-baselayout") | .properties[] | select(.name == "ema:cra:license-source") | .value' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "apk-installed-db" ]
  [ "$(jq -r '.components[] | select(.name == "untracked.bin") | .licenses' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "null" ]
  [ "$(jq -r '.components[] | select(.name == "untracked.bin") | .supplier.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "Unknown" ]
  [ "$(jq -r '.properties[] | select(.name == "ema:cra:scope") | .value' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "package components and kernel modules resolvable from the extracted rootfs package databases (best-effort enrichment; the SBOM covers all components detected in the firmware)" ]
  grep -Fq "apt_2.6.1_copyright" "${CURL_CALLS}"
  grep -Fq "adduser_3.134_copyright" "${CURL_CALLS}"
}

@test "F18 resolves superseded Debian versions through the index fallback" {
  export FAIL_EXACT_VERSION=1
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ "$(<"${END_FILE}")" -eq 1 ]
  [ "$(jq -r '.components[] | select(.name == "adduser") | .licenses[0].license.id' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "GPL-2.0-or-later" ]
  grep -Fq "adduser_3.138_copyright" "${CURL_CALLS}"
}

@test "F18 parses legacy copyright files without machine readable headers" {
  local lCOPYRIGHT_FILE="${TMP_DIR}/legacy_copyright"
  printf '%s\n' \
    'Copyright (c) 1990-2008 Info-ZIP.' \
    'Permission is granted to anyone to use this software for any purpose,' \
    'including commercial applications, and to alter it and redistribute it' \
    'freely, subject to the following restrictions:' >"${lCOPYRIGHT_FILE}"

  run cra_parse_legacy_copyright "${lCOPYRIGHT_FILE}"

  [ "${status}" -eq 0 ]
  [[ "${output}" == *"license=Info-ZIP"* ]]
}

@test "F18 parses the pacman desc license section without leaking headers" {
  mkdir -p "${LOG_DIR}/firmware/var/lib/pacman/local/test-1.0"
  local lDESC_FILE="${LOG_DIR}/firmware/var/lib/pacman/local/test-1.0/desc"
  printf '%s\n' '%LICENSE%' 'MIT' '' '%ARCH%' 'x86_64' '' '%BUILDDATE%' '123' >"${lDESC_FILE}"

  local lRESULT=""
  lRESULT="$(cra_resolve_pacman test "${LOG_DIR}/firmware" "${TMP_DIR}/cache" || true)"

  [[ "${lRESULT}" == *"license=MIT"* ]]
  [[ "${lRESULT}" != *"license=%ARCH%"* ]]
  [[ "${lRESULT}" != *"x86_64"* ]]
}

@test "F18 resolves rpm licenses and vendors from the rpm database" {
  cat >"${TMP_DIR}/bin/rpm" <<'EOF'
#!/bin/bash
printf 'curl\tASL 2.0 and MIT\tFedora Project\n'
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/rpm"
  mkdir -p "${LOG_DIR}/firmware/var/lib/rpm"

  local lRESULT=""
  lRESULT="$(cra_resolve_rpm curl "${ROOT_PATH[0]}" "${FIRMWARE_PATH}" "${TMP_DIR}/cache" || true)"

  [[ "${lRESULT}" == *"source=rpmdb"* ]]
  [[ "${lRESULT}" == *"supplier=Fedora Project"* ]]
  [[ "${lRESULT}" == *"license=Apache-2.0"* ]]
  [[ "${lRESULT}" == *"license=MIT"* ]]
  [[ "${lRESULT}" != *"license=ASL"* ]]
}

@test "F18 resolves Arch packages through the archlinux.org API fallback" {
  local lRESULT=""
  lRESULT="$(cra_resolve_pacman arch-missing "${LOG_DIR}/firmware" "${TMP_DIR}/cache" || true)"

  [[ "${lRESULT}" == *"source=arch-api"* ]]
  [[ "${lRESULT}" == *"license=MIT"* ]]
  [[ "${lRESULT}" == *"license=BSD-2-Clause"* ]]
}

@test "F18 resolves Python packages through the PyPI JSON API" {
  local lRESULT=""
  lRESULT="$(cra_resolve_pypi requests 2.31.0 "${TMP_DIR}/cache" || true)"

  [[ "${lRESULT}" == *"source=pypi-json"* ]]
  [[ "${lRESULT}" == *"license_expr=MIT OR Apache-2.0"* ]]
}

@test "F18 maps Debian shortnames to correct SPDX terms" {
  [ "$(map_debian_license_shortname "GPLv2")" = "GPL-2.0-only" ]
  [ "$(map_debian_license_shortname "GPLv2+")" = "GPL-2.0-or-later" ]
  [ "$(map_debian_license_shortname "LGPL-2")" = "LGPL-2.0-only" ]
  [ "$(map_debian_license_shortname "LGPL-2.1")" = "LGPL-2.1-only" ]
  [ "$(map_debian_license_shortname "LGPL-2.1+")" = "LGPL-2.1-or-later" ]
  [ "$(map_debian_license_shortname "GPL-2.0-only")" = "GPL-2.0-only" ]
  [ "$(map_debian_license_shortname "Apache 2.0")" = "Apache-2.0" ]
  [ -z "$(map_debian_license_shortname "some-unknown-token")" ]
}

@test "F18 preserves license exceptions as component properties" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF
  cat >"${TMP_DIR}/bin/curl" <<'EOF'
#!/bin/bash
lOUT=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then lOUT="$2"; shift 2; continue; fi
  shift
done
printf '%s
' 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' 'Files: *' 'License: GPL-2+ with OpenSSL exception' >"${lOUT}"
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/curl"

  F18_sbom_cra_enrichment

  [ "$(jq -r '.components[] | select(.name == "adduser") | .licenses[0].license.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "GPL-2+ with OpenSSL exception" ]
  [ "$(jq -r '.components[] | select(.name == "adduser") | .properties[] | select(.name == "ema:cra:license-exception") | .value' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "OpenSSL exception" ]
}

@test "F18 uses the offline rootfs copyright file before downloading" {
  mkdir -p "${LOG_DIR}/firmware/usr/share/doc/adduser"
  printf '%s
' 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' 'Files: *' 'License: MIT' >"${LOG_DIR}/firmware/usr/share/doc/adduser/copyright"
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ "$(jq -r '.components[] | select(.name == "adduser") | .licenses[0].license.id' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "MIT" ]
  [ ! -s "${CURL_CALLS}" ]
}

@test "F18 preserves uppercase AND/OR operators in deb copyright files" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF
  cat >"${TMP_DIR}/bin/curl" <<'EOF'
#!/bin/bash
lOUT=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then lOUT="$2"; shift 2; continue; fi
  shift
done
printf '%s
' 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' 'Files: *' 'License: MIT OR GPL-2.0-only' >"${lOUT}"
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/curl"

  F18_sbom_cra_enrichment

  [ "$(jq -r '.components[] | select(.name == "adduser") | .licenses[0].license.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "MIT OR GPL-2.0-only" ]
  [ -z "$(jq -r '.components[] | select(.name == "adduser") | .licenses[] | select(.license.name == "OR") | .license.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" ]
}

@test "F18 resolves the opkg architecture from the queried package record" {
  mkdir -p "${LOG_DIR}/firmware/usr/lib/opkg"
  printf '%s
' 'Package: base-files' 'Architecture: all' '' 'Package: test-pkg' 'Architecture: mipsel_24kc' '' >"${LOG_DIR}/firmware/usr/lib/opkg/status"
  cat >"${TMP_DIR}/bin/curl" <<'EOF'
#!/bin/bash
echo "$@" >>"${CURL_CALLS}"
lOUT=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then lOUT="$2"; shift 2; continue; fi
  shift
done
printf '%s
' 'Package: test-pkg' 'License: MIT' >"${lOUT}"
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/curl"

  local lRESULT=""
  lRESULT="$(cra_resolve_opkg openwrt-23.05 test-pkg "" "${LOG_DIR}/firmware" "${TMP_DIR}/cache" || true)"

  [[ "${lRESULT}" == *"license=MIT"* ]]
  grep -Fq "mipsel_24kc" "${CURL_CALLS}"
  run ! grep -Fq "/all/packages" "${CURL_CALLS}"
}

@test "F18 emits PyPI expressions as CycloneDX license expressions" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-requests", "type": "library", "name": "requests", "version": "2.31.0", "purl": "pkg:pypi/debian/requests@2.31.0&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ "$(jq -r '.components[] | select(.name == "requests") | .licenses[0].expression' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "MIT OR Apache-2.0" ]
}

@test "F18 handles free-text PyPI license values as license names" {
  cat >"${TMP_DIR}/bin/curl" <<'EOF'
#!/bin/bash
lOUT=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then lOUT="$2"; shift 2; continue; fi
  shift
done
if [[ -n "${lOUT}" ]]; then
  printf '%s
' '{"info":{"license":"MIT License"}}' >"${lOUT}"
else
  printf '%s
' '{"info":{"license":"MIT License"}}'
fi
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/curl"

  local lRESULT=""
  lRESULT="$(cra_resolve_pypi freetext 1.0 "${TMP_DIR}/cache" || true)"

  [[ "${lRESULT}" == *"license=MIT License"* ]]
  [[ "${lRESULT}" != *"license_expr="* ]]
}

@test "F18 enriches kernel modules offline via modinfo" {
  mkdir -p "${LOG_DIR}/firmware/usr/lib/modules/test"
  printf 'license:        GPL\n' >"${LOG_DIR}/firmware/usr/lib/modules/test/test_mod.ko"
  cat >"${TMP_DIR}/bin/modinfo" <<'EOF'
#!/bin/bash
lFILE="${@: -1}"
grep "^license:" "${lFILE}" 2>/dev/null
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/modinfo"
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-kmod", "type": "library", "group": "kernel_module", "name": "test_mod.ko", "version": "1.0", "properties": [{"name": "EMBA:sbom:source_location:1:source_path", "value": "'/logs/firmware/usr/lib/modules/test/test_mod.ko'"}]}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ "$(jq -r '.components[] | select(.name == "test_mod.ko") | .licenses[0].license.id' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "GPL-2.0-only" ]
  [ "$(jq -r '.components[] | select(.name == "test_mod.ko") | .supplier.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "Linux kernel project" ]
  [ "$(jq -r '.components[] | select(.name == "test_mod.ko") | .properties[] | select(.name == "ema:cra:license-source") | .value' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "modinfo" ]
}

@test "F18 resolves pip packages offline from the extracted metadata" {
  mkdir -p "${LOG_DIR}/firmware/usr/lib/python3/site-packages/fail2ban-1.0.2-py3.12.egg-info"
  printf '%s
' 'Metadata-Version: 2.1' 'Name: fail2ban' 'Version: 1.0.2' 'License: GPL' '' 'Fail2Ban scans log files' >"${LOG_DIR}/firmware/usr/lib/python3/site-packages/fail2ban-1.0.2-py3.12.egg-info/PKG-INFO"

  local lRESULT=""
  lRESULT="$(cra_resolve_pip_local fail2ban 1.0.2 "${LOG_DIR}/firmware" || true)"

  [[ "${lRESULT}" == *"source=pip-metadata-local"* ]]
  [[ "${lRESULT}" == *"license=GPL"* ]]
}

@test "F18 reports OS identification rows with supplier only" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-os", "type": "operating-system", "name": "debian_linux", "version": "12.7", "purl": "pkg:binary/debian/debian_linux@12.7?arch=x64&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ "$(jq -r '.components[] | select(.name == "debian_linux") | .supplier.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "Debian" ]
  [ "$(<"${END_FILE}")" -eq 1 ]
}

@test "F18 keeps the dependency repair and report when no component is enriched" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-libc6", "type": "library", "name": "libc6", "version": "2.36"}
  ],
  "dependencies": [
    {"ref": "ref-libc6", "dependsOn": ["78868d08-2040-4112-b1e6-ff6087295da9-NO_VALID_REF-libc6"]}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ -f "${SBOM_LOG_PATH}/CRA_SBOM_report.md" ]
  [ "$(jq -r '.dependencies[] | .dependsOn[0]' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "ref-libc6" ]
}

@test "F18 reports F17 VEX results in the CRA report" {
  mkdir -p "${LOG_DIR}/f17_cve_bin_tool/json"
  printf '%s\n' '{"id":"CVE-2024-1234","affects":[{"ref":"ref-adduser"}]}' >"${LOG_DIR}/f17_cve_bin_tool/json/vex.json"
  printf '%s\n' '{"vulnerabilities":[{"id":"CVE-2024-1234","affects":[{"ref":"ref-adduser"}]},{"id":"CVE-2024-1234","affects":[{"ref":"ref-adduser"}]}]}' >"${SBOM_LOG_PATH}/EMBA_sbom_vex_only.json"
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF

  F18_sbom_cra_enrichment

  grep -Fq "Components with known vulnerabilities (F17 VEX): 1" "${SBOM_LOG_PATH}/CRA_SBOM_report.md"
  grep -Fq "Documented CVEs: 1" "${SBOM_LOG_PATH}/CRA_SBOM_report.md"
  grep -Fq "VEX document" "${SBOM_LOG_PATH}/CRA_SBOM_report.md"
}

@test "F18 repairs dangling dependency references" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}},
    {"bom-ref": "ref-libc6", "type": "library", "name": "libc6", "version": "2.36"},
    {"bom-ref":"another", "type":"library", "name":"libc6", "purl":"pkg:rpm/example/libc6@1"}
  ],
  "dependencies": [
    {"ref": "ref-adduser", "dependsOn": ["78868d08-2040-4112-b1e6-ff6087295da9-NO_VALID_REF-libc6","missing-NO_VALID_REF-absent"]},
    {"ref":"ref-libc6","dependsOn":[]}
  ]
}
EOF

  F18_sbom_cra_enrichment

  [ "$(jq -r '.dependencies[] | select(.ref == "ref-adduser") | .dependsOn[0]' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "ref-libc6" ]
  grep -Fq "Unmatched or ambiguous dependency edges removed | 1" "${SBOM_LOG_PATH}/CRA_SBOM_report.md"
  grep -Fq "Dependency edges repaired by F18 | 1" "${SBOM_LOG_PATH}/CRA_SBOM_report.md"
}

@test "F18 stays disabled without the profile variable" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}
EOF
  export CRA_SBOM_ENRICH=0

  F18_sbom_cra_enrichment

  [ ! -e "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json" ]
  [ ! -e "${SBOM_LOG_PATH}/CRA_SBOM_report.md" ]
  [ "$(<"${END_FILE}")" -eq 0 ]
}

@test "F18 reports a gap when F17 VEX results are missing" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-adduser", "type": "library", "name": "adduser", "version": "3.134", "purl": "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF

  F18_sbom_cra_enrichment

  grep -Fq "No F17 VEX results available" "${SBOM_LOG_PATH}/CRA_SBOM_report.md"
}

@test "F18 handles a missing SBOM gracefully" {
  rm -f "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json"

  F18_sbom_cra_enrichment

  [ ! -e "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json" ]
  [ "$(<"${END_FILE}")" -eq 0 ]
}
@test "F18 ignores free-text License boilerplate lines in DEP-5 files" {
  cat >"${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "ref-autoconf", "type": "library", "name": "autoconf", "version": "2.71-3", "purl": "pkg:deb/debian/autoconf@2.71-3?arch=all&distro=debian-12", "supplier": {"name": "Unknown"}}
  ]
}
EOF
  printf '%s\n' \
    'Package: autoconf' \
    'Status: install ok installed' \
    'Version: 2.71-3' \
    '' >"${LOG_DIR}/firmware/var/lib/dpkg/status"
  cat >"${TMP_DIR}/bin/curl" <<'EOF'
#!/bin/bash
lOUT=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then lOUT="$2"; shift 2; continue; fi
  shift
done
printf '%s
' 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' 'Files: *' 'License: GPL-3+ with Autoconf-exception-3.0' 'License: This file is free software; the Free Software Foundation gives unlimited permission to copy and/or distribute it, with or without modifications, as long as this notice is preserved.' >"${lOUT}"
exit 0
EOF
  chmod 755 "${TMP_DIR}/bin/curl"

  F18_sbom_cra_enrichment

  [ "$(jq -r '.components[] | select(.name == "autoconf") | .licenses[0].license.name' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "GPL-3+ with Autoconf-exception-3.0" ]
  [ "$(jq -r '.components[] | select(.name == "autoconf") | .properties[] | select(.name == "ema:cra:license-exception") | .value' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" = "Autoconf-exception-3.0" ]
  [ -z "$(jq -r '.components[] | select(.name == "autoconf") | [.licenses[].license.name? // empty | select(test("disclaimer|software|notice"))] | join(",")' "${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json")" ]
}

@test "F18 reads prepared Docker responses and records missing URLs without curl" {
  export CONTAINER_NUMBER=1 EXT_DIR="${TMP_DIR}/external"
  local lURL="https://pypi.org/pypi/example/json"
  local lKEY=""
  lKEY="$(printf '%s' "${lURL}" | sha256sum | cut -d' ' -f1)"
  run cra_fetch_url "${lURL}"
  [ "${status}" -eq 1 ]
  grep -Fxq "${lURL}" "${SBOM_LOG_PATH}/CRA_metadata_urls.txt"
  mkdir -p "${EXT_DIR}/cra_metadata"
  echo metadata >"${EXT_DIR}/cra_metadata/${lKEY}"
  cra_fetch_url "${lURL}" -o "${TMP_DIR}/response"
  [ "$(<"${TMP_DIR}/response")" = metadata ]
  [ ! -s "${CURL_CALLS}" ]
}

@test "F18 resolves absolute and relative documentation links inside the firmware" {
  local lROOT="${ROOT_PATH[0]}"
  mkdir -p "${lROOT}/usr/share/doc/base" "${lROOT}/licenses"
  ln -s base "${lROOT}/usr/share/doc/example"
  ln -s /licenses/example "${lROOT}/usr/share/doc/base/copyright"
  touch "${lROOT}/licenses/example"
  [ "$(cra_rootfs_file "${lROOT}" /usr/share/doc/example/copyright)" = "${lROOT}/licenses/example" ]
}
