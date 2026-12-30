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
  export LOG_PATH_MODULE="${LOG_DIR}"
  # shellcheck source=helpers/helpers_emba_print.sh
  source "${HELP_DIR}/helpers_emba_print.sh"
  # shellcheck source=modules/L10_system_emulation.sh
  source "${MOD_DIR}/L10_system_emulation.sh"

  TEST_ROOT="${TMP_DIR}/root"
  TEST_OUTSIDE="${TMP_DIR}/outside"
  mkdir -p "${TEST_ROOT}/usr/lib" "${TEST_OUTSIDE}"
  MISSING_FILES=()
}

teardown() {
  teardown_emba_test_env
}

create_firmware_file() {
  local lNAME="${1:-payload.so}"
  printf 'firmware payload %s\n' "${lNAME}" >"${TEST_ROOT}/usr/lib/${lNAME}"
}

run_recovery() {
  recover_missing_files_emulation "${TEST_ROOT}" >"${TMP_DIR}/recovery.log" 2>&1
}

@test "recover_missing_files_emulation recovers a normal relative path" {
  create_firmware_file "libnormal.so"
  MISSING_FILES=("lib/libnormal.so")

  run_recovery

  [ -f "${TEST_ROOT}/lib/libnormal.so" ]
  cmp -s "${TEST_ROOT}/usr/lib/libnormal.so" "${TEST_ROOT}/lib/libnormal.so"
  [ ! -e "${TEST_OUTSIDE}/libnormal.so" ]
}

@test "recover_missing_files_emulation recovers a valid nested path" {
  create_firmware_file "libnested.so"
  MISSING_FILES=("opt/vendor/lib/deep/libnested.so")

  run_recovery

  [ -f "${TEST_ROOT}/opt/vendor/lib/deep/libnested.so" ]
  cmp -s "${TEST_ROOT}/usr/lib/libnested.so" "${TEST_ROOT}/opt/vendor/lib/deep/libnested.so"
}

@test "recover_missing_files_emulation recovers a valid absolute firmware path inside root" {
  local lNAME="libabsolute.so"
  mkdir -p "${TEST_ROOT}/opt/fw"
  printf 'firmware payload %s\n' "${lNAME}" >"${TEST_ROOT}/opt/fw/${lNAME}"
  MISSING_FILES=("/usr/lib/${lNAME}")

  run_recovery

  [ -f "${TEST_ROOT}/usr/lib/${lNAME}" ]
  cmp -s "${TEST_ROOT}/opt/fw/${lNAME}" "${TEST_ROOT}/usr/lib/${lNAME}"
}

@test "recover_missing_files_emulation rejects a single ../ traversal" {
  local lNAME="libescape1.so"
  local lESCAPE_TARGET=""
  create_firmware_file "${lNAME}"
  lESCAPE_TARGET="$(realpath -m -- "${TEST_ROOT}/../outside/${lNAME}")"
  MISSING_FILES=("../outside/${lNAME}")

  run_recovery

  [ ! -e "${lESCAPE_TARGET}" ]
  [ ! -e "${TEST_ROOT}/lib/${lNAME}" ]
  grep -q "Ignoring missing area with traversal components" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects multiple ../ components" {
  local lNAME="libescape2.so"
  local lESCAPE_TARGET=""
  create_firmware_file "${lNAME}"
  lESCAPE_TARGET="$(realpath -m -- "${TEST_ROOT}/../../outside/${lNAME}")"
  MISSING_FILES=("../../outside/${lNAME}")

  run_recovery

  [ ! -e "${lESCAPE_TARGET}" ]
  grep -q "Ignoring missing area with traversal components" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects traversal in the middle of a path" {
  local lNAME="libescape3.so"
  local lESCAPE_TARGET=""
  create_firmware_file "${lNAME}"
  lESCAPE_TARGET="$(realpath -m -- "${TEST_ROOT}/lib/../../outside/${lNAME}")"
  MISSING_FILES=("lib/../../outside/${lNAME}")

  run_recovery

  [ ! -e "${lESCAPE_TARGET}" ]
  grep -q "Ignoring missing area with traversal components" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects absolute path with traversal" {
  local lNAME="libabsescape.so"
  local lESCAPE_TARGET=""
  create_firmware_file "${lNAME}"
  lESCAPE_TARGET="$(realpath -m -- "${TEST_ROOT}/../../outside/${lNAME}")"
  MISSING_FILES=("/../../outside/${lNAME}")

  run_recovery

  [ ! -e "${lESCAPE_TARGET}" ]
  grep -q "Ignoring missing area with traversal components" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects a path resolving to a sibling directory" {
  local lSIBLING="${TEST_ROOT}_evil"
  local lNAME="libsibling.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${lSIBLING}"
  ln -s "${lSIBLING}" "${TEST_ROOT}/sibling_link"
  MISSING_FILES=("sibling_link/${lNAME}")

  run_recovery

  [ ! -e "${lSIBLING}/${lNAME}" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects destination beneath symlink pointing outside root" {
  local lNAME="libsymlinkescape.so"
  create_firmware_file "${lNAME}"
  ln -s "${TEST_OUTSIDE}" "${TEST_ROOT}/escape_link"
  MISSING_FILES=("escape_link/${lNAME}")

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/escape_link/${lNAME}" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects absolute path beneath symlink pointing outside root" {
  local lNAME="libabssymlinkescape.so"
  create_firmware_file "${lNAME}"
  ln -s "${TEST_OUTSIDE}" "${TEST_ROOT}/escape_link"
  MISSING_FILES=("/escape_link/${lNAME}")

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/escape_link/${lNAME}" ]
}

@test "recover_missing_files_emulation does not create directories outside root via symlink" {
  local lNAME="libdircreate.so"
  create_firmware_file "${lNAME}"
  ln -s "${TEST_OUTSIDE}" "${TEST_ROOT}/escape_link"
  MISSING_FILES=("escape_link/new_outside_dir/${lNAME}")

  run_recovery

  [ ! -d "${TEST_OUTSIDE}/new_outside_dir" ]
  [ ! -e "${TEST_OUTSIDE}/new_outside_dir/${lNAME}" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects relative final destination symlink pointing outside root" {
  local lNAME="libfinalsymlink.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/etc"
  ln -s "../../outside/${lNAME}" "${TEST_ROOT}/etc/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  [ -L "${TEST_ROOT}/etc/${lNAME}" ]
  grep -q "Ignoring missing file outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects a dangling symlink pointing outside root" {
  local lNAME="libdanglingsymlink.so"
  create_firmware_file "${lNAME}"
  ln -s "${TEST_OUTSIDE}/not_created" "${TEST_ROOT}/dangling_link"
  MISSING_FILES=("dangling_link/${lNAME}")

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/not_created" ]
  [ ! -e "${TEST_OUTSIDE}/not_created/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/dangling_link/${lNAME}" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation allows a symlink pointing inside root" {
  local lNAME="libinsidelink.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/opt/internal"
  ln -s "opt/internal" "${TEST_ROOT}/inside_link"
  MISSING_FILES=("inside_link/${lNAME}")

  run_recovery

  [ -f "${TEST_ROOT}/opt/internal/${lNAME}" ]
  [ -f "${TEST_ROOT}/inside_link/${lNAME}" ]
  cmp -s "${TEST_ROOT}/usr/lib/${lNAME}" "${TEST_ROOT}/opt/internal/${lNAME}"
  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
}

@test "recover_missing_files_emulation creates non-existent destination with valid parent" {
  local lNAME="libnewdir.so"
  create_firmware_file "${lNAME}"
  MISSING_FILES=("var/lib/empty/${lNAME}")

  run_recovery

  [ -d "${TEST_ROOT}/var/lib/empty" ]
  [ -f "${TEST_ROOT}/var/lib/empty/${lNAME}" ]
  cmp -s "${TEST_ROOT}/usr/lib/${lNAME}" "${TEST_ROOT}/var/lib/empty/${lNAME}"
}

@test "recover_missing_files_emulation preserves existing destination file" {
  local lNAME="libexisting.so"
  mkdir -p "${TEST_ROOT}/lib"
  printf 'ORIGINAL\n' >"${TEST_ROOT}/lib/${lNAME}"
  create_firmware_file "${lNAME}"
  MISSING_FILES=("lib/${lNAME}")

  run_recovery

  [ "$(cat "${TEST_ROOT}/lib/${lNAME}")" = "ORIGINAL" ]
  [ "$(cat "${TEST_ROOT}/usr/lib/${lNAME}")" = "firmware payload ${lNAME}" ]
}

@test "recover_missing_files_emulation rejects empty and malformed paths" {
  create_firmware_file "libdummy.so"
  MISSING_FILES=("" "." "/" "lib/." "!!!")

  run_recovery

  [ ! -e "${TEST_ROOT}/lib" ]
  [ ! -e "${TEST_ROOT}/etc" ]
  grep -q "Ignoring empty missing area" "${TMP_DIR}/recovery.log"
  grep -q "Ignoring invalid missing area" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation normalizes repeated separators and dot components" {
  local lNAME="libcanon.so"
  create_firmware_file "${lNAME}"
  MISSING_FILES=("lib//./nested//${lNAME}")

  run_recovery

  [ -f "${TEST_ROOT}/lib/nested/${lNAME}" ]
  cmp -s "${TEST_ROOT}/usr/lib/${lNAME}" "${TEST_ROOT}/lib/nested/${lNAME}"
}

@test "recover_missing_files_emulation allows legitimate filenames containing two dots" {
  local lNAME="libfoo..so"
  create_firmware_file "${lNAME}"
  MISSING_FILES=("lib/${lNAME}")

  run_recovery

  [ -f "${TEST_ROOT}/lib/${lNAME}" ]
  cmp -s "${TEST_ROOT}/usr/lib/${lNAME}" "${TEST_ROOT}/lib/${lNAME}"
}

@test "recover_missing_files_emulation does not execute shell metacharacters from paths" {
  local lNAME="libshell.so"
  local lMARKER="${TMP_DIR}/l10_injection_marker"
  create_firmware_file "${lNAME}"
  MISSING_FILES=("lib/evil\$(touch\${IFS}${lMARKER}).so" "lib/${lNAME}")

  run_recovery

  [ ! -e "${lMARKER}" ]
  [ -f "${TEST_ROOT}/lib/${lNAME}" ]
}

@test "recover_missing_files_emulation continues after rejecting an unsafe path" {
  local lUNSAFE="libunsafe.so"
  local lSAFE="libsafe.so"
  local lESCAPE_TARGET=""
  create_firmware_file "${lUNSAFE}"
  create_firmware_file "${lSAFE}"
  lESCAPE_TARGET="$(realpath -m -- "${TEST_ROOT}/../outside/${lUNSAFE}")"
  MISSING_FILES=("../outside/${lUNSAFE}" "lib/${lSAFE}")

  run_recovery

  [ ! -e "${lESCAPE_TARGET}" ]
  [ -f "${TEST_ROOT}/lib/${lSAFE}" ]
  cmp -s "${TEST_ROOT}/usr/lib/${lSAFE}" "${TEST_ROOT}/lib/${lSAFE}"
  grep -q "Ignoring missing area with traversal components" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation safely skips a missing emulation root" {
  local lABSENT_ROOT="${TMP_DIR}/absent/root"
  create_firmware_file "libabsentroot.so"
  MISSING_FILES=("lib/libabsentroot.so")

  recover_missing_files_emulation "${lABSENT_ROOT}" >"${TMP_DIR}/recovery.log" 2>&1

  [ ! -e "${TMP_DIR}/absent" ]
  grep -q "Cannot resolve emulation root" "${TMP_DIR}/recovery.log"
}
