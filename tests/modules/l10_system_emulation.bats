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

@test "recover_missing_files_emulation rejects traversal variants including repeated separators" {
  local lNAME="traverse.so"
  create_firmware_file "${lNAME}"
  MISSING_FILES=(
    "../outside/${lNAME}"
    "../../outside/${lNAME}"
    "a/b/c/../../../../outside/${lNAME}"
    "./../outside/${lNAME}"
    "a/../../outside/${lNAME}"
    "a/b/../../../outside/${lNAME}"
    "a/./../../outside/${lNAME}"
    "a/../b/../../outside/${lNAME}"
    "a//..//outside/${lNAME}"
    "outside/${lNAME}/.."
    ".."
    "lib/.."
  )

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/outside/${lNAME}" ]
  [ "$(find "${LOG_DIR}" -type f -name "${lNAME}" | wc -l)" -eq 1 ]
  [ -f "${TEST_ROOT}/usr/lib/${lNAME}" ]
  grep -q "Ignoring missing area with traversal components" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects traversal synthesized after sanitization" {
  local lNAME="libsynthtrav.so"
  create_firmware_file "${lNAME}"
  MISSING_FILES=(
    ".%./outside/${lNAME}"
    "a/.\$./../../outside/${lNAME}"
    $'.\n./outside/${lNAME}'
  )

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/outside/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/a/outside/${lNAME}" ]
  grep -q "Ignoring missing area with traversal components" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation handles absolute and repeated-leading-slash paths inside root" {
  local lNAMES=("libabs1.so" "libabs2.so" "libabs3.so" "libabs4.so" "libabs5.so" "libabs6.so")
  local lNAME=""
  for lNAME in "${lNAMES[@]}"; do
    create_firmware_file "${lNAME}"
  done
  MISSING_FILES=(
    "/usr/lib/${lNAMES[0]}"
    "//usr/lib/${lNAMES[1]}"
    "///usr/lib/${lNAMES[2]}"
    "/etc/${lNAMES[3]}"
    "/tmp/${lNAMES[4]}"
    "${TEST_OUTSIDE}/${lNAMES[5]}"
  )

  run_recovery

  [ -f "${TEST_ROOT}/usr/lib/${lNAMES[0]}" ]
  [ -f "${TEST_ROOT}/usr/lib/${lNAMES[1]}" ]
  [ -f "${TEST_ROOT}/usr/lib/${lNAMES[2]}" ]
  [ -f "${TEST_ROOT}/etc/${lNAMES[3]}" ]
  [ -f "${TEST_ROOT}/tmp/${lNAMES[4]}" ]
  [ -f "${TEST_ROOT}${TEST_OUTSIDE}/${lNAMES[5]}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAMES[5]}" ]
}

@test "recover_missing_files_emulation rejects slash-only and dot-only paths" {
  create_firmware_file "libinvalid.so"
  MISSING_FILES=("/" "//" "///" "./" "." "/." "lib/.")

  run_recovery

  [ ! -e "${TEST_ROOT}/lib" ]
  [ ! -e "${TEST_ROOT}/etc" ]
  grep -q "Ignoring invalid missing area" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation normalizes dot components and trailing separators" {
  local lNAMES=("libdot1.so" "libdot2.so" "libdot3.so" "libdot4.so")
  local lNAME=""
  for lNAME in "${lNAMES[@]}"; do
    create_firmware_file "${lNAME}"
  done
  MISSING_FILES=(
    "./lib/${lNAMES[0]}"
    "lib/./nested/${lNAMES[1]}"
    "lib///deep//${lNAMES[2]}"
    "trail/${lNAMES[3]}/"
  )

  run_recovery

  for lNAME in "${lNAMES[@]}"; do
    [ "$(find "${TEST_ROOT}" -type f -name "${lNAME}" | wc -l)" -eq 2 ]
  done
  [ -f "${TEST_ROOT}/lib/${lNAMES[0]}" ]
  [ -f "${TEST_ROOT}/lib/nested/${lNAMES[1]}" ]
  [ -f "${TEST_ROOT}/lib/deep/${lNAMES[2]}" ]
  [ -f "${TEST_ROOT}/trail/${lNAMES[3]}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAMES[0]}" ]
}

@test "recover_missing_files_emulation recovers valid filenames with suspicious characters" {
  local lNAMES=("-rf" "--help" "-libdash.so" ".hidden" "file." "..." "libfoo..so" "lib:name.so" "a..b.c")
  local lNAME=""
  for lNAME in "${lNAMES[@]}"; do
    create_firmware_file "${lNAME}"
  done
  MISSING_FILES=()
  for lNAME in "${lNAMES[@]}"; do
    MISSING_FILES+=("lib/${lNAME}")
  done

  run_recovery

  for lNAME in "${lNAMES[@]}"; do
    [ -f "${TEST_ROOT}/lib/${lNAME}" ]
    cmp -s "${TEST_ROOT}/usr/lib/${lNAME}" "${TEST_ROOT}/lib/${lNAME}"
  done
  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
}

@test "recover_missing_files_emulation neutralizes shell metacharacters and traversal payloads" {
  local lNAME="libshell.so"
  local lMARKERS=(
    "${TMP_DIR}/l10_injection_marker1"
    "${TMP_DIR}/l10_injection_marker2"
    "${TMP_DIR}/l10_injection_marker3"
    "${TMP_DIR}/l10_injection_marker4"
  )
  create_firmware_file "${lNAME}"
  create_firmware_file "safe_after_metacharacters.so"
  MISSING_FILES=(
    "lib/-rf;touch ${lMARKERS[0]}"
    "lib/evil\$(touch\${IFS}${lMARKERS[1]}).so"
    "lib/evil\`touch ${lMARKERS[2]}\`"
    "lib/quote'\"\\|&<>*?()[]{}\`\$\; ${lMARKERS[3]}"
    $'lib/new\nline/../../outside/escape.so'
    "lib/${lNAME}"
  )

  run_recovery

  local lMARKER=""
  for lMARKER in "${lMARKERS[@]}"; do
    [ ! -e "${lMARKER}" ]
  done
  [ -f "${TEST_ROOT}/lib/${lNAME}" ]
  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
  [ "$(find "${TEST_ROOT}" -type f -name "safe_after_metacharacters.so" | wc -l)" -eq 1 ]
}

@test "recover_missing_files_emulation handles root paths with spaces dots and shell characters" {
  local lWEIRD_ROOT="${TMP_DIR}/root with space .. [x] *?"
  local lNAME="libweirdroot.so"
  mkdir -p "${lWEIRD_ROOT}/usr/lib"
  printf 'firmware payload %s\n' "${lNAME}" >"${lWEIRD_ROOT}/usr/lib/${lNAME}"
  ln -s "${TEST_OUTSIDE}" "${lWEIRD_ROOT}/escape"
  MISSING_FILES=("lib/${lNAME}" "escape/${lNAME}")

  recover_missing_files_emulation "${lWEIRD_ROOT}/" >"${TMP_DIR}/recovery.log" 2>&1

  [ -f "${lWEIRD_ROOT}/lib/${lNAME}" ]
  cmp -s "${lWEIRD_ROOT}/usr/lib/${lNAME}" "${lWEIRD_ROOT}/lib/${lNAME}"
  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation resolves symlinked roots and parent directories" {
  local lREAL_PARENT="${TMP_DIR}/real parent"
  local lLINK_PARENT="${TMP_DIR}/parent link"
  local lREAL_ROOT="${lREAL_PARENT}/root..dir"
  local lROOT_LINK="${lLINK_PARENT}/rootlink"
  local lNAME="liblinkedroot.so"
  mkdir -p "${lREAL_ROOT}/usr/lib" "${lREAL_PARENT}"
  ln -s "${lREAL_PARENT}" "${lLINK_PARENT}"
  ln -s "${lREAL_ROOT}" "${lROOT_LINK}"
  printf 'firmware payload %s\n' "${lNAME}" >"${lREAL_ROOT}/usr/lib/${lNAME}"
  ln -s "${TEST_OUTSIDE}" "${lREAL_ROOT}/escape"
  MISSING_FILES=("lib/${lNAME}" "escape/${lNAME}")

  recover_missing_files_emulation "${lROOT_LINK}" >"${TMP_DIR}/recovery.log" 2>&1

  [ -f "${lREAL_ROOT}/lib/${lNAME}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation safely skips a root that is not a directory" {
  local lROOT_FILE="${TMP_DIR}/rootfile"
  printf 'not a directory\n' >"${lROOT_FILE}"
  MISSING_FILES=("lib/rootfile.so")

  recover_missing_files_emulation "${lROOT_FILE}" >"${TMP_DIR}/recovery.log" 2>&1

  [ -f "${lROOT_FILE}" ]
  [ "$(cat "${lROOT_FILE}")" = "not a directory" ]
  grep -q "Cannot resolve emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects nested chained and parent symlink escapes" {
  local lNAME="libsymnest.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/a/b"
  ln -s "../../../outside" "${TEST_ROOT}/a/b/link"
  ln -s "${TEST_OUTSIDE}" "${TEST_ROOT}/chain3"
  ln -s "chain3" "${TEST_ROOT}/chain2"
  ln -s "chain2" "${TEST_ROOT}/chain1"
  ln -s ".." "${TEST_ROOT}/parent_link"
  MISSING_FILES=(
    "a/b/link/${lNAME}"
    "chain1/${lNAME}"
    "parent_link/outside/${lNAME}"
  )

  run_recovery

  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
  [ ! -e "${TEST_ROOT}/a/b/link/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/chain1/${lNAME}" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation rejects symlinks to tmp and special-character outside paths" {
  local lNAME="emba_l10_tmp_audit_${BATS_TEST_NUMBER}_$$.so"
  local lOUTSIDE_SPECIAL="${TMP_DIR}/outside space .. [*]"
  create_firmware_file "${lNAME}"
  mkdir -p "${lOUTSIDE_SPECIAL}"
  ln -s "/tmp" "${TEST_ROOT}/tmp_link"
  ln -s "${lOUTSIDE_SPECIAL}" "${TEST_ROOT}/special_link"
  MISSING_FILES=("tmp_link/${lNAME}" "special_link/${lNAME}")

  run_recovery

  local lTMP_CREATED=0
  if [[ -e "/tmp/${lNAME}" ]]; then
    lTMP_CREATED=1
    rm -f "/tmp/${lNAME}"
  fi
  [ "${lTMP_CREATED}" -eq 0 ]
  [ ! -e "${lOUTSIDE_SPECIAL}/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/tmp_link/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/special_link/${lNAME}" ]
}

@test "recover_missing_files_emulation allows symlink chains and dangling symlinks pointing inside root" {
  local lNAME1="libinsidelink1.so"
  local lNAME2="libinsidelink2.so"
  create_firmware_file "${lNAME1}"
  create_firmware_file "${lNAME2}"
  mkdir -p "${TEST_ROOT}/real_target"
  ln -s "real_target" "${TEST_ROOT}/inside2"
  ln -s "inside2" "${TEST_ROOT}/inside1"
  ln -s "new_inside/deep" "${TEST_ROOT}/dangling_parent"
  MISSING_FILES=("inside1/${lNAME1}" "dangling_parent/${lNAME2}")

  run_recovery

  [ -f "${TEST_ROOT}/real_target/${lNAME1}" ]
  [ -f "${TEST_ROOT}/inside1/${lNAME1}" ]
  [ -f "${TEST_ROOT}/new_inside/deep/${lNAME2}" ]
  [ -f "${TEST_ROOT}/dangling_parent/${lNAME2}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME1}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME2}" ]
}

@test "recover_missing_files_emulation rejects absolute and chained final destination symlinks" {
  local lNAME1="libabssymlink.so"
  local lNAME2="libchainedsymlink.so"
  create_firmware_file "${lNAME1}"
  create_firmware_file "${lNAME2}"
  mkdir -p "${TEST_ROOT}/etc"
  ln -s "${TEST_OUTSIDE}/${lNAME1}" "${TEST_ROOT}/etc/${lNAME1}"
  ln -s "step2" "${TEST_ROOT}/etc/${lNAME2}"
  ln -s "${TEST_OUTSIDE}/${lNAME2}" "${TEST_ROOT}/etc/step2"
  MISSING_FILES=("etc/${lNAME1}" "etc/${lNAME2}")

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME1}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME2}" ]
  [ -L "${TEST_ROOT}/etc/${lNAME1}" ]
  [ -L "${TEST_ROOT}/etc/${lNAME2}" ]
  grep -q "Ignoring missing file outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation handles final destination symlink to directory inside root safely" {
  local lNAME="libfinaldir.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/etc" "${TEST_ROOT}/safe"
  ln -s "${TEST_ROOT}/safe" "${TEST_ROOT}/etc/${lNAME}"
  ln -s "${TEST_OUTSIDE}/${lNAME}" "${TEST_ROOT}/safe/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  [ -L "${TEST_ROOT}/etc/${lNAME}" ]
  [ -L "${TEST_ROOT}/safe/${lNAME}" ]
  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
}

@test "recover_missing_files_emulation does not write through dangling final symlinks inside root" {
  local lNAME="libdanglingfinal.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/etc"
  ln -s "${TEST_ROOT}/new_target_${lNAME}" "${TEST_ROOT}/etc/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ -L "${TEST_ROOT}/etc/${lNAME}" ]
  [ ! -e "${TEST_ROOT}/new_target_${lNAME}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
}

@test "recover_missing_files_emulation preserves existing final symlink to an inside file" {
  local lNAME="libfinalinside.so"
  local lTARGET="existing_target_${lNAME}"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/etc"
  printf 'ORIGINAL TARGET\n' >"${TEST_ROOT}/${lTARGET}"
  ln -s "${TEST_ROOT}/${lTARGET}" "${TEST_ROOT}/etc/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ -L "${TEST_ROOT}/etc/${lNAME}" ]
  [ "$(cat "${TEST_ROOT}/${lTARGET}")" = "ORIGINAL TARGET" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
}

@test "recover_missing_files_emulation safely handles destination directories and symlink loops" {
  local lNAME1="libdestdir.so"
  local lNAME2="libloop.so"
  local lNAME3="libfinalloop.so"
  create_firmware_file "${lNAME1}"
  create_firmware_file "${lNAME2}"
  create_firmware_file "${lNAME3}"
  mkdir -p "${TEST_ROOT}/etc/${lNAME1}"
  ln -s "loop_b" "${TEST_ROOT}/loop_a"
  ln -s "loop_a" "${TEST_ROOT}/loop_b"
  ln -s "${TEST_ROOT}/etc/${lNAME3}" "${TEST_ROOT}/etc/${lNAME3}"
  MISSING_FILES=("etc/${lNAME1}" "loop_a/${lNAME2}" "etc/${lNAME3}")

  run_recovery

  [ -d "${TEST_ROOT}/etc/${lNAME1}" ]
  [ "$(find "${TEST_ROOT}/etc/${lNAME1}" -mindepth 1 | wc -l)" -eq 0 ]
  [ -L "${TEST_ROOT}/loop_a" ]
  [ -L "${TEST_ROOT}/loop_b" ]
  [ -L "${TEST_ROOT}/etc/${lNAME3}" ]
  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
}

@test "recover_missing_files_emulation rejects a very long symlink chain escaping root" {
  local lNAME="liblongchain.so"
  local lIDX=0
  create_firmware_file "${lNAME}"
  ln -s "${TEST_OUTSIDE}" "${TEST_ROOT}/link_45"
  for ((lIDX = 44; lIDX >= 1; lIDX--)); do
    ln -s "link_$((lIDX + 1))" "${TEST_ROOT}/link_${lIDX}"
  done
  MISSING_FILES=("link_1/${lNAME}")

  run_recovery

  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
  [ -L "${TEST_ROOT}/link_1" ]
  grep -q "Ignoring missing area outside of the emulation root" "${TMP_DIR}/recovery.log"
}

@test "recover_missing_files_emulation does not follow a source symlink outside root" {
  local lNAME="libsourcesymlink.so"
  mkdir -p "${TEST_ROOT}/etc"
  printf 'OUTSIDE SOURCE\n' >"${TEST_OUTSIDE}/${lNAME}"
  ln -s "${TEST_OUTSIDE}/${lNAME}" "${TEST_ROOT}/usr/lib/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ ! -e "${TEST_ROOT}/etc/${lNAME}" ]
  [ -L "${TEST_ROOT}/usr/lib/${lNAME}" ]
  [ "$(cat "${TEST_OUTSIDE}/${lNAME}")" = "OUTSIDE SOURCE" ]
}

@test "recover_missing_files_emulation reads NUL-delimited source paths without following symlink prefixes" {
  local lNAME="libnewlinesource.so"
  local lOUTSIDE_FILE="outside_secret_${lNAME}.txt"
  mkdir -p "${TEST_ROOT}/etc"
  mkdir -p "${TEST_ROOT}/leak"$'\n'"suffix"
  printf 'OUTSIDE SECRET\n' >"${TEST_OUTSIDE}/${lOUTSIDE_FILE}"
  printf 'FIRMWARE COPY\n' >"${TEST_ROOT}/leak"$'\n'"suffix/${lNAME}"
  ln -s "${TEST_OUTSIDE}/${lOUTSIDE_FILE}" "${TEST_ROOT}/leak"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ -f "${TEST_ROOT}/etc/${lNAME}" ]
  [ "$(cat "${TEST_ROOT}/etc/${lNAME}")" = "FIRMWARE COPY" ]
  [ ! -e "${TEST_ROOT}/etc/leak" ]
  [ "$(cat "${TEST_OUTSIDE}/${lOUTSIDE_FILE}")" = "OUTSIDE SECRET" ]
}

@test "recover_missing_files_emulation handles missing source without creating a file" {
  create_firmware_file "libother.so"
  MISSING_FILES=("etc/missing_source.so")

  run_recovery

  [ -d "${TEST_ROOT}/etc" ]
  [ ! -e "${TEST_ROOT}/etc/missing_source.so" ]
  [ ! -e "${TEST_OUTSIDE}/missing_source.so" ]
}

@test "recover_missing_files_emulation recovers multiple files and deduplicates paths" {
  local lNAME1="libmulti1.so"
  local lNAME2="libmulti2.so"
  local lNAME3="libmulti3.so"
  create_firmware_file "${lNAME1}"
  create_firmware_file "${lNAME2}"
  create_firmware_file "${lNAME3}"
  MISSING_FILES=(
    "lib/${lNAME1}"
    "opt/${lNAME2}"
    "lib/${lNAME1}"
    "var/deep/${lNAME3}"
  )

  run_recovery

  [ -f "${TEST_ROOT}/lib/${lNAME1}" ]
  [ -f "${TEST_ROOT}/opt/${lNAME2}" ]
  [ -f "${TEST_ROOT}/var/deep/${lNAME3}" ]
  [ "$(grep -c "Recover missing file" "${TMP_DIR}/recovery.log")" -eq 3 ]
}

@test "recover_missing_files_emulation preserves a same-file destination" {
  local lNAME="libsamefile.so"
  mkdir -p "${TEST_ROOT}/etc"
  printf 'SOURCE CONTENT\n' >"${TEST_ROOT}/etc/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ "$(cat "${TEST_ROOT}/etc/${lNAME}")" = "SOURCE CONTENT" ]
  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
}

@test "recover_missing_files_emulation preserves existing path filters" {
  local lNAMES=("filter1.so" "filter2.so" "filter3.so" "filter4.so")
  local lNAME=""
  for lNAME in "${lNAMES[@]}"; do
    create_firmware_file "${lNAME}"
  done
  MISSING_FILES=(
    "/proc/${lNAMES[0]}"
    "firmadyne/${lNAMES[1]}"
    "etc/reboot/${lNAMES[2]}"
    "EMBA_filter/${lNAMES[3]}"
  )

  run_recovery

  [ ! -e "${TEST_ROOT}/proc" ]
  [ ! -e "${TEST_ROOT}/firmadyne" ]
  [ ! -e "${TEST_ROOT}/etc/reboot" ]
  [ ! -e "${TEST_ROOT}/EMBA_filter" ]
}

@test "recover_missing_files_emulation leaves an existing FIFO destination unchanged" {
  local lNAME="libfifo.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/etc"
  mkfifo "${TEST_ROOT}/etc/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ -p "${TEST_ROOT}/etc/${lNAME}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
}

@test "recover_missing_files_emulation does not follow same-name symlinks in destination directories" {
  local lNAME1="libdirdangling.so"
  local lNAME2="libdirexisting.so"
  create_firmware_file "${lNAME1}"
  create_firmware_file "${lNAME2}"
  mkdir -p "${TEST_ROOT}/etc/${lNAME1}" "${TEST_ROOT}/etc/${lNAME2}"
  ln -s "${TEST_OUTSIDE}/${lNAME1}" "${TEST_ROOT}/etc/${lNAME1}/${lNAME1}"
  printf 'OUTSIDE GUARD\n' >"${TEST_OUTSIDE}/existing_target_${lNAME2}"
  ln -s "${TEST_OUTSIDE}/existing_target_${lNAME2}" "${TEST_ROOT}/etc/${lNAME2}/${lNAME2}"
  MISSING_FILES=("etc/${lNAME1}" "etc/${lNAME2}")

  run_recovery

  [ ! -e "${TEST_OUTSIDE}/${lNAME1}" ]
  [ "$(cat "${TEST_OUTSIDE}/existing_target_${lNAME2}")" = "OUTSIDE GUARD" ]
  [ -L "${TEST_ROOT}/etc/${lNAME1}/${lNAME1}" ]
  [ -L "${TEST_ROOT}/etc/${lNAME2}/${lNAME2}" ]
  [ "$(find "${TEST_ROOT}/etc/${lNAME1}" -mindepth 1 | wc -l)" -eq 1 ]
  [ "$(find "${TEST_ROOT}/etc/${lNAME2}" -mindepth 1 | wc -l)" -eq 1 ]
}

@test "recover_missing_files_emulation handles a final destination symlink to the root safely" {
  local lNAME="libfinalrootlink.so"
  create_firmware_file "${lNAME}"
  mkdir -p "${TEST_ROOT}/etc"
  ln -s "${TEST_ROOT}" "${TEST_ROOT}/etc/${lNAME}"
  MISSING_FILES=("etc/${lNAME}")

  run_recovery

  [ -L "${TEST_ROOT}/etc/${lNAME}" ]
  [ ! -e "${TEST_OUTSIDE}/${lNAME}" ]
  [ "$(find "${TEST_OUTSIDE}" -mindepth 1 | wc -l)" -eq 0 ]
}
