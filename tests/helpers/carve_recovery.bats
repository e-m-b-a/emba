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

# shellcheck disable=SC1091,SC2034,SC2317

load ../setup.bash

setup() {
  setup_emba_test_env
  source "${HELP_DIR}/helpers_emba_print.sh"
  source "${HELP_DIR}/helpers_emba_extractors.sh"

  export CARVE_DIR="${TMP_DIR}/carve_dir"
  export LOG_FILE="${LOG_DIR}/carve_test.log"
  mkdir -p "${CARVE_DIR}"

  print_output() { :; }
  print_error() { :; }
  sub_module_title() { :; }
}

teardown() {
  teardown_emba_test_env
}

@test "carve recovery removes tiny and zero-filled blocks" {
  printf '' >"${CARVE_DIR}/tiny.raw"
  head -c 8192 /dev/zero >"${CARVE_DIR}/zeros.raw"
  head -c 8192 /dev/urandom >"${CARVE_DIR}/data.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ ! -e "${CARVE_DIR}/tiny.raw" ]
  [ ! -e "${CARVE_DIR}/zeros.raw" ]
  [ -f "${CARVE_DIR}/data.raw" ]
}

@test "carve recovery deduplicates identical blocks" {
  head -c 65536 /dev/urandom >"${CARVE_DIR}/keep.raw"
  cp "${CARVE_DIR}/keep.raw" "${CARVE_DIR}/duplicate.raw"
  cp "${CARVE_DIR}/keep.raw" "${CARVE_DIR}/duplicate2.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ "$(find "${CARVE_DIR}" -type f -name "*.raw" | wc -l)" -eq 1 ]
}

@test "carve recovery moves filesystem and container blocks into carve_recovered" {
  printf '\x1f\x8b\x08\x00gzipdata' >"${CARVE_DIR}/block_gzip.raw"
  head -c 1048576 /dev/urandom >"${CARVE_DIR}/block_unknown.raw"
  head -c 524288 /dev/urandom >>"${CARVE_DIR}/block_gzip.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ -n "$(find "${CARVE_DIR}/carve_recovered" -type f -name "block_gzip_*.gz" | head -n1)" ]
  [ -f "${CARVE_DIR}/block_unknown.raw" ]
}
@test "carve recovery recognizes real filesystem magic bytes" {
  # squashfs magic, cramfs LE magic, jffs2 magic, romfs magic, UBI magic - each
  # padded with deterministic non-filesystem data past the old 512k floor
  printf 'hsqs' >"${CARVE_DIR}/blk_squashfs.raw"
  printf '\x45\x3d\xcd\x28' >"${CARVE_DIR}/blk_cramfs.raw"
  printf '\x85\x19' >"${CARVE_DIR}/blk_jffs2.raw"
  printf -- '-rom1fs-' >"${CARVE_DIR}/blk_romfs.raw"
  printf 'UBI#' >"${CARVE_DIR}/blk_ubi.raw"
  for lF in blk_squashfs blk_cramfs blk_jffs2 blk_romfs blk_ubi; do
    yes 'padding-data-padding' | head -c 524288 >>"${CARVE_DIR}/${lF}.raw"
  done

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ -n "$(find "${CARVE_DIR}/carve_recovered" -type f -name "blk_squashfs_*.squashfs" | head -n1)" ]
  [ -n "$(find "${CARVE_DIR}/carve_recovered" -type f -name "blk_cramfs_*.cramfs" | head -n1)" ]
  [ -n "$(find "${CARVE_DIR}/carve_recovered" -type f -name "blk_jffs2_*.jffs2" | head -n1)" ]
  [ -n "$(find "${CARVE_DIR}/carve_recovered" -type f -name "blk_romfs_*.romfs" | head -n1)" ]
  [ -n "$(find "${CARVE_DIR}/carve_recovered" -type f -name "blk_ubi_*.ubi" | head -n1)" ]
}

@test "carve recovery keeps colliding basenames with distinct content" {
  mkdir -p "${CARVE_DIR}/sub1" "${CARVE_DIR}/sub2"
  printf '\x1f\x8b\x08\x00' >"${CARVE_DIR}/sub1/zImage_0x0_unknown.raw"
  printf '\x1f\x8b\x08\x00' >"${CARVE_DIR}/sub2/zImage_0x0_unknown.raw"
  yes 'first-block' | head -c 524288 >>"${CARVE_DIR}/sub1/zImage_0x0_unknown.raw"
  yes 'second-block' | head -c 524288 >>"${CARVE_DIR}/sub2/zImage_0x0_unknown.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ "$(find "${CARVE_DIR}/carve_recovered" -type f | wc -l)" -eq 2 ]
}

@test "carve recovery respects the tiny and zero thresholds exactly" {
  head -c 4095 /dev/urandom >"${CARVE_DIR}/tiny_edge.raw"
  head -c 4096 /dev/urandom >"${CARVE_DIR}/small_keep.raw"
  head -c 4096 /dev/zero >"${CARVE_DIR}/zero_edge.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ ! -e "${CARVE_DIR}/tiny_edge.raw" ]
  [ -f "${CARVE_DIR}/small_keep.raw" ]
  [ ! -e "${CARVE_DIR}/zero_edge.raw" ]
}

@test "carve recovery handles newline filenames NUL-safely" {
  printf '\x1f\x8b\x08\x00gzipdata' >"${CARVE_DIR}/g
z.raw"
  yes 'padding-data-padding' | head -c 524288 >>"${CARVE_DIR}/g
z.raw"
  head -c 10 /dev/urandom >"${CARVE_DIR}/t
t.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ -n "$(find "${CARVE_DIR}/carve_recovered" -type f -name "g
z_*.gz" | head -n1)" ]
  [ ! -e "${CARVE_DIR}/t
t.raw" ]
}

@test "carve recovery skips blocks already recovered in earlier rounds" {
  printf '\x1f\x8b\x08\x00gzipdata' >"${CARVE_DIR}/first_gzip.raw"
  yes 'same-content' | head -c 524288 >>"${CARVE_DIR}/first_gzip.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  # a re-carved byte-identical copy must be dropped instead of recovered again
  cp "$(find "${CARVE_DIR}/carve_recovered" -type f | head -n1)" "${CARVE_DIR}/first_gzip.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ "$(find "${CARVE_DIR}/carve_recovered" -type f | wc -l)" -eq 1 ]
  [ ! -e "${CARVE_DIR}/first_gzip.raw" ]
}

@test "carve recovery returns cleanly on missing and empty directories" {
  run carve_output_recovery "${TMP_DIR}/missing_carve_dir" "${LOG_FILE}"
  [ "${status}" -eq 0 ]

  mkdir -p "${TMP_DIR}/empty_carve_dir"
  run carve_output_recovery "${TMP_DIR}/empty_carve_dir" "${LOG_FILE}"
  [ "${status}" -eq 0 ]
  [ ! -e "${TMP_DIR}/empty_carve_dir/carve_recovered" ]
}
@test "carve recovery preserves blocks whose first non-NUL byte is a newline" {
  printf '\npayload-after-newline' >"${CARVE_DIR}/lf_first.raw"
  yes 'padding-data-padding' | head -c 524288 >>"${CARVE_DIR}/lf_first.raw"

  carve_output_recovery "${CARVE_DIR}" "${LOG_FILE}"

  [ -f "${CARVE_DIR}/lf_first.raw" ]
}
