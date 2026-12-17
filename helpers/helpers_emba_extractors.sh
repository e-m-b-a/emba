#!/bin/bash -p

# EMBA - EMBEDDED LINUX ANALYZER
#
# Copyright 2020-2026 Siemens Energy AG
#
# EMBA comes with ABSOLUTELY NO WARRANTY. This is free software, and you are
# welcome to redistribute it under the terms of the GNU General Public License.
# See LICENSE file for usage of this software.
#
# EMBA is licensed under GPLv3
# SPDX-License-Identifier: GPL-3.0-only
#
# Author(s): Michael Messner
# Contributor(s): Mihai Macarie

# Description: Multiple useful helpers used in the extraction process

docker_container_extractor() {
  local lCONTAINER_ID="${1:-}"
  export LOG_FILE="${LOG_DIR}"/p00_docker_extractor.txt
  if ! [[ -d "${LOG_DIR}"/firmware/ ]]; then
    mkdir -- "${LOG_DIR}"/firmware/
  fi
  local lDOCKER_LS_OUTPUT=""
  lDOCKER_LS_OUTPUT=$(docker container ls -a)
  if [[ "${lDOCKER_LS_OUTPUT}" == *"${lCONTAINER_ID}"* ]]; then
    print_output "[*] Found docker container for extraction:"
    echo "${lDOCKER_LS_OUTPUT}" | grep "${lCONTAINER_ID}" | tee -a "${LOG_FILE}"
    print_ln
  else
    print_output "[-] Warning: Docker container with ID ${ORANGE}${lCONTAINER_ID}${NC} not found"
    exit 1
  fi

  docker export -o "${LOG_DIR}"/firmware/firmware_docker_extracted.tar "${lCONTAINER_ID}"

  if [[ -f "${LOG_DIR}"/firmware/firmware_docker_extracted.tar ]]; then
    print_output "[+] Exported docker container to ${ORANGE}${LOG_DIR}/firmware/firmware_docker_extracted.tar${NC}"
  else
    print_output "[-] Warning: Docker export for container ID ${ORANGE}${lCONTAINER_ID}${NC} failed"
    exit 1
  fi
}

binwalker_matryoshka() {
  local lFIRMWARE_PATH="${1:-}"
  local lOUTPUT_DIR_BINWALK="${2:-}"
  local lBINWALK_LOG_FILE="${3:-${LOG_FILE}}"
  local lTIMEOUT="300m"
  local lCARVE="${4:-}"
  local lBINWALK_OPTS_ARR=("-v" "-e" "-M" "-d" "${lOUTPUT_DIR_BINWALK}")

  sub_module_title "Analyze binary firmware blob with binwalk"

  print_output "[*] Extracting firmware to directory ${ORANGE}${lOUTPUT_DIR_BINWALK}${NC}"

  if ! [[ -d "${lOUTPUT_DIR_BINWALK}" ]]; then
    mkdir -p -- "${lOUTPUT_DIR_BINWALK}"
  fi

  # The "-c" flag is only used in the deep extraction mode. With binwalk v2 it enabled CSV logging
  # which EMBA never consumed. With binwalk-ng (v3) the same short flag enables data carving which
  # writes all known and unknown data blocks of every analyzed file to disk on every recursion level.
  # For the default P50 extraction this produces a huge amount of useless files and slows down the
  # complete extraction and the following backend population massively. The deep extractor uses the
  # carve mode as a fallback to recover as much data as possible from non Linux filesystems.
  if [[ "${lCARVE}" == "carve" ]]; then
    lBINWALK_OPTS_ARR+=("-c")
  fi
  # The verbose extraction output is only written to the binwalk log file. RUST_LOG enables the
  # binwalk-ng progress status on stderr which is still visible on the terminal. It is exported
  # as a local variable to keep the EMBA variable scope check happy.
  local -x RUST_LOG=info
  timeout --preserve-status --signal SIGINT "${lTIMEOUT}" "${BINWALK_BIN[@]}" "${lBINWALK_OPTS_ARR[@]}" "${lFIRMWARE_PATH}" | tee -a "${lBINWALK_LOG_FILE}" >/dev/null || print_error "[-] WARNING: Binwalk returned with error state for ${lFIRMWARE_PATH}"
  print_ln
}

# Carve output recovery: after a carve-mode extraction the carved .raw blocks are
# deduplicated, trivial blocks are dropped and blocks with a recognized filesystem
# or container type are moved into the carve_recovered directory so the deep
# extractor can process them in a further extraction round
carve_output_recovery() {
  local lOUTPUT_DIR_BINWALK="${1:-}"
  local lCARVE_RECOVERY_LOG="${2:-${LOG_FILE}}"
  local lCARVE_RECOVERED_DIR="${lOUTPUT_DIR_BINWALK}/carve_recovered"
  local lCARVE_RECOVERED_INDEX="${TMP_DIR}/carve_recovered_idx"
  local lCARVE_FILES_ARR=()
  local lCARVE_FILE=""
  local lCARVE_FILE_SIZE=0
  local lCARVE_TINY_CNT=0
  local lCARVE_ZERO_CNT=0
  local lCARVE_DUP_CNT=0
  local lCARVE_CLASSIFIED_CNT=0
  local lCARVE_LOOP_SKIP_CNT=0
  local lCARVE_CLASS=""
  local lCARVE_BASENAME=""
  local lCARVE_EXT=""
  local lCARVE_MD5=""
  local lCARVE_MD5_INDEX=""
  local lCARVE_RECORDS_ARR=()
  local lCARVE_RECORD=""
  local lCARVE_CLASS_OUTPUTS_ARR=()
  local lCARVE_BATCH_ARR=()
  local lCARVE_CLASS_ID=0
  local lCARVE_BATCH_ID=0
  local lCARVE_CNT=0
  local lCARVE_OFFSET=0

  if ! [[ -d "${lOUTPUT_DIR_BINWALK}" ]]; then
    return 0
  fi
  mapfile -d '' -t lCARVE_FILES_ARR < <(find "${lOUTPUT_DIR_BINWALK}" -type f -name "*.raw" -print0 2>/dev/null || true)
  [[ "${#lCARVE_FILES_ARR[@]}" -gt 0 ]] || return 0

  sub_module_title "Carve output recovery"

  # pass 1: drop trivial blocks - tiny and zero-filled blocks carry no data
  for lCARVE_FILE in "${lCARVE_FILES_ARR[@]}"; do
    lCARVE_FILE_SIZE="$(stat -c%s "${lCARVE_FILE}" 2>/dev/null || echo 0)"
    if [[ "${lCARVE_FILE_SIZE}" -lt 4096 ]]; then
      rm -f -- "${lCARVE_FILE}"
      lCARVE_TINY_CNT=$((lCARVE_TINY_CNT + 1))
      continue
    fi
    if [[ "$(tr -d '\0' <"${lCARVE_FILE}" | head -c 1 | wc -c || true)" -eq 0 ]]; then
      rm -f -- "${lCARVE_FILE}"
      lCARVE_ZERO_CNT=$((lCARVE_ZERO_CNT + 1))
    fi
  done

  # pass 2: content deduplication - the matryoshka recursion carves the same
  # underlying bytes at every level. the tools are fed in batches to stay well
  # below the command line size limit
  mapfile -d '' -t lCARVE_FILES_ARR < <(find "${lOUTPUT_DIR_BINWALK}" -type f -name "*.raw" -print0 2>/dev/null || true)
  if [[ "${#lCARVE_FILES_ARR[@]}" -gt 1 ]]; then
    mapfile -d '' -t lCARVE_RECORDS_ARR < <(printf '%s\0' "${lCARVE_FILES_ARR[@]}" | xargs -0 -r -n 500 md5sum -z 2>/dev/null | sort -z -k1,1 || true)
    lCARVE_MD5_INDEX=""
    for lCARVE_RECORD in "${lCARVE_RECORDS_ARR[@]}"; do
      lCARVE_MD5="${lCARVE_RECORD:0:32}"
      lCARVE_FILE="${lCARVE_RECORD:34}"
      lCARVE_FILE="${lCARVE_FILE#\\}"
      if [[ "${lCARVE_MD5}" == "${lCARVE_MD5_INDEX}" ]]; then
        rm -f -- "${lCARVE_FILE}"
        lCARVE_DUP_CNT=$((lCARVE_DUP_CNT + 1))
      else
        lCARVE_MD5_INDEX="${lCARVE_MD5}"
      fi
    done
  fi

  # pass 3: classify the remaining blocks - recognized filesystem and container
  # blocks are moved into the carve_recovered directory for further extraction.
  # blocks whose content was already recovered in an earlier round are dropped.
  # the index is one empty file per hash claimed atomically via noclobber so
  # concurrent extractor processes can not race each other
  mkdir -p "${lCARVE_RECOVERED_INDEX}"
  mapfile -d '' -t lCARVE_FILES_ARR < <(find "${lOUTPUT_DIR_BINWALK}" -type f -name "*.raw" -print0 2>/dev/null || true)
  lCARVE_CNT="${#lCARVE_FILES_ARR[@]}"
  for ((lCARVE_OFFSET = 0; lCARVE_OFFSET < lCARVE_CNT; lCARVE_OFFSET += 500)); do
    lCARVE_BATCH_ARR=("${lCARVE_FILES_ARR[@]:lCARVE_OFFSET:500}")
    mapfile -d '' -t lCARVE_CLASS_OUTPUTS_ARR < <(file -0 -0 -b -- "${lCARVE_BATCH_ARR[@]}" 2>/dev/null || true)
    for ((lCARVE_BATCH_ID = 0; lCARVE_BATCH_ID < ${#lCARVE_BATCH_ARR[@]}; lCARVE_BATCH_ID++)); do
      lCARVE_FILE="${lCARVE_BATCH_ARR[lCARVE_BATCH_ID]}"
      lCARVE_CLASS="${lCARVE_CLASS_OUTPUTS_ARR[lCARVE_BATCH_ID]:-unreadable}"
      lCARVE_EXT=""
      case "${lCARVE_CLASS}" in
      *Squashfs*) lCARVE_EXT="squashfs" ;;
      *"Linux Compressed ROM File System"*) lCARVE_EXT="cramfs" ;;
      *jffs2*) lCARVE_EXT="jffs2" ;;
      *romfs*) lCARVE_EXT="romfs" ;;
      *UBIfs*) lCARVE_EXT="ubifs" ;;
      *UBI*image*) lCARVE_EXT="ubi" ;;
      *"cpio archive"*) lCARVE_EXT="cpio" ;;
      *"POSIX tar archive"*) lCARVE_EXT="tar" ;;
      *gzip*) lCARVE_EXT="gz" ;;
      *"XZ compressed"*) lCARVE_EXT="xz" ;;
      *"Zstandard compressed"*) lCARVE_EXT="zst" ;;
      *LZMA*) lCARVE_EXT="lzma" ;;
      *bzip2*) lCARVE_EXT="bz2" ;;
      *"ISO 9660"*) lCARVE_EXT="iso" ;;
      *"UDF filesystem"*) lCARVE_EXT="udf" ;;
      *"ext4 filesystem"* | *"ext3 filesystem"* | *"ext2 filesystem"*) lCARVE_EXT="ext4" ;;
      *"FAT (32"* | *"FAT (16"* | *"FAT (12"* | *exFAT*) lCARVE_EXT="fat" ;;
      *"Linux kernel"* | *"u-boot legacy uImage"* | *"Flattened Image Tree"*) lCARVE_EXT="kernel" ;;
      esac
      [[ -n "${lCARVE_EXT}" ]] || continue
      # hashing via stdin keeps the key independent of filename escaping
      lCARVE_MD5="$(md5sum <"${lCARVE_FILE}" 2>/dev/null | cut -d' ' -f1 || true)"
      if [[ ! -e "${lCARVE_RECOVERED_INDEX}/${lCARVE_MD5}" ]]; then
        if ! (
          set -o noclobber
          : 2>/dev/null >"${lCARVE_RECOVERED_INDEX}/${lCARVE_MD5}"
        ); then
          # the block was already recovered by a concurrent or earlier round
          rm -f -- "${lCARVE_FILE}"
          lCARVE_LOOP_SKIP_CNT=$((lCARVE_LOOP_SKIP_CNT + 1))
          continue
        fi
      else
        rm -f -- "${lCARVE_FILE}"
        lCARVE_LOOP_SKIP_CNT=$((lCARVE_LOOP_SKIP_CNT + 1))
        continue
      fi
      mkdir -p "${lCARVE_RECOVERED_DIR}"
      lCARVE_BASENAME="$(basename "${lCARVE_FILE}" .raw)"
      mv -n -- "${lCARVE_FILE}" "${lCARVE_RECOVERED_DIR}/${lCARVE_BASENAME}_${lCARVE_CLASS_ID}_${lCARVE_MD5:0:8}.${lCARVE_EXT}"
      if [[ -f "${lCARVE_RECOVERED_DIR}/${lCARVE_BASENAME}_${lCARVE_CLASS_ID}_${lCARVE_MD5:0:8}.${lCARVE_EXT}" ]]; then
        lCARVE_CLASSIFIED_CNT=$((lCARVE_CLASSIFIED_CNT + 1))
      fi
      lCARVE_CLASS_ID=$((lCARVE_CLASS_ID + 1))
    done
  done

  print_output "[*] Carve recovery: removed ${ORANGE}${lCARVE_TINY_CNT}${NC} tiny and ${ORANGE}${lCARVE_ZERO_CNT}${NC} zero-filled blocks, ${ORANGE}${lCARVE_DUP_CNT}${NC} duplicates, skipped ${ORANGE}${lCARVE_LOOP_SKIP_CNT}${NC} already recovered blocks and recovered ${ORANGE}${lCARVE_CLASSIFIED_CNT}${NC} filesystem blocks" "no_log" | tee -a "${lCARVE_RECOVERY_LOG}" >/dev/null
}
