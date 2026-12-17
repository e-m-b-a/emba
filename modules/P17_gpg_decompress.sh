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

# Description:  Extracts gpg compressed (not encrypted) firmware images
#               This technique is used by Linksys/Belkin

# Pre-checker threading mode - if set to 1, these modules will run in threaded mode
export PRE_THREAD_ENA=0

P17_gpg_decompress() {
  local lNEG_LOG=0

  # deprecated module - binwalk is now able to extract these files
  if [[ "${GPG_COMPRESS}" -eq 666 ]]; then
    module_log_init "${FUNCNAME[0]}"
    module_title "GPG compressed firmware extractor"
    pre_module_reporter "${FUNCNAME[0]}"

    local lEXTRACTION_FILE="${LOG_DIR}"/firmware/firmware_gpg_dec.bin

    gpg_decompress_extractor "${FIRMWARE_PATH}" "${lEXTRACTION_FILE}"

    if [[ -s "${P99_CSV_LOG}" ]] && grep -q "^${FUNCNAME[0]};" "${P99_CSV_LOG}"; then
      lNEG_LOG=1
    fi
    module_end_log "${FUNCNAME[0]}" "${lNEG_LOG}"
  fi
}

gpg_decompress_extractor() {
  local lGPG_FILE_PATH_="${1:-}"
  local lEXTRACTION_FILE_="${2:-}"

  local lEXTRACTION_FILE_NAME=""
  lEXTRACTION_FILE_NAME="$(basename "${lEXTRACTION_FILE_}")"

  local lFILES_GPG_ARR=()
  local lBINARY=""
  local lWAIT_PIDS_P99_ARR=()

  if ! [[ -f "${lGPG_FILE_PATH_}" ]]; then
    print_output "[-] No file for extraction provided"
    return
  fi

  sub_module_title "GPG compressed firmware extractor"

  gpg --list-packets "${lGPG_FILE_PATH_}" 2>/dev/null | tee -a "${LOG_FILE}"
  gpg --decrypt "${lGPG_FILE_PATH_}" >"${lEXTRACTION_FILE_}" || true

  print_ln
  if [[ -f "${lEXTRACTION_FILE_}" ]]; then
    print_output "[+] Extracted GPG compressed firmware file to ${ORANGE}${lEXTRACTION_FILE_}${NC}"
    export FIRMWARE_PATH="${lEXTRACTION_FILE_}"
    backup_var "FIRMWARE_PATH" "${FIRMWARE_PATH}"
    print_ln
    print_output "[*] Firmware file details: ${ORANGE}$(file -b "${lEXTRACTION_FILE_}")${NC}"
    local lBINWALK_LOG_FILE="${LOG_PATH_MODULE}/binwalk-${lEXTRACTION_FILE_NAME}.log"
    binwalker_matryoshka "${lEXTRACTION_FILE_}" "${LOG_DIR}"/firmware/firmware_gpg_extracted "${lBINWALK_LOG_FILE}"

    if [[ -f "${lBINWALK_LOG_FILE}" ]]; then
      print_output "[+] Binwalk extraction output for ${lEXTRACTION_FILE_NAME}" "" "${lBINWALK_LOG_FILE}"
    fi

    remove_uprintable_paths "${LOG_DIR}/firmware/firmware_gpg_extracted" || return 1
    mapfile -t lFILES_GPG_ARR < <(find "${LOG_DIR}/firmware/firmware_gpg_extracted" -type f ! -name "*.raw")
    print_output "[*] Extracted ${ORANGE}${#lFILES_GPG_ARR[@]}${NC} files from GPG compressed file."
    print_output "[*] Populating backend data for ${ORANGE}${#lFILES_GPG_ARR[@]}${NC} files ... could take some time" "no_log"

    for lBINARY in "${lFILES_GPG_ARR[@]}"; do
      binary_architecture_threader "${lBINARY}" "P17_gpg_decompress" &
      local lTMP_PID="$!"
      lWAIT_PIDS_P99_ARR+=("${lTMP_PID}")
    done
    wait_for_pid "${lWAIT_PIDS_P99_ARR[@]}"

    local lLOG_ARRAY_OUT=("EMBA module name=P17_gpg_decompress")
    lLOG_ARRAY_OUT+=("Extractor module=GPG decompression")
    lLOG_ARRAY_OUT+=("Original file=${lGPG_FILE_PATH_}")
    lLOG_ARRAY_OUT+=("extracted file/dir=${lEXTRACTION_FILE_}")
    lLOG_ARRAY_OUT+=("file counter=${#lFILES_GPG_ARR[@]}")
    lLOG_ARRAY_OUT+=("further details=NA")
    write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
  else
    print_output "[-] Extraction of GPG compressed firmware file failed"
  fi
}
