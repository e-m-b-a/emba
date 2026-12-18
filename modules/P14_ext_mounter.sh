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

# Description: Mounts and extracts extX images (currently binwalk destroys the permissions and the symlinks)
# Pre-checker threading mode - if set to 1, these modules will run in threaded mode
export PRE_THREAD_ENA=0

P14_ext_mounter() {
  local lNEG_LOG=0
  if [[ "${EXT_IMAGE:-0}" -eq 1 ]]; then
    module_log_init "${FUNCNAME[0]}"
    module_title "EXT filesystem extractor"
    pre_module_reporter "${FUNCNAME[0]}"

    print_output "[*] Connect to device ${ORANGE}${FIRMWARE_PATH}${NC}"

    local lEXTRACTION_DIR="${LOG_DIR}"/firmware/ext_mount_filesystem/

    ext_extractor "${FIRMWARE_PATH}" "${lEXTRACTION_DIR}"

    if [[ -s "${P99_CSV_LOG}" ]] && grep -q "^${FUNCNAME[0]};" "${P99_CSV_LOG}"; then
      export FIRMWARE_PATH="${LOG_DIR}"/firmware/
      backup_var "FIRMWARE_PATH" "${FIRMWARE_PATH}"
      lNEG_LOG=1
    fi
    module_end_log "${FUNCNAME[0]}" "${lNEG_LOG}"
  fi
}

ext_extractor() {
  local lEXT_PATH_="${1:-}"
  local lEXTRACTION_DIR_="${2:-}"
  local lTMP_EXT_MOUNT=""
  lTMP_EXT_MOUNT="$(mktemp -d "${TMP_DIR}/ext_mount_XXXXXX")"
  local lFILES_EXT_ARR=()
  local lBINARY=""
  local lWAIT_PIDS_P99_ARR=()

  if ! [[ -f "${lEXT_PATH_}" ]]; then
    print_output "[-] No EXT filesystem for extraction provided"
    return
  fi

  sub_module_title "EXT filesystem extractor"

  print_output "[*] Trying to mount ${ORANGE}${lEXT_PATH_}${NC} to ${ORANGE}${lTMP_EXT_MOUNT}${NC} directory"
  mount -o ro "${lEXT_PATH_}" "${lTMP_EXT_MOUNT}" || {
    print_output "[-] EXT filesystem mount failed"
    return
  }
  if mount | grep -q ext_mount; then
    if [[ -z "$(find "${lTMP_EXT_MOUNT}" -mindepth 1 -print -quit)" ]]; then
      print_output "[*] No mounted files found in ${ORANGE}${lTMP_EXT_MOUNT}${NC} -> return now"
      return
    fi

    print_output "[*] Copying ${ORANGE}${lTMP_EXT_MOUNT}${NC} to firmware tmp directory (${lEXTRACTION_DIR_})"
    mkdir -p -- "${lEXTRACTION_DIR_}"
    cp -pRi -- "${lTMP_EXT_MOUNT}"/* "${lEXTRACTION_DIR_}"
    print_ln
    print_output "[*] Using the following firmware directory (${ORANGE}${lEXTRACTION_DIR_}${NC}) as base directory:"
    find "${lEXTRACTION_DIR_}" -xdev -maxdepth 1 -ls | tee -a "${LOG_FILE}"
    print_ln
    print_output "[*] Unmounting ${ORANGE}${lTMP_EXT_MOUNT}${NC} directory"

    remove_uprintable_paths "${lEXTRACTION_DIR_}" || return 1
    mapfile -t lFILES_EXT_ARR < <(find "${lEXTRACTION_DIR_}" -type f ! -name "*.raw")
    print_output "[*] Extracted ${ORANGE}${#lFILES_EXT_ARR[@]}${NC} files from the EXT filesystem."
    print_output "[*] Populating backend data for ${ORANGE}${#lFILES_EXT_ARR[@]}${NC} files ... could take some time" "no_log"

    for lBINARY in "${lFILES_EXT_ARR[@]}"; do
      binary_architecture_threader "${lBINARY}" "P14_ext_mounter" &
      local lTMP_PID="$!"
      lWAIT_PIDS_P99_ARR+=("${lTMP_PID}")
    done
    wait_for_pid "${lWAIT_PIDS_P99_ARR[@]}"

    local lLOG_ARRAY_OUT=("EMBA module name=P14_ext_mounter")
    lLOG_ARRAY_OUT+=("Extractor module=EXT filesystem extractor")
    lLOG_ARRAY_OUT+=("Original file=${lEXT_PATH_}")
    lLOG_ARRAY_OUT+=("extracted file/dir=${lEXTRACTION_DIR_}")
    lLOG_ARRAY_OUT+=("file counter=${#lFILES_EXT_ARR[@]}")
    lLOG_ARRAY_OUT+=("further details=NA")
    write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
  fi
  umount "${lTMP_EXT_MOUNT}" || true
  [[ -d "${lTMP_EXT_MOUNT}" ]] && rm -rf -- "${lTMP_EXT_MOUNT:?lTMP_EXT_MOUNT is unset or empty}"
}
