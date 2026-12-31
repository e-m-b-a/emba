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

# Description: Mounts and extracts Qemu QCOW2 images
# Pre-checker threading mode - if set to 1, these modules will run in threaded mode
export PRE_THREAD_ENA=0

P23_qemu_qcow_mounter() {
  local lNEG_LOG=0
  if [[ "${QCOW_DETECTED}" -eq 1 ]]; then
    module_log_init "${FUNCNAME[0]}"
    module_title "Qemu QCOW filesystem extractor"
    pre_module_reporter "${FUNCNAME[0]}"

    local lEXTRACTION_DIR="${LOG_DIR}"/firmware/qemu_qcow_extractor/
    #    local lFIRMWARE_PATHx=""

    #    if [[ "${IN_DOCKER}" -eq 1 ]]; then
    #      # we need rw access to firmware -> in docker container we need to copy
    #      # the firmware to TMP_DIR and use this for extraction
    #      # afterwards we are going to remove this path
    #      cp /firmware "${TMP_DIR}"
    #      lFIRMWARE_PATHx="${TMP_DIR}"/firmware
    #    else
    #      lFIRMWARE_PATHx="${FIRMWARE_PATH}"
    #    fi

    qcow_extractor "${FIRMWARE_PATH}" "${lEXTRACTION_DIR}"

    #    if [[ -f "${TMP_DIR}"/firmware ]]; then
    #      rm -- "${TMP_DIR}"/firmware
    #    fi

    if [[ -s "${P99_CSV_LOG}" ]] && grep -q "^${FUNCNAME[0]};" "${P99_CSV_LOG}"; then
      export FIRMWARE_PATH="${LOG_DIR}"/firmware/
      backup_var "FIRMWARE_PATH" "${FIRMWARE_PATH}"
      lNEG_LOG=1
    fi
    module_end_log "${FUNCNAME[0]}" "${lNEG_LOG}"
  fi
}

qcow_extractor() {
  local lQCOW_PATH="${1:-}"
  local lEXTRACTION_DIR="${2:-}"

  local lFILES_QCOW_ARR=()
  local lBINARY=""
  local lWAIT_PIDS_P99_ARR=()

  if ! [[ -f "${lQCOW_PATH}" ]]; then
    print_output "[-] No file for extraction provided"
    return
  fi

  sub_module_title "Qemu QCOW 7zip filesystem extractor"

  local l7ZIP_LOG_FILE=""
  local l7ZIP_BROKEN_LINKS_ARR=()
  local l7ZIP_BROKEN_LNK=""
  local l7ZIP_BROKEN_LNK_TARGET=""

  l7ZIP_LOG_FILE="${LOG_PATH_MODULE}/7z_extraction_$(basename "${lQCOW_PATH}").log"
  # 7z looses links - could be enabled it via -snld but this is dangerous
  # This results in further issues in system emulation.
  7z x -r -spf -aos -o"${lEXTRACTION_DIR}" "${lQCOW_PATH}" |& tee -a "${l7ZIP_LOG_FILE}" || true

  mapfile -t l7ZIP_BROKEN_LINKS_ARR < <(grep "Dangerous link via another link was ignored" "${l7ZIP_LOG_FILE}" || true)
  if [[ "${#l7ZIP_BROKEN_LINKS_ARR[@]}" -gt 0 ]]; then
    print_output "[*] Identified non extracted symlinks - trying to recover them now"
    for l7ZIP_BROKEN_LNK in "${l7ZIP_BROKEN_LINKS_ARR[@]}"; do
      print_output "[*] Trying to recover link: ${ORANGE}${l7ZIP_BROKEN_LNK}${NC}"
      # ERROR: Dangerous link via another link was ignored : lib/ld64-uClibc.so.0 : ld64-uClibc.so.1
      # lib/ld64-uClibc.so.0 : ld64-uClibc.so.1
      l7ZIP_BROKEN_LNK=${l7ZIP_BROKEN_LNK/ERROR: Dangerous link via another link was ignored : /}
      # lib/ld64-uClibc.so.0
      l7ZIP_BROKEN_LNK_SOURCE=${l7ZIP_BROKEN_LNK% :*}
      # ld64-uClibc.so.1
      l7ZIP_BROKEN_LNK_TARGET_NAME=${l7ZIP_BROKEN_LNK##*:\ }
      find "${lEXTRACTION_DIR}" -path "*/${l7ZIP_BROKEN_LNK_TARGET_NAME}" | sort -u | head -1
      l7ZIP_BROKEN_LNK_SOURCE=$(find "${lEXTRACTION_DIR}" -path "*${l7ZIP_BROKEN_LNK_SOURCE}" | sort -u | head -1)
      rm -- "${l7ZIP_BROKEN_LNK_SOURCE}" || true
      l7ZIP_BROKEN_LNK_TARGET=$(find "${lEXTRACTION_DIR}" -path "*/${l7ZIP_BROKEN_LNK_TARGET_NAME}" | sort -u | head -1)
      ln -s -r -- "${l7ZIP_BROKEN_LNK_TARGET}" "${l7ZIP_BROKEN_LNK_SOURCE}" || true
    done
  fi

  remove_uprintable_paths "${lEXTRACTION_DIR}" || return 1
  mapfile -t lFILES_QCOW_ARR < <(find "${lEXTRACTION_DIR}" -type f ! -name "*.raw")

  print_output "[*] Extracted ${ORANGE}${#lFILES_QCOW_ARR[@]}${NC} files from the firmware image."
  print_output "[*] Populating backend data for ${ORANGE}${#lFILES_QCOW_ARR[@]}${NC} files ... could take some time" "no_log"

  for lBINARY in "${lFILES_QCOW_ARR[@]}"; do
    binary_architecture_threader "${lBINARY}" "P23_qemu_qcow_mounter" &
    local lTMP_PID="$!"
    lWAIT_PIDS_P99_ARR+=("${lTMP_PID}")
  done
  wait_for_pid "${lWAIT_PIDS_P99_ARR[@]}"

  print_output "[*] Using the following firmware directory (${ORANGE}${lEXTRACTION_DIR}${NC}) as base directory:"
  find "${lEXTRACTION_DIR}" -xdev -maxdepth 1 -ls | tee -a "${LOG_FILE}"
  print_ln

  local lLOG_ARRAY_OUT=("EMBA module name=P23_qemu_qcow_mounter")
  lLOG_ARRAY_OUT+=("Extractor module=Qemu QCOW filesystem extractor")
  lLOG_ARRAY_OUT+=("Original file=${lQCOW_PATH}")
  lLOG_ARRAY_OUT+=("extracted file/dir=${lEXTRACTION_DIR}")
  lLOG_ARRAY_OUT+=("file counter=${#lFILES_QCOW_ARR[@]}")
  lLOG_ARRAY_OUT+=("further details=NA")
  write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
}

### DEPRECATED and replaced by 7z extractor
qcow_extractor_nbd_mnt() {
  local lQCOW_PATH_="${1:-}"
  local lEXTRACTION_DIR_="${2:-}"
  local lTMP_QCOW_MOUNT="${TMP_DIR}""/qcow_mount_${RANDOM}"
  local lNBD_DEV=""
  local lNBD_DEVS_ARR=()
  local lEXTRACTION_DIR_FINAL=""
  local lFILES_QCOW_ARR=()
  local lBINARY=""
  local lWAIT_PIDS_P99_ARR=()

  if ! [[ -f "${lQCOW_PATH_}" ]]; then
    print_output "[-] No file for extraction provided"
    return
  fi

  sub_module_title "Qemu QCOW filesystem extractor"

  mkdir -p -- "${lTMP_QCOW_MOUNT}" 2>/dev/null || true
  print_output "[*] Trying to mount ${ORANGE}${lQCOW_PATH_}${NC} to ${ORANGE}${lTMP_QCOW_MOUNT}${NC} directory"

  # if lsmod | grep -q nbd; then
  #   rmmod nbd || true
  # fi
  if ! [[ -d /var/lock ]]; then
    mkdir /var/lock || true
  fi

  print_output "[*] Checking nandsim kernel module"
  if ! (lsmod | grep -E -q "^nbd\ "); then
    print_output "[-] WARNING: Is the nbd kernel module loaded - can we proceed?"
    lsmod | grep -E "^nbd "
    # return
  fi

  # print_output "[*] Load kernel module ${ORANGE}nbd${NC}."
  # modprobe nbd max_part=8
  # The following code is based on the code from here: https://superuser.com/a/1117082
  local lNBD_SIZE=""
  local lNBD_DEV_NAME=""
  local lIS_MOUNTED="no"
  for lNBD_DEV in {0..15}; do
    lNBD_DEV="/sys/class/block/nbd${lNBD_DEV}"
    lNBD_SIZE=$(cat "${lNBD_DEV}"/size || true)
    if [[ "${lNBD_SIZE}" == "0" ]]; then
      lNBD_DEV_NAME=$(basename "${lNBD_DEV}")
      print_output "[*] Qemu disconnect device ${ORANGE}/dev/${lNBD_DEV_NAME}${NC}."
      qemu-nbd -d /dev/"${lNBD_DEV_NAME}" || true
      print_output "[*] Qemu connecting device ${lQCOW_PATH_} to /dev/${lNBD_DEV_NAME}"
      if qemu-nbd -c /dev/"${lNBD_DEV_NAME}" "${lQCOW_PATH_}"; then
        lIS_MOUNTED="yes"
      else
        qemu-nbd -d /dev/"${lNBD_DEV_NAME}"
      fi
      [[ "${lIS_MOUNTED:-no}" != "yes" ]] && continue
      break
    fi
  done

  print_output "[*] Identification of partitions on ${ORANGE}/dev/${lNBD_DEV_NAME}${NC}."
  mapfile -t lNBD_DEVS_ARR < <(fdisk -l /dev/"${lNBD_DEV_NAME}" | grep "^/dev/" | awk '{print $1}' || true)
  if [[ "${#lNBD_DEVS_ARR[@]}" -eq 0 ]]; then
    # sometimes we are not able to find the partitions with fdisk -> fallback
    # lNBD_DEVS_ARR+=( "/dev/nbd0" )
    lNBD_DEVS_ARR+=("/dev/${lNBD_DEV_NAME}")
  fi

  print_ln
  fdisk /dev/"${lNBD_DEV_NAME}" -l || print_error "[-] fdisk for /dev/${lNBD_DEV_NAME} was not successful"
  print_ln

  for NBD_DEV in "${lNBD_DEVS_ARR[@]}"; do
    print_output "[*] Extract data from partition ${ORANGE}${NBD_DEV}${NC}"
    mount "${NBD_DEV}" "${lTMP_QCOW_MOUNT}" || true

    if mount | grep -q "${NBD_DEV}"; then
      lEXTRACTION_DIR_FINAL="${lEXTRACTION_DIR_%\/}"/"$(basename "${NBD_DEV}")"

      copy_qemu_nbd "${lTMP_QCOW_MOUNT}" "${lEXTRACTION_DIR_FINAL}"

      remove_uprintable_paths "${lEXTRACTION_DIR_FINAL}" || return 1
      mapfile -t lFILES_QCOW_ARR < <(find "${lEXTRACTION_DIR_FINAL}" -type f ! -name "*.raw")

      print_output "[*] Extracted ${ORANGE}${#lFILES_QCOW_ARR[@]}${NC} files from the firmware image."
      print_output "[*] Populating backend data for ${ORANGE}${#lFILES_QCOW_ARR[@]}${NC} files ... could take some time" "no_log"
      for lBINARY in "${lFILES_QCOW_ARR[@]}"; do
        binary_architecture_threader "${lBINARY}" "P23_qemu_qcow_mounter" &
        local lTMP_PID="$!"
        lWAIT_PIDS_P99_ARR+=("${lTMP_PID}")
      done
      wait_for_pid "${lWAIT_PIDS_P99_ARR[@]}"

      local lLOG_ARRAY_OUT=("EMBA module name=P23_qemu_qcow_mounter")
      lLOG_ARRAY_OUT+=("Extractor module=Qemu QCOW filesystem extractor")
      lLOG_ARRAY_OUT+=("Original file=${lQCOW_PATH_}")
      lLOG_ARRAY_OUT+=("extracted file/dir=${lEXTRACTION_DIR_FINAL}")
      lLOG_ARRAY_OUT+=("file counter=${#lFILES_QCOW_ARR[@]}")
      lLOG_ARRAY_OUT+=("further details=NA")
      write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"

      print_output "[*] Unmounting ${ORANGE}${lTMP_QCOW_MOUNT}${NC} directory"
      umount "${lTMP_QCOW_MOUNT}"
    fi
  done
  qemu-nbd --disconnect /dev/"${lNBD_DEV_NAME}"
  rm -r -- "${lTMP_QCOW_MOUNT}"
}

copy_qemu_nbd() {
  local lSOURCE_CP="${1:-}"
  local lDEST_CP="${2:-}"
  if ! [[ -d "${lSOURCE_CP}" ]]; then
    return
  fi

  print_output "[*] Copying ${ORANGE}${lSOURCE_CP}${NC} to firmware tmp directory (${ORANGE}${lDEST_CP}${NC})"
  mkdir -p -- "${lDEST_CP}" 2>/dev/null || true
  cp -pRi -- "${lSOURCE_CP}"/* "${lDEST_CP}" 2>/dev/null || true
  print_ln
  print_output "[*] Using the following firmware directory (${ORANGE}${lDEST_CP}${NC}) as base directory:"
  find "${lDEST_CP}" -xdev -maxdepth 1 -ls | tee -a "${LOG_FILE}"
  print_ln
}
