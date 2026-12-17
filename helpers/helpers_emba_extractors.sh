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
