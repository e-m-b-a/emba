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
# Author(s): Michael Messner, Benedikt Kuehne

# Description: Multiple useful helpers used to access online resources

# kernel downloader waits for s24 results. If we were able to identify a kernel version,
# a kernel config or at least kernel symbols we can use these details to verify the
# vulnerabilities which we identified based on the kernel version
kernel_downloader() {
  local lKERNEL_ARCH_PATH="${EXT_DIR}"/linux_kernel_sources
  local LOG_PATH_MODULE="${LOG_DIR}/s24_kernel_bin_identifier"
  local LOG_FILE="${LOG_PATH_MODULE}/kernel_downloader.log"

  if ! [[ -d "${lKERNEL_ARCH_PATH}" ]]; then
    mkdir -p -- "${lKERNEL_ARCH_PATH}"
  fi

  # we wait until the s24 module is finished and hopefully shows us a kernel version
  while ! [[ -f "${LOG_DIR}"/"${MAIN_LOG_FILE}" ]]; do
    sleep 1
    if check_emba_ended; then
      # as this is a threaded fct we can just exit it.
      exit
    fi
  done
  if [[ -f "${LOG_DIR}"/"${MAIN_LOG_FILE}" ]]; then
    while [[ $(grep -c S24_kernel_bin_identifier "${LOG_DIR}"/"${MAIN_LOG_FILE}" || true) -lt 2 ]]; do
      sleep 1
      if check_emba_ended; then
        # as this is a threaded fct we can just exit it.
        exit
      fi
    done
  fi

  if ! [[ -d "${LOG_PATH_MODULE}" ]]; then
    mkdir -p -- "${LOG_PATH_MODULE}"
  fi
  # now we should have a csv log with a kernel version:
  if ! [[ -f "${S24_CSV_LOG}" ]]; then
    print_output "[-] $(print_date) - No Kernel version identified ... exit kernel downloader process"
    return
  fi
  print_output "[*] $(print_date) - Kernel downloader running ..."
  local lK_VERSIONS_ARR=()
  local lK_VERSION=""

  mapfile -t lK_VERSIONS_ARR < <(cut -d ';' -f2 "${S24_CSV_LOG}" | sort -u | grep -E "[0-9]+(\.[0-9]+)+?" || true)
  print_output "[*] $(print_date) - Detected kernel details:"
  mapfile -t lKERNEL_DETAILS_TMP_ARR <"${S24_CSV_LOG}"
  for lKERNEL_DETAILS_TMP_ENTRY in "${lKERNEL_DETAILS_TMP_ARR[@]}"; do
    local lKERNEL_DETAILS_TMP_FILE=""
    local lKERNEL_DETAILS_TMP_VERSION=""
    local lKERNEL_DETAILS_TMP_ARCH=""
    local lKERNEL_DETAILS_TMP_END=""

    lKERNEL_DETAILS_TMP_FILE="${lKERNEL_DETAILS_TMP_ENTRY%%;*}" # field 1
    lKERNEL_DETAILS_TMP_FILE=$(sanitize_shell_input "${lKERNEL_DETAILS_TMP_FILE}")
    lKERNEL_DETAILS_TMP_VERSION=$(cut -d ';' -f2 <<<"${lKERNEL_DETAILS_TMP_ENTRY}") # field 2
    lKERNEL_DETAILS_TMP_VERSION=$(sanitize_shell_input "${lKERNEL_DETAILS_TMP_VERSION}")
    lKERNEL_DETAILS_TMP_ARCH=$(cut -d ';' -f7 <<<"${lKERNEL_DETAILS_TMP_ENTRY}") # field 7
    lKERNEL_DETAILS_TMP_ARCH=$(sanitize_shell_input "${lKERNEL_DETAILS_TMP_ARCH}")
    lKERNEL_DETAILS_TMP_END=$(cut -d ';' -f8 <<<"${lKERNEL_DETAILS_TMP_ENTRY}") # field 8
    lKERNEL_DETAILS_TMP_END=$(sanitize_shell_input "${lKERNEL_DETAILS_TMP_END}")

    if [[ -z "${lKERNEL_DETAILS_TMP_VERSION}" ]]; then
      continue
    fi
    print_output "$(indent "$(orange "${lKERNEL_DETAILS_TMP_FILE} - ${lKERNEL_DETAILS_TMP_VERSION} - ${lKERNEL_DETAILS_TMP_ARCH}-${lKERNEL_DETAILS_TMP_END}")")"
  done

  for lK_VERSION in "${lK_VERSIONS_ARR[@]}"; do
    lK_VERSION=$(sanitize_shell_input "${lK_VERSION}")
    [[ "${lK_VERSION}" =~ ^[0-9]+(\.[0-9]+)+$ ]] || continue
    print_output "[*] $(print_date) - Checking download of kernel version ${ORANGE}${lK_VERSION}${NC}"
    local lK_VER_DOWNLOAD_PATH=""
    local lK_VER_1st=""
    local lK_VER_2nd=""
    # local K_VER_3rd=""

    lK_VER_1st="${lK_VERSION%%.*}" # field 1
    lK_VER_2nd="${lK_VERSION#*.}"
    lK_VER_2nd="${lK_VER_2nd%%.*}" # field 2
    # K_VER_3rd=$(echo "${lK_VERSION}" | cut -d. -f3)

    # prepare the path in the URL:
    # sub dirs are v1.0/ ... v2.6/, v3.0/ and since 3.x v3.x/, v4.x/, v5.x/, v6.x/, ...
    # v1.0, v1.1 ...
    if [[ "${lK_VER_1st}" -lt 3 ]]; then
      lK_VER_DOWNLOAD_PATH="${lK_VER_1st}.${lK_VER_2nd}"
    # v3.0
    elif [[ "${lK_VER_1st}" -eq 3 && "${lK_VER_2nd}" -eq 0 ]]; then
      lK_VER_DOWNLOAD_PATH="${lK_VER_1st}.${lK_VER_2nd}"
    # v3.x, v4.x
    else
      lK_VER_DOWNLOAD_PATH="${lK_VER_1st}.x"
    fi

    # prepare the download filename:
    if [[ "${lK_VERSION}" =~ ^[0-9]+\.[0-9]+\.0$ ]]; then
      # for download we need to modify versions like 3.1.0 to 3.1
      lK_VERSION=${lK_VERSION%.0}
    fi

    local lK_FILE="linux-${lK_VERSION}.tar.gz"
    local lDOWNLOAD_URL="https://cdn.kernel.org/pub/linux/kernel/v${lK_VER_DOWNLOAD_PATH}"
    local lARCHIVE="${lKERNEL_ARCH_PATH}/${lK_FILE}"
    local lFAILURE="${TMP_DIR}/${lK_FILE}.failed"
    mkdir -p -- "${TMP_DIR}"
    rm -f -- "${lFAILURE}"
    if prepare_kernel_archive "${lARCHIVE}" "${lDOWNLOAD_URL}" 2>>"${LOG_FILE}"; then
      print_output "[*] $(print_date) - Verified kernel source for version ${ORANGE}${lK_VERSION}${NC}"
    else
      print_output "[-] $(print_date) - Kernel source download or verification failed for ${ORANGE}${lK_VERSION}${NC}"
      echo "failed" >"${lFAILURE}"
    fi
  done
}

# Pin the kernel.org checksum autosigner (B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1).
# Only parse the signed text emitted by gpgv after it has returned success.
kernel_archive_digest() {
  local lMANIFEST="${1}"
  local lFILE="${2}"
  local lSIGNED_TEXT=""
  local lDIGEST=""
  lSIGNED_TEXT=$(gpgv --keyring "${CONFIG_DIR}/kernel-org-autosigner.gpg" --output - "${lMANIFEST}") || return 1
  lDIGEST=$(awk -v file="${lFILE}" 'NF == 2 && $2 == file { print $1 }' <<<"${lSIGNED_TEXT}") || return 1
  [[ "${lDIGEST}" =~ ^[a-f0-9]{64}$ ]] || return 1
  echo "${lDIGEST}"
}

kernel_archive_matches() {
  local lARCHIVE="${1}"
  local lDIGEST="${2}"
  local lACTUAL=""
  [[ -f "${lARCHIVE}" && ! -L "${lARCHIVE}" ]] || return 1
  lACTUAL=$(sha256sum <"${lARCHIVE}") || return 1
  [[ "${lACTUAL%% *}" == "${lDIGEST}" ]]
}

prepare_kernel_archive() (
  local lARCHIVE="${1}"
  local lURL="${2}"
  local lFILE="${lARCHIVE##*/}"
  local lMANIFEST="${lARCHIVE}.sha256sums.asc"
  local lDIGEST=""
  local lSTAGE=""
  if ! command -v gpgv >/dev/null; then
    echo "Install gpgv on the host to verify kernel.org checksums." >&2
    return 1
  fi
  [[ "${lFILE}" =~ ^linux-[0-9]+(\.[0-9]+)+\.tar\.gz$ ]] || return 1
  lSTAGE=$(mktemp -d -- "${lARCHIVE}.part.XXXXXXXX") || return 1
  trap 'rm -rf -- "${lSTAGE}"' EXIT

  # Keep the signed manifest alongside the archive for offline scans.
  if [[ ! -f "${lMANIFEST}" ]] || ! lDIGEST=$(kernel_archive_digest "${lMANIFEST}" "${lFILE}"); then
    wget -q --timeout=30 -O "${lSTAGE}/sums" "${lURL}/sha256sums.asc" || return 1
    lDIGEST=$(kernel_archive_digest "${lSTAGE}/sums" "${lFILE}") || return 1
    mv -fT -- "${lSTAGE}/sums" "${lMANIFEST}" || return 1
  fi
  if kernel_archive_matches "${lARCHIVE}" "${lDIGEST}"; then
    return 0
  fi
  wget -q --timeout=30 -O "${lSTAGE}/archive" "${lURL}/${lFILE}" || return 1
  kernel_archive_matches "${lSTAGE}/archive" "${lDIGEST}" || return 1
  mv -fT -- "${lSTAGE}/archive" "${lARCHIVE}"
)
