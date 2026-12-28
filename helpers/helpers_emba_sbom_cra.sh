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
# Author(s): Mihai Macarie
# Contributor(s): Mihai Macarie

# Description: License and supplier resolvers for the CRA SBOM enrichment (F18).
#               Supported package ecosystems:
#               * deb  - Debian/Ubuntu via the machine readable copyright files
#               * apk  - Alpine via APKINDEX and the installed package database
#               * rpm  - Fedora/RHEL/CentOS/Rocky/Alma/openSUSE via the rpm database
#               * opkg - OpenWrt via the distribution Packages index
#               * pacman - Arch Linux via the package database and the archlinux.org API
#               * pypi - Python packages via the PyPI JSON API
#               All lookups are best-effort, cached and sequential to keep the
#               resource usage low.

# Dispatcher for the F18 enrichment. Prints "source=<name>", "supplier=<name>" and
# one "license=<token>" line per resolved license token.
# Docker consumes host-prepared responses from the read-only external mount.
# Store each response under external/cra_metadata/<sha256 of exact URL>.
cra_fetch_url() {
  local lURL="${1}"
  shift
  if [[ "${CONTAINER_NUMBER:-0}" != 1 ]]; then
    curl "$@" -- "${lURL}"
    return
  fi
  local lKEY=""
  local lOUTPUT=""
  lKEY="$(printf '%s' "${lURL}" | sha256sum | cut -d' ' -f1)"
  local lFILE="${EXT_DIR:-/emba/external}/cra_metadata/${lKEY}"
  if [[ ! -s "${lFILE}" ]]; then
    # The host can prefetch these URLs for a repeat scan.
    if [[ -d "${SBOM_LOG_PATH:-}" && "${lURL}" != *[[:cntrl:]]* ]]; then
      printf '%s\n' "${lURL}" >>"${SBOM_LOG_PATH}/CRA_metadata_urls.txt"
    fi
    return 1
  fi
  while (($#)); do
    if [[ "${1}" == "-o" ]]; then
      lOUTPUT="${2}"
      break
    fi
    shift
  done
  if [[ -n "${lOUTPUT}" ]]; then
    cp -- "${lFILE}" "${lOUTPUT}"
  else
    cat -- "${lFILE}"
  fi
}

cra_resolve_license() {
  local lPKG_TYPE="${1:-}"
  local lOS_ID="${2:-}"
  local lAPP_NAME="${3:-}"
  local lAPP_VERS="${4:-}"
  local lAPP_ARCH="${5:-}"
  local lAPP_DISTRO="${6:-}"
  local lROOT_PATH="${7:-}"
  local lSEARCH_ROOT="${8:-}"
  local lCACHE_DIR="${9:-}"

  case "${lPKG_TYPE}" in
  "deb") cra_resolve_deb "${lOS_ID}" "${lAPP_NAME}" "${lAPP_VERS}" "${lROOT_PATH}" "${lSEARCH_ROOT}" "${lCACHE_DIR}" ;;
  "apk") cra_resolve_apk "${lAPP_DISTRO}" "${lAPP_NAME}" "${lAPP_ARCH}" "${lSEARCH_ROOT}" "${lCACHE_DIR}" ;;
  "rpm") cra_resolve_rpm "${lAPP_NAME}" "${lROOT_PATH}" "${lSEARCH_ROOT}" "${lCACHE_DIR}" ;;
  "opkg") cra_resolve_opkg "${lAPP_DISTRO}" "${lAPP_NAME}" "${lAPP_ARCH}" "${lSEARCH_ROOT}" "${lCACHE_DIR}" ;;
  "pacman") cra_resolve_pacman "${lAPP_NAME}" "${lSEARCH_ROOT}" "${lCACHE_DIR}" ;;
  "pypi") cra_resolve_pypi_chain "${lOS_ID}" "${lAPP_NAME}" "${lAPP_VERS}" "${lROOT_PATH}" "${lSEARCH_ROOT}" "${lCACHE_DIR}" ;;
  "binary") cra_resolve_binary "${lOS_ID}" "${lAPP_NAME}" "${lSEARCH_ROOT}" ;;
  "exe") cra_resolve_exe "${lAPP_NAME}" "${lSEARCH_ROOT}" ;;
  *) return 1 ;;
  esac
}

# Python packages are first resolved offline from the extracted pip metadata,
# then from the PyPI JSON API and finally - for Debian/Ubuntu namespaces - from
# the Debian package resolvers
cra_resolve_pypi_chain() {
  local lOS_ID="${1:-}"
  local lAPP_NAME="${2:-}"
  local lAPP_VERS="${3:-}"
  local lROOT_PATH="${4:-}"
  local lSEARCH_ROOT="${5:-}"
  local lCACHE_DIR="${6:-}"
  if cra_resolve_pip_local "${lAPP_NAME}" "${lAPP_VERS}" "${lSEARCH_ROOT}"; then
    return 0
  fi
  if cra_resolve_pypi "${lAPP_NAME}" "${lAPP_VERS}" "${lCACHE_DIR}"; then
    return 0
  fi
  if [[ "${lOS_ID}" == "debian" || "${lOS_ID}" == "ubuntu" ]]; then
    cra_resolve_deb "${lOS_ID}" "${lAPP_NAME}" "${lAPP_VERS}" "${lROOT_PATH}" "${lSEARCH_ROOT}" "${lCACHE_DIR}"
    return "$?"
  fi
  return 1
}

cra_resolve_binary() {
  local lOS_ID="${1:-}"
  local lAPP_NAME="${2:-}"
  local lSEARCH_ROOT="${3:-}"
  if [[ "${lOS_ID}" == "generic" && "${lAPP_NAME}" == "linux_kernel" ]]; then
    # the Linux kernel is canonically GPL-2.0-only
    echo "source=linux-kernel-default"
    echo "supplier=Linux kernel project"
    echo "license=GPL-2.0-only"
    return 0
  fi
  if [[ "${lAPP_NAME}" == "debian_linux" || "${lAPP_NAME}" == "ubuntu_linux" ]]; then
    # OS identification row - no single license exists for the complete distribution
    echo "source=os-identification"
    echo "supplier=${lOS_ID^}"
    return 0
  fi
  return 1
}

cra_resolve_exe() {
  local lAPP_NAME="${1:-}"
  local lSEARCH_ROOT="${2:-}"
  # pip vendored distlib launcher executables are PSF-2.0 licensed by provenance
  if [[ "${lAPP_NAME}" == "simple_launcher" ]]; then
    echo "source=embedded-pip-distlib"
    echo "supplier=Python Software Foundation"
    echo "license=PSF-2.0"
    return 0
  fi
  return 1
}

# Resolve symlinks with the extracted filesystem as /, including absolute targets.
cra_rootfs_file() {
  local lROOT="${1%/}"
  local lPENDING="${2}/"
  local lPATH=""
  local lPART=""
  local lTARGET=""
  local lLINKS=0
  [[ -d "${lROOT}" ]] || return 1
  while [[ -n "${lPENDING}" ]]; do
    lPART="${lPENDING%%/*}"
    lPENDING="${lPENDING#*/}"
    case "${lPART}" in
    "" | ".") continue ;;
    "..")
      lPATH="${lPATH%/*}"
      continue
      ;;
    esac
    if [[ -L "${lROOT}${lPATH}/${lPART}" ]]; then
      lLINKS=$((lLINKS + 1))
      ((lLINKS <= 40)) || return 1
      lTARGET="$(readlink -- "${lROOT}${lPATH}/${lPART}")" || return 1
      [[ "${lTARGET}" == /* ]] && lPATH=""
      lPENDING="${lTARGET}/${lPENDING}"
    else
      lPATH+="/${lPART}"
    fi
  done
  [[ -f "${lROOT}${lPATH}" ]] || return 1
  printf '%s\n' "${lROOT}${lPATH}"
}

cra_resolve_deb() {
  local lOS_ID="${1:-}"
  local lAPP_NAME="${2:-}"
  local lAPP_VERS="${3:-}"
  local lROOT_PATH="${4:-}"
  local lSEARCH_ROOT="${5:-}"
  local lCACHE_DIR="${6:-}"
  local lSRC_NAME=""
  local lMAINTAINER=""
  local lSTATUS_LINE=""
  local lCOPYRIGHT_FILE=""
  local lLOCAL_COPYRIGHT_FILE=""
  local lSUPPLIER=""
  local lLICENSE_TOKEN=""
  local lDEP5_TOKENS=""
  local lDEP5_LINE=""
  local lDOC_LIST=""

  lSUPPLIER="Debian Project"
  [[ "${lOS_ID}" == "ubuntu" ]] && lSUPPLIER="Ubuntu"

  while IFS= read -r lSTATUS_LINE; do
    [[ "${lSTATUS_LINE}" == source=* ]] && lSRC_NAME="${lSTATUS_LINE#source=}"
    [[ "${lSTATUS_LINE}" == maintainer=* ]] && lMAINTAINER="${lSTATUS_LINE#maintainer=}"
  done < <(cra_query_dpkg_status "${lAPP_NAME}" "${lROOT_PATH}" "${lSEARCH_ROOT}" "${lCACHE_DIR}")
  [[ -z "${lSRC_NAME}" ]] && lSRC_NAME="${lAPP_NAME}"
  [[ -n "${lMAINTAINER}" ]] && lSUPPLIER="${lMAINTAINER}"

  # offline first - the rootfs itself may ship the machine readable copyright file.
  # the complete tree is traversed once per scan and the result is memoized keyed
  # on the search root so a reused log directory can not serve stale paths
  if ! lLOCAL_COPYRIGHT_FILE="$(cra_rootfs_file "${lROOT_PATH}" "/usr/share/doc/${lAPP_NAME}/copyright")"; then
    lDOC_LIST="${lCACHE_DIR}/doc_roots_$(echo "${lSEARCH_ROOT}" | md5sum | cut -d' ' -f1)"
    if [[ ! -f "${lDOC_LIST}" ]]; then
      find "${lSEARCH_ROOT}" -type d -path '*/usr/share/doc' -print0 >"${lDOC_LIST}" || true
    fi
    local lDOC_DIR=""
    while IFS= read -r -d '' lDOC_DIR; do
      if lLOCAL_COPYRIGHT_FILE="$(cra_rootfs_file "${lDOC_DIR%/usr/share/doc}" "/usr/share/doc/${lAPP_NAME}/copyright")"; then
        break
      fi
    done <"${lDOC_LIST}"
  fi
  if [[ -s "${lLOCAL_COPYRIGHT_FILE}" ]]; then
    lCOPYRIGHT_FILE="${lLOCAL_COPYRIGHT_FILE}"
  else
    lCOPYRIGHT_FILE="${lCACHE_DIR}/${lOS_ID}_${lSRC_NAME}_${lAPP_VERS}_copyright"
    if [[ ! -f "${lCOPYRIGHT_FILE}" ]]; then
      if ! cra_fetch_debian_copyright "${lOS_ID}" "${lSRC_NAME}" "${lAPP_VERS}" "${lCOPYRIGHT_FILE}"; then
        return 1
      fi
    fi
  fi
  if [[ ! -s "${lCOPYRIGHT_FILE}" ]]; then
    return 1
  fi

  echo "source=debian-copyright"
  echo "supplier=${lSUPPLIER}"
  lDEP5_TOKENS=""
  while IFS= read -r lDEP5_LINE; do
    if [[ "${lDEP5_LINE}" =~ ^[[:alnum:].+-]+$ || "${lDEP5_LINE}" =~ [[:space:]](with|or|and|OR|AND)[[:space:]] && "${lDEP5_LINE}" != *";"* ]]; then
      lDEP5_TOKENS+="${lDEP5_LINE}"$'\n'
      [[ "${lDEP5_LINE}" == *" with "* ]] && echo "exception=${lDEP5_LINE#* with }"
    fi
  done < <(grep -h "^License:" "${lCOPYRIGHT_FILE}" | sed 's/^License:[[:space:]]*//' || true)
  lDEP5_TOKENS="$(echo "${lDEP5_TOKENS}" | sed '/^$/d' | sort -u)"
  if [[ -n "${lDEP5_TOKENS}" ]]; then
    while IFS= read -r lLICENSE_TOKEN; do
      [[ -n "${lLICENSE_TOKEN}" ]] && echo "license=${lLICENSE_TOKEN}"
    done < <(echo "${lDEP5_TOKENS}")
    return 0
  fi
  # legacy copyright files have no machine readable license header - detect the
  # license from the free text
  cra_parse_legacy_copyright "${lCOPYRIGHT_FILE}"
}

# Queries every extracted dpkg status file (the package can live in any root or
# layer) and prints "source=<name>" plus "maintainer=<value>" when available.
cra_query_dpkg_status() {
  local lAPP_NAME="${1:-}"
  local lROOT_PATH="${2:-}"
  local lSEARCH_ROOT="${3:-}"
  local lCACHE_DIR="${4:-}"
  local lDPKG_FILES_ARR=()
  local lDPKG_FILE=""
  local lDPKG_RECORD=""
  local lDPKG_FILES_CACHE=""

  # the complete tree is traversed once and the sorted status file list is
  # memoized keyed on the search root - the lookup itself is repeated for every
  # component and a reused log directory can not serve stale paths
  lDPKG_FILES_CACHE="${lCACHE_DIR}/dpkg_status_files_$(echo "${lSEARCH_ROOT}" | md5sum | cut -d' ' -f1)"
  mkdir -p "${lCACHE_DIR}"
  if [[ ! -f "${lDPKG_FILES_CACHE}" ]]; then
    if [[ -f "${lROOT_PATH}/var/lib/dpkg/status" ]]; then
      echo "${lROOT_PATH}/var/lib/dpkg/status" >"${lDPKG_FILES_CACHE}"
    fi
    find "${lSEARCH_ROOT}" -path "*/var/lib/dpkg/status" -type f 2>/dev/null | awk '{ print length, $0 }' | sort -n | cut -d' ' -f2- >>"${lDPKG_FILES_CACHE}" || true
  fi
  mapfile -t lDPKG_FILES_ARR <"${lDPKG_FILES_CACHE}"
  for lDPKG_FILE in "${lDPKG_FILES_ARR[@]}"; do
    lDPKG_RECORD="$(awk -v lPKG="${lAPP_NAME}" '
      /^Package: / { lCURRENT=$2; lSRC=""; lMAINT="" }
      /^Source: / { if (lCURRENT == lPKG) { lSRC=$2 } }
      /^Maintainer: / { if (lCURRENT == lPKG) { lMAINT=substr($0,13) } }
      /^$/ { if (lCURRENT == lPKG) { print "source=" lSRC; print "maintainer=" lMAINT } }
    ' "${lDPKG_FILE}" || true)"
    if [[ -n "${lDPKG_RECORD}" ]]; then
      echo "${lDPKG_RECORD}"
      return 0
    fi
  done
  return 1
}

cra_fetch_debian_copyright() {
  local lOS_ID="${1:-}"
  local lSRC_NAME="${2:-}"
  local lAPP_VERS="${3:-}"
  local lCOPYRIGHT_FILE="${4:-}"
  local lPREFIX="${lSRC_NAME:0:1}"
  local lESC_SRC=""
  local lURL=""
  local lINDEX_HTML=""
  local lLATEST_VERSION=""
  local lCOMPONENT=""
  local lCOMPONENTS_ARR=()
  local lSERVER_ARR=()
  local lSERVER=""
  local lTMP_FILE=""

  [[ "${lSRC_NAME}" == lib* ]] && lPREFIX="${lSRC_NAME:0:4}"
  lESC_SRC="$(printf '%s' "${lSRC_NAME}" | sed 's/[][\\.^$*+?{}()|]/\\&/g')"
  lTMP_FILE="$(mktemp "${TMP_DIR}/f18_copyright.XXXXXX")" || return 1
  if [[ "${lOS_ID}" == "ubuntu" ]]; then
    lCOMPONENTS_ARR=("main" "universe" "multiverse" "restricted")
    lSERVER_ARR=("https://changelogs.ubuntu.com/changelogs" "https://metadata.ftp-master.debian.org/changelogs")
  else
    lCOMPONENTS_ARR=("main" "contrib" "non-free")
    lSERVER_ARR=("https://metadata.ftp-master.debian.org/changelogs")
  fi

  for lSERVER in "${lSERVER_ARR[@]}"; do
    for lCOMPONENT in "${lCOMPONENTS_ARR[@]}"; do
      lURL="${lSERVER}/${lCOMPONENT}/${lPREFIX}/${lSRC_NAME}/${lSRC_NAME}_${lAPP_VERS}_copyright"
      if cra_fetch_url "${lURL}" -fsS --connect-timeout 5 --max-time 15 -o "${lTMP_FILE}" 2>/dev/null && [[ -s "${lTMP_FILE}" ]]; then
        mv -- "${lTMP_FILE}" "${lCOPYRIGHT_FILE}"
        return 0
      fi
      # the exact version was superseded - resolve the latest available copyright file
      lINDEX_HTML="$(cra_fetch_url "${lSERVER}/${lCOMPONENT}/${lPREFIX}/${lSRC_NAME}/" -fsS --connect-timeout 5 --max-time 15 2>/dev/null || true)"
      lLATEST_VERSION="$(echo "${lINDEX_HTML}" | grep -oE "${lESC_SRC}_[^_]+_copyright" | sed 's/_copyright$//; s/^'"${lESC_SRC}"'_//' | sort -V | tail -n1 || true)"
      if [[ -n "${lLATEST_VERSION}" ]]; then
        lURL="${lSERVER}/${lCOMPONENT}/${lPREFIX}/${lSRC_NAME}/${lSRC_NAME}_${lLATEST_VERSION}_copyright"
        if cra_fetch_url "${lURL}" -fsS --connect-timeout 5 --max-time 15 -o "${lTMP_FILE}" 2>/dev/null && [[ -s "${lTMP_FILE}" ]]; then
          mv -- "${lTMP_FILE}" "${lCOPYRIGHT_FILE}"
          return 0
        fi
      fi
    done
  done
  rm -f -- "${lTMP_FILE}"
  return 1
}

cra_parse_legacy_copyright() {
  local lCOPYRIGHT_FILE="${1:-}"
  local lTEXT=""
  local lVERSION=""
  local lLICENSE_TOKEN=""
  local lEMITTED=0

  lTEXT="$(tr '\n' ' ' <"${lCOPYRIGHT_FILE}" | sed 's/[[:space:]]\+/ /g')"
  if [[ "${lTEXT}" == *"Lesser General Public License"* || "${lTEXT}" == *"Library General Public License"* ]]; then
    lLICENSE_TOKEN="LGPL"
  elif [[ "${lTEXT}" == *"General Public License"* ]]; then
    lLICENSE_TOKEN="GPL"
  fi
  if [[ -n "${lLICENSE_TOKEN}" ]]; then
    if [[ "${lTEXT}" == *"version 2.1"* ]]; then
      lVERSION="2.1"
    elif [[ "${lTEXT}" == *"version 3"* ]]; then
      lVERSION="3"
    elif [[ "${lTEXT}" == *"version 2"* ]]; then
      lVERSION="2"
    elif [[ "${lTEXT}" == *"version 1"* ]]; then
      lVERSION="1"
    fi
    if [[ -n "${lVERSION}" ]]; then
      [[ "${lVERSION}" == *.* ]] || lVERSION+=".0"
      if [[ "${lTEXT}" == *"any later version"* ]]; then
        lLICENSE_TOKEN+="-${lVERSION}-or-later"
      else
        lLICENSE_TOKEN+="-${lVERSION}-only"
      fi
    fi
    echo "license=${lLICENSE_TOKEN}"
    lEMITTED=1
  fi
  [[ "${lTEXT}" == *"Apache License"* ]] && {
    echo "license=Apache-2.0"
    lEMITTED=1
  }
  if [[ "${lTEXT}" == *"Mozilla Public License"* ]]; then
    if [[ "${lTEXT}" == *"version 2"* ]]; then
      echo "license=MPL-2.0"
    else
      echo "license=MPL-1.1"
    fi
    lEMITTED=1
  fi
  [[ "${lTEXT}" == *"MIT License"* || "${lTEXT}" == *" MIT "* ]] && {
    echo "license=MIT"
    lEMITTED=1
  }
  [[ "${lTEXT}" == *"Redistribution and use in source and binary forms"* ]] && {
    echo "license=BSD"
    lEMITTED=1
  }
  [[ "${lTEXT}" == *"Artistic License"* ]] && {
    echo "license=Artistic"
    lEMITTED=1
  }
  [[ "${lTEXT}" == *"Jean-loup Gailly"* ]] && {
    echo "license=Zlib"
    lEMITTED=1
  }
  [[ "${lTEXT}" == *"Info-ZIP"* ]] && {
    echo "license=Info-ZIP"
    lEMITTED=1
  }
  [[ "${lEMITTED}" -eq 1 ]]
}

cra_resolve_apk() {
  local lAPP_DISTRO="${1:-}"
  local lAPP_NAME="${2:-}"
  local lAPP_ARCH="${3:-}"
  local lSEARCH_ROOT="${4:-}"
  local lCACHE_DIR="${5:-}"
  local lINSTALLED_DB=""
  local lINDEX_FILE=""
  local lRECORD=""
  local lLICENSE_TOKEN=""
  local lAPK_VERSION="${lAPP_DISTRO#alpine-}"
  mkdir -p "${lCACHE_DIR}"
  [[ "${lAPK_VERSION}" == "${lAPP_DISTRO}" ]] && lAPK_VERSION=""
  [[ "${lAPK_VERSION}" == *.*.* ]] && lAPK_VERSION="${lAPK_VERSION%.*}"

  # offline first - the installed package database carries license, maintainer and arch
  lINSTALLED_DB="$(find "${lSEARCH_ROOT}" -path "*/lib/apk/db/installed" -type f 2>/dev/null | head -n1 || true)"
  if [[ -s "${lINSTALLED_DB}" ]]; then
    lRECORD="$(awk -v lPKG="${lAPP_NAME}" '
      /^P:/ { lP=substr($0,3) }
      /^L:/ { if (lP == lPKG) { print substr($0,3) } }
      /^m:/ { if (lP == lPKG) { print "supplier=" substr($0,3) } }
      /^$/ { lP="" }
    ' "${lINSTALLED_DB}" || true)"
    if [[ -n "${lRECORD}" ]]; then
      echo "source=apk-installed-db"
      while IFS= read -r lLICENSE_TOKEN; do
        [[ "${lLICENSE_TOKEN}" == supplier=* ]] && {
          echo "${lLICENSE_TOKEN}"
          continue
        }
        [[ -n "${lLICENSE_TOKEN}" ]] && echo "license=${lLICENSE_TOKEN}"
      done < <(echo "${lRECORD}")
      return 0
    fi
    [[ -z "${lAPP_ARCH}" ]] && lAPP_ARCH="$(awk -v lPKG="${lAPP_NAME}" '/^P:/ { lP=substr($0,3) } /^A:/ { if (lP == lPKG) { print substr($0,3) } }' "${lINSTALLED_DB}" || true)"
  fi

  # online fallback - APKINDEX covers every package of the repository in one download
  if [[ -n "${lAPK_VERSION}" ]] && [[ -n "${lAPP_ARCH}" ]]; then
    lINDEX_FILE="${lCACHE_DIR}/alpine_index_${lAPK_VERSION}_${lAPP_ARCH}"
    if [[ ! -s "${lINDEX_FILE}" ]]; then
      cra_fetch_apkindex "${lAPK_VERSION}" "${lAPP_ARCH}" "${lINDEX_FILE}"
    fi
    if [[ -s "${lINDEX_FILE}" ]]; then
      lRECORD="$(awk -v lPKG="${lAPP_NAME}" '
        /^P:/ { lP=substr($0,3) }
        /^L:/ { if (lP == lPKG) { print substr($0,3) } }
        /^m:/ { if (lP == lPKG) { print "supplier=" substr($0,3) } }
        /^$/ { lP="" }
      ' "${lINDEX_FILE}" || true)"
      if [[ -n "${lRECORD}" ]]; then
        echo "source=alpine-apkindex"
        while IFS= read -r lLICENSE_TOKEN; do
          [[ "${lLICENSE_TOKEN}" == supplier=* ]] && {
            echo "${lLICENSE_TOKEN}"
            continue
          }
          [[ -n "${lLICENSE_TOKEN}" ]] && echo "license=${lLICENSE_TOKEN}"
        done < <(echo "${lRECORD}")
        return 0
      fi
    fi
  fi
  return 1
}

cra_fetch_apkindex() {
  local lAPK_VERSION="${1:-}"
  local lAPP_ARCH="${2:-}"
  local lINDEX_FILE="${3:-}"
  local lTMP_INDEX=""
  lTMP_INDEX="$(mktemp "${TMP_DIR}/apkindex.XXXXXX")" || return 1
  if cra_fetch_url "https://dl-cdn.alpinelinux.org/alpine/v${lAPK_VERSION}/main/${lAPP_ARCH}/APKINDEX.tar.gz" -fsSL --connect-timeout 10 --max-time 120 -o "${lTMP_INDEX}" 2>/dev/null && [[ -s "${lTMP_INDEX}" ]]; then
    if tar -xzO APKINDEX -f "${lTMP_INDEX}" >"${lINDEX_FILE}" 2>/dev/null && [[ -s "${lINDEX_FILE}" ]]; then
      rm -f -- "${lTMP_INDEX}"
      return 0
    fi
  fi
  rm -f -- "${lTMP_INDEX}" "${lINDEX_FILE}"
  return 1
}

cra_resolve_rpm() {
  local lAPP_NAME="${1:-}"
  local lROOT_PATH="${2:-}"
  local lSEARCH_ROOT="${3:-}"
  local lCACHE_DIR="${4:-}"
  local lRPM_DB=""
  local lRPM_ROOT=""
  local lRPM_LOOKUP_FILE=""
  local lRPM_RECORD=""
  local lRPM_LICENSE=""
  local lRPM_VENDOR=""
  local lLICENSE_TOKEN=""
  local lTMP_DUMP=""
  mkdir -p "${lCACHE_DIR}"

  command -v rpm >/dev/null || return 1
  lRPM_DB="$(find "${lROOT_PATH}" -path "*/var/lib/rpm" -type d 2>/dev/null | head -n1 || true)"
  [[ -d "${lRPM_DB}" ]] || lRPM_DB="$(find "${lSEARCH_ROOT}" -path "*/var/lib/rpm" -type d 2>/dev/null | head -n1 || true)"
  [[ -d "${lRPM_DB}" ]] || lRPM_DB="$(find "${lSEARCH_ROOT}" -path "*/usr/lib/sysimage/rpm" -type d 2>/dev/null | head -n1 || true)"
  [[ -d "${lRPM_DB}" ]] || return 1
  lRPM_ROOT="${lRPM_DB%/var/lib/rpm}"
  lRPM_ROOT="${lRPM_ROOT%/usr/lib/sysimage/rpm}"
  lRPM_LOOKUP_FILE="${lCACHE_DIR}/rpmdb_$(printf '%s' "${lRPM_DB}" | sha256sum | cut -d' ' -f1)"
  if [[ ! -s "${lRPM_LOOKUP_FILE}" ]]; then
    lTMP_DUMP="$(mktemp "${TMP_DIR}/rpmdb.XXXXXX")" || return 1
    if rpm --root "${lRPM_ROOT}" --dbpath "${lRPM_DB#"${lRPM_ROOT}"}" -qa --qf '%{NAME}\t%{LICENSE}\t%{VENDOR}\n' 2>/dev/null >"${lTMP_DUMP}" && [[ -s "${lTMP_DUMP}" ]]; then
      mv -- "${lTMP_DUMP}" "${lRPM_LOOKUP_FILE}"
    else
      rm -f -- "${lTMP_DUMP}"
      return 1
    fi
  fi
  if [[ -s "${lRPM_LOOKUP_FILE}" ]]; then
    lRPM_RECORD="$(awk -F'\t' -v lPKG="${lAPP_NAME}" '$1 == lPKG { print; exit }' "${lRPM_LOOKUP_FILE}" || true)"
    if [[ -n "${lRPM_RECORD}" ]]; then
      lRPM_LICENSE="${lRPM_RECORD#*$'\t'}"
      lRPM_VENDOR="${lRPM_LICENSE##*$'\t'}"
      lRPM_LICENSE="${lRPM_LICENSE%%$'\t'*}"
      echo "source=rpmdb"
      echo "supplier=${lRPM_VENDOR:-RPM distribution}"
      if [[ "${lRPM_LICENSE}" =~ [[:space:]](OR|AND|WITH)[[:space:]] ]]; then
        echo "license_expr=${lRPM_LICENSE}"
        return 0
      fi
      while IFS= read -r lLICENSE_TOKEN; do
        [[ -n "${lLICENSE_TOKEN}" ]] && echo "license=${lLICENSE_TOKEN}"
      done < <(echo "${lRPM_LICENSE}" | sed 's/ASL 2\.0/Apache-2.0/g; s/Public Domain/public-domain/g' | tr ' ' '\n' | sed 's/(//g; s/)//g' | grep -Eiv '^and$|^or$' | sed '/^$/d' | sort -u)
      return 0
    fi
  fi
  return 1
}

cra_resolve_opkg() {
  local lAPP_DISTRO="${1:-}"
  local lAPP_NAME="${2:-}"
  local lAPP_ARCH="${3:-}"
  local lSEARCH_ROOT="${4:-}"
  local lCACHE_DIR="${5:-}"
  local lOPKG_RELEASE="${lAPP_DISTRO#openwrt-}"
  local lINDEX_FILE=""
  local lRECORD=""
  local lLICENSE_TOKEN=""
  local lTMP_INDEX=""
  local lOPKG_STATUS=""
  mkdir -p "${lCACHE_DIR}"

  [[ "${lOPKG_RELEASE}" == "${lAPP_DISTRO}" ]] && lOPKG_RELEASE=""
  # the S08 parsers do not populate the arch qualifier - resolve it offline from
  # the extracted opkg status file
  if [[ -z "${lAPP_ARCH}" ]]; then
    lOPKG_STATUS="$(find "${lSEARCH_ROOT}" -path "*/usr/lib/opkg/status" -type f 2>/dev/null | head -n1 || true)"
    if [[ -s "${lOPKG_STATUS}" ]]; then
      # read the architecture of the queried package record - the first record
      # in the file can belong to an Architecture: all package
      lAPP_ARCH="$(awk -v lPKG="${lAPP_NAME}" '/^Package: / { lP=$2 } /^Architecture: / { if (lP == lPKG) { print $2; exit } }' "${lOPKG_STATUS}" || true)"
      if [[ -z "${lAPP_ARCH}" || "${lAPP_ARCH}" == "all" ]]; then
        lAPP_ARCH="$(grep -m1 "^Architecture:" "${lOPKG_STATUS}" | cut -d' ' -f2 || true)"
      fi
      [[ "${lAPP_ARCH}" == "all" ]] && lAPP_ARCH=""
    fi
  fi
  [[ -z "${lOPKG_RELEASE}" || -z "${lAPP_ARCH}" ]] && return 1
  lINDEX_FILE="${lCACHE_DIR}/openwrt_packages_${lOPKG_RELEASE}_${lAPP_ARCH}"
  if [[ ! -s "${lINDEX_FILE}" ]]; then
    lTMP_INDEX="$(mktemp "${TMP_DIR}/opkg_packages.XXXXXX")" || return 1
    if cra_fetch_url "https://downloads.openwrt.org/releases/${lOPKG_RELEASE}/packages/${lAPP_ARCH}/packages/Packages" -fsSL --connect-timeout 10 --max-time 180 -o "${lTMP_INDEX}" 2>/dev/null && [[ -s "${lTMP_INDEX}" ]]; then
      mv -- "${lTMP_INDEX}" "${lINDEX_FILE}"
    else
      rm -f -- "${lTMP_INDEX}"
      return 1
    fi
  fi
  [[ -s "${lINDEX_FILE}" ]] || return 1

  lRECORD="$(awk -v lPKG="${lAPP_NAME}" '
    /^Package: / { lP=$2 }
    /^License: / { if (lP == lPKG) { print substr($0,10) } }
    /^$/ { lP="" }
  ' "${lINDEX_FILE}" || true)"
  if [[ -n "${lRECORD}" ]]; then
    echo "source=openwrt-packages"
    echo "supplier=OpenWrt"
    while IFS= read -r lLICENSE_TOKEN; do
      [[ -n "${lLICENSE_TOKEN}" ]] && echo "license=${lLICENSE_TOKEN}"
    done < <(echo "${lRECORD}" | tr ' ' '\n' | grep -Eiv '^and$|^or$' | sed '/^$/d' | sort -u)
    return 0
  fi
  return 1
}

cra_resolve_pacman() {
  local lAPP_NAME="${1:-}"
  local lSEARCH_ROOT="${2:-}"
  local lCACHE_DIR="${3:-}"
  local lDESC_FILE=""
  local lLICENSE_LINES_ARR=()
  local lLICENSE_LINE=""
  local lARCH_JSON=""
  local lARCH_LICENSES=""
  local lLICENSE_TOKEN=""

  # offline first - the local package database carries the license
  lDESC_FILE="$(find "${lSEARCH_ROOT}" -path "*/var/lib/pacman/local/${lAPP_NAME}-*/desc" -type f 2>/dev/null | head -n1 || true)"
  if [[ -s "${lDESC_FILE}" ]]; then
    mapfile -t lLICENSE_LINES_ARR < <(awk '/^%LICENSE%$/{lFOUND=1;next} /^%.*%$/{lFOUND=0} lFOUND && NF{print}' "${lDESC_FILE}" || true)
    if [[ "${#lLICENSE_LINES_ARR[@]}" -gt 0 ]]; then
      echo "source=pacman-desc"
      echo "supplier=Arch Linux"
      for lLICENSE_LINE in "${lLICENSE_LINES_ARR[@]}"; do
        echo "license=${lLICENSE_LINE}"
      done
      return 0
    fi
  fi

  # online fallback - the archlinux.org package search API
  lARCH_JSON="$(cra_fetch_url "https://archlinux.org/packages/search/json/?name=${lAPP_NAME}" -fsS --connect-timeout 5 --max-time 15 2>/dev/null || true)"
  [[ -n "${lARCH_JSON}" ]] || return 1
  lARCH_LICENSES="$(echo "${lARCH_JSON}" | jq -r '.results[0].licenses[]? // empty' 2>/dev/null || true)"
  if [[ -n "${lARCH_LICENSES}" ]]; then
    echo "source=arch-api"
    echo "supplier=Arch Linux"
    while IFS= read -r lLICENSE_TOKEN; do
      [[ -n "${lLICENSE_TOKEN}" ]] && echo "license=${lLICENSE_TOKEN}"
    done < <(echo "${lARCH_LICENSES}" | sort -u)
    return 0
  fi
  return 1
}

cra_pypi_fetch() {
  local lURL="${1:-}"
  local lJSON=""
  lJSON="$(cra_fetch_url "${lURL}" -fsS --connect-timeout 5 --max-time 15 2>/dev/null)" || return 0
  if jq -e '.info | type == "object"' <<<"${lJSON}" >/dev/null 2>&1; then
    printf '%s\n' "${lJSON}"
  fi
}

cra_resolve_pypi() {
  local lAPP_NAME="${1:-}"
  local lAPP_VERS="${2:-}"
  local lCACHE_DIR="${3:-}"
  local lCACHE_FILE="${lCACHE_DIR}/pypi_${lAPP_NAME}_${lAPP_VERS}.json"
  local lPYPI_JSON=""
  mkdir -p "${lCACHE_DIR}"
  local lLICENSE_EXPR=""
  local lLICENSE_TOKEN=""
  local lRETRY=0

  if ! jq -e '.info | type == "object"' "${lCACHE_FILE}" >/dev/null 2>&1; then
    lPYPI_JSON="$(cra_pypi_fetch "https://pypi.org/pypi/${lAPP_NAME}/${lAPP_VERS}/json")"
    [[ -z "${lPYPI_JSON}" ]] && lPYPI_JSON="$(cra_pypi_fetch "https://pypi.org/pypi/${lAPP_NAME}/json")"
    # PyPI rate limits sequential scans - one bounded retry before giving up
    if [[ -z "${lPYPI_JSON}" && "${CONTAINER_NUMBER:-0}" != 1 ]]; then
      for ((lRETRY = 0; lRETRY < 2; lRETRY++)); do
        sleep 1
        lPYPI_JSON="$(cra_pypi_fetch "https://pypi.org/pypi/${lAPP_NAME}/${lAPP_VERS}/json")"
        [[ -n "${lPYPI_JSON}" ]] && break
      done
    fi
    [[ -z "${lPYPI_JSON}" ]] && return 1
    local lTMP_FILE=""
    lTMP_FILE="$(mktemp "${lCACHE_DIR}/pypi.XXXXXX")" || return 1
    if ! printf '%s\n' "${lPYPI_JSON}" >"${lTMP_FILE}" || ! mv -- "${lTMP_FILE}" "${lCACHE_FILE}"; then
      rm -f -- "${lTMP_FILE}"
      return 1
    fi
  fi
  [[ -s "${lCACHE_FILE}" ]] || return 1

  lLICENSE_EXPR="$(jq -r '.info.license_expression // ""' "${lCACHE_FILE}" 2>/dev/null | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//' || true)"
  echo "source=pypi-json"
  echo "supplier=PyPI"
  if [[ -n "${lLICENSE_EXPR}" ]]; then
    # keep the SPDX expression intact - the operators carry meaning and must not be dropped
    echo "license_expr=${lLICENSE_EXPR}"
    return 0
  fi
  # free-text license fallback - handled as a plain license name
  lLICENSE_EXPR="$(jq -r '.info.license // ""' "${lCACHE_FILE}" 2>/dev/null | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//' || true)"
  if [[ -n "${lLICENSE_EXPR}" ]]; then
    echo "license=${lLICENSE_EXPR}"
    return 0
  fi
  # trove classifier fallback - most older PyPI releases only carry classifiers
  local lCLASSIFIERS_ARR=()
  local lCLASSIFIER=""
  local lSPDX=""
  mapfile -t lCLASSIFIERS_ARR < <(jq -r '.info.classifiers[]? | select(test("License"))' "${lCACHE_FILE}" 2>/dev/null | sed 's/^License :: OSI Approved :: //; s/^License :: //' | sort -u || true)
  for lCLASSIFIER in "${lCLASSIFIERS_ARR[@]}"; do
    lSPDX="$(map_trove_license_name "${lCLASSIFIER}")"
    [[ -n "${lSPDX}" ]] && echo "license=${lSPDX}"
  done
  [[ "${#lCLASSIFIERS_ARR[@]}" -gt 0 ]]
}

map_trove_license_name() {
  local lCLASSIFIER="${1:-}"
  local lSPDX_ID=""
  case "${lCLASSIFIER}" in
  "MIT License") lSPDX_ID="MIT" ;;
  "ISC License (ISCL)") lSPDX_ID="ISC" ;;
  "Apache Software License") lSPDX_ID="Apache-2.0" ;;
  "BSD License") lSPDX_ID="BSD-3-Clause" ;;
  "GNU General Public License v2 (GPLv2)") lSPDX_ID="GPL-2.0-only" ;;
  "GNU General Public License v2 or later (GPLv2+)") lSPDX_ID="GPL-2.0-or-later" ;;
  "GNU General Public License v3 (GPLv3)") lSPDX_ID="GPL-3.0-only" ;;
  "GNU General Public License v3 or later (GPLv3+)") lSPDX_ID="GPL-3.0-or-later" ;;
  "GNU Lesser General Public License v2 (LGPLv2)") lSPDX_ID="LGPL-2.0-only" ;;
  "GNU Lesser General Public License v3 (LGPLv3)") lSPDX_ID="LGPL-3.0-only" ;;
  "GNU Affero General Public License v3 (AGPLv3)") lSPDX_ID="AGPL-3.0-only" ;;
  "GNU Affero General Public License v3 or later (AGPLv3+)") lSPDX_ID="AGPL-3.0-or-later" ;;
  "Mozilla Public License 2.0 (MPL 2.0)") lSPDX_ID="MPL-2.0" ;;
  "Mozilla Public License 1.1 (MPL 1.1)") lSPDX_ID="MPL-1.1" ;;
  "Python Software Foundation License") lSPDX_ID="PSF-2.0" ;;
  "Zope Public License") lSPDX_ID="ZPL-2.1" ;;
  "Eclipse Public License 1.0 (EPL-1.0)") lSPDX_ID="EPL-1.0" ;;
  "Public Domain") lSPDX_ID="" ;;
  *) lSPDX_ID="" ;;
  esac
  echo "${lSPDX_ID}"
}

# Offline resolver for pip installed packages - the extracted rootfs carries
# the dist-info/egg-info metadata with the license information
cra_resolve_pip_local() {
  local lAPP_NAME="${1:-}"
  local lAPP_VERS="${2:-}"
  local lSEARCH_ROOT="${3:-}"
  local lMETA_FILES_ARR=()
  local lMETA_FILE=""
  local lHEADER=""
  local lLICENSE_EXPR=""
  local lLICENSE_TOKEN=""

  mapfile -t lMETA_FILES_ARR < <(find "${lSEARCH_ROOT}" \( -path "*/${lAPP_NAME}-${lAPP_VERS}.dist-info/METADATA" -o -path "*/${lAPP_NAME}-${lAPP_VERS}*.egg-info/PKG-INFO" -o -path "*/${lAPP_NAME}.dist-info/METADATA" -o -path "*/${lAPP_NAME}*.egg-info/PKG-INFO" \) -type f 2>/dev/null | head -n5 || true)
  for lMETA_FILE in "${lMETA_FILES_ARR[@]}"; do
    # parse the header block only - the description body follows the first blank line
    lHEADER="$(sed '/^$/q' "${lMETA_FILE}" | tr -d '\r' || true)"
    [[ -z "${lHEADER}" ]] && continue
    lLICENSE_EXPR="$(echo "${lHEADER}" | grep -m1 "^License-Expression:" | sed 's/^License-Expression:[[:space:]]*//' | tr -d '\r' || true)"
    if [[ -n "${lLICENSE_EXPR}" ]]; then
      echo "source=pip-metadata-local"
      echo "supplier=PyPI"
      echo "license_expr=${lLICENSE_EXPR}"
      return 0
    fi
    lLICENSE_TOKEN="$(echo "${lHEADER}" | grep -m1 "^License:" | sed 's/^License:[[:space:]]*//' | tr -d '\r' || true)"
    if [[ -n "${lLICENSE_TOKEN}" && "${lLICENSE_TOKEN}" != "UNKNOWN" ]]; then
      echo "source=pip-metadata-local"
      echo "supplier=PyPI"
      echo "license=${lLICENSE_TOKEN}"
      return 0
    fi
    local lCLASSIFIERS_ARR=()
    local lCLASSIFIER=""
    local lSPDX=""
    mapfile -t lCLASSIFIERS_ARR < <(echo "${lHEADER}" | grep "^Classifier: License" | sed 's/^Classifier: License :: OSI Approved :: //; s/^Classifier: License :: //' | sort -u || true)
    for lCLASSIFIER in "${lCLASSIFIERS_ARR[@]}"; do
      lSPDX="$(map_trove_license_name "${lCLASSIFIER}")"
      [[ -n "${lSPDX}" ]] && echo "license=${lSPDX}"
    done
    if [[ "${#lCLASSIFIERS_ARR[@]}" -gt 0 ]]; then
      echo "source=pip-metadata-local"
      echo "supplier=PyPI"
      return 0
    fi
  done
  return 1
}

# Kernel modules are resolved offline via modinfo on the extracted module file
cra_resolve_kernel_module() {
  local lSOURCE_PATH="${1:-}"
  local lLOG_DIR="${2:-}"
  local lMODULE_FILE=""
  local lMODULE_LICENSE=""

  lMODULE_FILE="$(echo "${lSOURCE_PATH}" | tr -d "'")"
  lMODULE_FILE="${lMODULE_FILE/\/logs\//${lLOG_DIR}/}"
  [[ -f "${lMODULE_FILE}" ]] || return 1
  lMODULE_LICENSE="$(modinfo "${lMODULE_FILE}" 2>/dev/null | grep -m1 "^license:" | sed 's/^license:[[:space:]]*//' || true)"
  [[ -n "${lMODULE_LICENSE}" ]] || return 1
  echo "source=modinfo"
  echo "supplier=Linux kernel project"
  case "${lMODULE_LICENSE}" in
  "GPL") echo "license=GPL-2.0-only" ;;
  "GPL v2") echo "license=GPL-2.0-only" ;;
  "Dual BSD/GPL")
    echo "license=BSD"
    echo "license=GPL-2.0-only"
    ;;
  "Dual MIT/GPL")
    echo "license=MIT"
    echo "license=GPL-2.0-only"
    ;;
  "Dual MPL/GPL")
    echo "license=MPL-2.0"
    echo "license=GPL-2.0-only"
    ;;
  "Proprietary") echo "license=Proprietary" ;;
  *) echo "license=${lMODULE_LICENSE}" ;;
  esac
}

map_debian_license_shortname() {
  local lLICENSE_TOKEN="${1:-}"
  local lSPDX_ID=""
  case "${lLICENSE_TOKEN}" in
  "GPL-1") lSPDX_ID="GPL-1.0-only" ;;
  "GPL-1+") lSPDX_ID="GPL-1.0-or-later" ;;
  "GPL-2" | "GPLv2") lSPDX_ID="GPL-2.0-only" ;;
  "GPL-2+" | "GPLv2+") lSPDX_ID="GPL-2.0-or-later" ;;
  "GPL-3" | "GPLv3") lSPDX_ID="GPL-3.0-only" ;;
  "GPL-3+" | "GPLv3+") lSPDX_ID="GPL-3.0-or-later" ;;
  "LGPL-2" | "LGPLv2") lSPDX_ID="LGPL-2.0-only" ;;
  "LGPL-2+" | "LGPLv2+") lSPDX_ID="LGPL-2.0-or-later" ;;
  "LGPL-2.1" | "LGPLv2.1") lSPDX_ID="LGPL-2.1-only" ;;
  "LGPL-2.1+" | "LGPLv2.1+") lSPDX_ID="LGPL-2.1-or-later" ;;
  "LGPL-3" | "LGPLv3") lSPDX_ID="LGPL-3.0-only" ;;
  "LGPL-3+" | "LGPLv3+") lSPDX_ID="LGPL-3.0-or-later" ;;
  "MIT" | "Expat") lSPDX_ID="MIT" ;;
  "BSD-2-clause" | "BSD-2-Clause") lSPDX_ID="BSD-2-Clause" ;;
  "BSD-3-clause" | "BSD-3-Clause") lSPDX_ID="BSD-3-Clause" ;;
  "BSD-4-clause" | "BSD-4-Clause") lSPDX_ID="BSD-4-Clause" ;;
  "ISC") lSPDX_ID="ISC" ;;
  "Apache" | "Apache 2" | "Apache 2.0" | "Apache-2" | "Apache-2.0" | "ASL" | "ASL 2.0") lSPDX_ID="Apache-2.0" ;;
  "Artistic") lSPDX_ID="Artistic-1.0" ;;
  "Artistic-2.0") lSPDX_ID="Artistic-2.0" ;;
  "MPL-1.1") lSPDX_ID="MPL-1.1" ;;
  "MPL-2.0") lSPDX_ID="MPL-2.0" ;;
  "Zlib") lSPDX_ID="Zlib" ;;
  "CC0-1.0" | "CC0") lSPDX_ID="CC0-1.0" ;;
  "GFDL-1.3") lSPDX_ID="GFDL-1.3-only" ;;
  "GFDL-1.3+") lSPDX_ID="GFDL-1.3-or-later" ;;
  "BSD" | "Info-ZIP" | "public-domain") lSPDX_ID="" ;;
  *)
    if cra_is_spdx_id "${lLICENSE_TOKEN}"; then
      lSPDX_ID="${lLICENSE_TOKEN}"
    fi
    ;;
  esac
  echo "${lSPDX_ID}"
}

# Pass-through only well known SPDX identifiers - arbitrary tokens must never
# end up in the CycloneDX license id field (the schema requires SPDX ids).
cra_is_spdx_id() {
  local lLICENSE_TOKEN="${1:-}"
  grep -Fxq -- "${lLICENSE_TOKEN}" <<EOF || return 1
0BSD
AGPL-1.0-only
AGPL-1.0-or-later
AGPL-3.0-only
AGPL-3.0-or-later
Apache-1.0
Apache-1.1
Apache-2.0
Artistic-1.0
Artistic-2.0
Beerware
BlueOak-1.0.0
BSL-1.0
BSD-1-Clause
BSD-2-Clause
BSD-2-Clause-Patent
BSD-3-Clause
BSD-3-Clause-Clear
BSD-4-Clause
CC0-1.0
CC-BY-1.0
CC-BY-2.0
CC-BY-2.5
CC-BY-3.0
CC-BY-4.0
CC-BY-SA-1.0
CC-BY-SA-2.0
CC-BY-SA-2.5
CC-BY-SA-3.0
CC-BY-SA-4.0
CDDL-1.0
CDDL-1.1
curl
EPL-1.0
EPL-2.0
EUPL-1.1
EUPL-1.2
GFDL-1.1-only
GFDL-1.1-or-later
GFDL-1.2-only
GFDL-1.2-or-later
GFDL-1.3-only
GFDL-1.3-or-later
GPL-1.0-only
GPL-1.0-or-later
GPL-2.0-only
GPL-2.0-or-later
GPL-3.0-only
GPL-3.0-or-later
ICU
IPL-1.0
ISC
JSON
LGPL-2.0-only
LGPL-2.0-or-later
LGPL-2.1-only
LGPL-2.1-or-later
LGPL-3.0-only
LGPL-3.0-or-later
libpng-2.0
MIT
MIT-0
MIT-advertising
MIT-CMU
MIT-enna
MIT-feh
MIT-Modern-Variant
MIT-open-group
MITNFA
MPL-1.0
MPL-1.1
MPL-2.0
MulanPSL-2.0
NCSA
OFL-1.0
OFL-1.1
OpenSSL
PHP-3.0
PHP-3.01
PostgreSQL
PSF-2.0
Python-2.0
Ruby
UPL-1.0
Unlicense
Vim
W3C
WTFPL
X11
Zlib
zlib-acknowledgement
EOF
}
