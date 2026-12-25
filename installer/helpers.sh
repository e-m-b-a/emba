#!/bin/bash

# EMBA - EMBEDDED LINUX ANALYZER
#
# Copyright 2020-2023 Siemens AG
# Copyright 2020-2026 Siemens Energy AG
#
# EMBA comes with ABSOLUTELY NO WARRANTY. This is free software, and you are
# welcome to redistribute it under the terms of the GNU General Public License.
# See LICENSE file for usage of this software.
#
# EMBA is licensed under GPLv3
#
# Author(s): Michael Messner, Pascal Eckmann
# Contributor(s): Stefan Haboeck, Nikolas Papaioannou

# Description:  Helpers for EMBA installation

print_help() {
  echo -e "\\n""${CYAN}""USAGE""${NC}"
  echo -e "${CYAN}""-d""${NC}""         Default installation of all dependencies needed for EMBA in default/docker mode (typical initial installation)"
  echo -e "${CYAN}""-D""${NC}""         Only used via docker-compose for building EMBA docker container"
  echo -e "${CYAN}""-F""${NC}""         Developer installation (for running on your host in developer mode - deprecated and unsupported)"
  echo -e "${CYAN}""-f""${NC}""         Bypass multiple checks (for headless installations)"
  echo -e "${CYAN}""-g""${NC}""         Install all dependencies for EMBA tests via Github actions (CVE-search database not populated)""${NC}"
  echo -e "${CYAN}""-h""${NC}""         Print this help message"
  echo -e "${CYAN}""-l""${NC}""         List all dependencies of EMBA (deprecated)"
  echo -e "${CYAN}""-r""${NC}""         Remove a default installation of EMBA"
  echo -e "${CYAN}""-s""${NC}""         Switch to HTTPS repositories"
  echo -e "${CYAN}""-c {x}""${NC}""     Choose docker image to install (replace {x} with the name)"
  echo
}

module_title() {
  local MODULE_TITLE
  MODULE_TITLE="${1:-}"
  local MODULE_TITLE_FORMAT
  MODULE_TITLE_FORMAT="[""${BLUE}""+""${NC}""] ""${CYAN}""${BOLD}""${MODULE_TITLE}""${NC}""\\n""${BOLD}""=================================================================""${NC}"
  echo -e "\\n\\n""${MODULE_TITLE_FORMAT}"
}

# print_tool_info a b [c] [d]
# a = application name (by apt)
# b = no update, if already installed -> 0
#     update, if already installed -> 1
# c = if given: check if this application is on the system instead of a
# d = if given: use this as the package name on RHEL systems

print_tool_info() {
  echo -e "\\n""${ORANGE}""${BOLD}""${1:-}""${NC}"

  local lPKG_NAME="$1"
  # If we are on RHEL and the 4th argument is provided, use it as the package name
  if [[ "${RHEL_OS}" -eq 1 ]] && [[ -n "${4:-}" ]]; then
    lPKG_NAME="$4"
  fi

  local lTOOL_INFO=""
  local lIS_INSTALLED=0

  if [[ "${RHEL_OS}" -eq 1 ]]; then
    lTOOL_INFO="$(dnf info "${lPKG_NAME}" 2>/dev/null)"
  else
    lTOOL_INFO="$(apt show "${lPKG_NAME}" 2>/dev/null)"
  fi

  if [[ -n "${lTOOL_INFO}" ]]; then
    local lDESC=""
    lDESC="$(echo "${lTOOL_INFO}" | grep -E "^Description[[:space:]]*:" | head -n 1 || true)"
    if [[ -n "${lDESC}" ]]; then
      echo -e "${lDESC}"
    fi

    local lSIZE=""
    if [[ "${RHEL_OS}" -eq 1 ]]; then
      lSIZE=$(echo "${lTOOL_INFO}" | grep -E "^Size[[:space:]]*:" | cut -d: -f2 | head -n 1 || true)
    else
      lSIZE=$(echo "${lTOOL_INFO}" | grep "Download-Size" | cut -d: -f2 || true)
    fi
    if [[ -n "${lSIZE}" ]]; then
      echo -e "Download-Size:${lSIZE}"
    fi

    local lCOMMAND_=""
    if [[ -n ${3+x} ]]; then
      lCOMMAND_="${3:-}"
    else
      lCOMMAND_="${lPKG_NAME}"
    fi

    if (command -v "${lCOMMAND_}" >/dev/null); then
      lIS_INSTALLED=1
    elif [[ "${RHEL_OS}" -eq 1 ]]; then
      if rpm -q "${lPKG_NAME}" &>/dev/null; then lIS_INSTALLED=1; fi
    else
      if (dpkg -s "${lPKG_NAME}" 2>/dev/null | grep -q "Status: install ok installed"); then lIS_INSTALLED=1; fi
    fi

    if [[ "${lIS_INSTALLED}" -eq 1 ]]; then
      local lUPDATE_AVAILABLE=0
      if [[ "${RHEL_OS}" -eq 1 ]]; then
        dnf check-update "${lPKG_NAME}" &>/dev/null
        [[ $? -eq 100 ]] && lUPDATE_AVAILABLE=1
      else
        local lUPDATE=0
        lUPDATE=$(LANG=en apt-cache policy "${lPKG_NAME}" | grep -i install | cut -d: -f2 | tr -d "^[:blank:]" | uniq | wc -l)
        [[ "${lUPDATE}" -ne 1 ]] && lUPDATE_AVAILABLE=1
      fi

      if [[ "${lUPDATE_AVAILABLE}" -eq 1 ]]; then
        echo -e "${ORANGE}""${1:-}"" will be updated.""${NC}"
        INSTALL_APP_LIST+=("${lPKG_NAME}")
      else
        echo -e "${GREEN}""${1:-}"" won't be updated.""${NC}"
      fi
    else
      echo -e "${ORANGE}""${1:-}"" will be newly installed.""${NC}"
      INSTALL_APP_LIST+=("${lPKG_NAME}")
    fi
  else
    echo -e "${RED}""${1:-}"" is not available in repositories - installation can't proceed.""${NC}"
    exit 1
  fi
}

# print_git_info a b c
# a = tool name
# b = GIT url
# c = description of tool

print_git_info() {
  local GIT_NAME="${1:-}"
  local GIT_URL="${2:-}"
  local GIT_DESC="${3:-}"
  local GIT_SIZE=0

  echo -e "\\n""${ORANGE}""${BOLD}""${GIT_NAME}""${NC}"
  if [[ -n "${GIT_DESC}" ]]; then
    echo -e "Description: ""${GIT_DESC}"
  fi

  if command -v jq >/dev/null; then
    GIT_SIZE=$(curl https://api.github.com/repos/"${GIT_URL}" 2>/dev/null | jq -r '.size' || true)

    if [[ -n "${GIT_SIZE+0}" ]] && [[ "${GIT_SIZE}" =~ [0-9]+ ]]; then
      if ((GIT_SIZE > 1024)); then
        echo -e "Download-Size: ""$((GIT_SIZE / 1024))"" MB"
      else
        echo -e "Download-Size: ""${GIT_SIZE}"" KB"
      fi
    fi
  fi
}

# print_pip_info a b
# a = file name
# b = package version

print_pip_info() {
  local PIP_NAME="${1:-}"
  local INSTALLED=0
  if [[ -n "${2+x}" ]]; then
    local PACKAGE_VERSION="${2:-}"
  fi
  echo -e "\\n""${ORANGE}""${BOLD}""${PIP_NAME}""${NC}"
  mapfile -t PIP_INFOS < <(pip3 show "${PIP_NAME}" 2>/dev/null || true)
  # in the error message of pip install we can find all available versions
  if [[ -n "${PACKAGE_VERSION+x}" ]]; then
    PVERSION=$(pip3 install "${PIP_NAME}==" 2>&1 | grep -o "${PACKAGE_VERSION}" || true)
  else
    #  PVERSION=$(pip3 install "${PIP_NAME}" 2>&1 | grep -v "Requirement already satisfied")
    PVERSION="NA"
  fi
  for INFO in "${PIP_INFOS[@]}"; do
    if [[ "${INFO}" == *"WARNING: "* ]]; then
      continue
    fi
    if [[ "${INFO}" == *"Summary"* ]]; then
      INFO=${INFO//Summary/Description}
      if [[ -n "${PVERSION}" ]]; then
        echo -e "${INFO} / Version: ${PVERSION}"
      elif [[ -n "${VERSION}" ]]; then
        echo -e "${INFO} ${VERSION}"
      else
        echo -e "${INFO}"
      fi
    fi
    if [[ "${INFO}" == *"Version"* ]]; then
      VERSION=" / ""${INFO}"
    fi
  done

  # we need grep -c -> with -q we got errors
  if [[ -n "${PACKAGE_VERSION+x}" ]]; then
    INSTALLED=$(pip3 list 2>/dev/null | grep -E -c "^${PIP_NAME}[[:space:]]+${PACKAGE_VERSION}" || true)
  fi
  if [[ "${INSTALLED}" -gt 0 ]]; then
    echo -e "${GREEN}""${PIP_NAME}"" is already installed - no further action performed.""${NC}"
  else
    INSTALLED=$(pip3 list 2>/dev/null | grep -E -c "^${PIP_NAME}" || true)
    if [[ "${INSTALLED}" -gt 0 ]]; then
      echo -e "${ORANGE}""${PIP_NAME}"" is already installed and will be updated (if a newer version is available).""${NC}"
    else
      echo -e "${ORANGE}""${PIP_NAME}"" will be installed.""${NC}"
    fi
  fi
}

pip_install() {
  local PIP_NAME="${1:-}"
  local PIP_PARAMS=("${PIP_NAME}")
  local PIP_OPTS="${2:-}"
  if [[ -n "${PIP_OPTS}" ]]; then
    PIP_PARAMS+=("${PIP_OPTS}")
  fi

  local PIP_VERS=""
  PIP_VERS=$(pip3 -V | awk '{print $2}')
  if [[ "$(version "${PIP_VERS}")" -ge "$(version "23")" ]]; then
    PIP_PARAMS+=(--break-system-packages)
  fi
  pip3 install "${PIP_PARAMS[@]}"
}

# print_file_info a b c d e
# a = file name
# b = description of file
# c = file url
# d = path on system
# e = if given: check this path or application is on the system instead of d

print_file_info() {
  local CONTENT_LENGTH=""
  local FILE_SIZE=0
  echo -e "\\n""${ORANGE}""${BOLD}""${1:-}""${NC}"
  if [[ -n "${2:-}" ]]; then
    echo -e "Description: ""${2:-}"
  fi
  # Size is informational. Some release hosts do not implement HEAD.
  CONTENT_LENGTH=$(curl --disable --proto '=https' --proto-redir '=https' --fail --silent --location --head -- "${3:-}" |
    awk 'tolower($1) == "content-length:" { sub(/\r$/, "", $2); size = $2 } END { print size }' || true)
  if [[ "${CONTENT_LENGTH}" =~ ^[0-9]{1,18}$ ]]; then
    FILE_SIZE=$((10#${CONTENT_LENGTH}))
  fi

  if ((FILE_SIZE > 1048576)); then
    echo -e "Download-Size: ""$((FILE_SIZE / 1048576))"" MB"
  elif ((FILE_SIZE > 1024)); then
    echo -e "Download-Size: ""$((FILE_SIZE / 1024))"" KB"
  else
    echo -e "Download-Size: ""${FILE_SIZE}"" B"
  fi

  if ! [[ -f "${4:-}" ]]; then
    if [[ -n "${5+x}" ]]; then
      if [[ -f "${5:-}" ]] || (command -v "${5:-}" >/dev/null) || (dpkg -s "${5:-}" 2>/dev/null | grep -q "Status: install ok installed"); then
        echo -e "${GREEN}""${1:-}"" is already installed - no further action performed.""${NC}"
      else
        echo -e "${ORANGE}""${1:-}"" will be downloaded.""${NC}"
        DOWNLOAD_FILE_LIST+=("${1:-}")
      fi
    else
      echo -e "${ORANGE}""${1:-}"" will be downloaded.""${NC}"
      DOWNLOAD_FILE_LIST+=("${1:-}")
    fi
  else
    echo -e "${ORANGE}""${1:-}"" has already been downloaded.""${NC}"
  fi
}

download_matches_digest() {
  local lACTUAL=""
  [[ -s "${1}" ]] || return 1
  [[ -n "${2}" ]] || return 0
  lACTUAL=$(sha256sum <"${1}") || return 1
  [[ "${lACTUAL%% *}" == "${2}" ]]
}

# download_file a b c [d]
# a = file name
# b = file url
# c = path on system
# d = optional SHA-256 digest for new and cached files
# WARNING: you need to do a print_file_info first!

download_file() {
  local lTEMP_FILE
  if [[ -n "${4:-}" && -f "${3}" ]]; then
    if ! download_matches_digest "${3}" "${4}"; then
      echo "Cached download failed SHA-256 verification: ${3}" >&2
      exit 1
    fi
  fi
  for D_FILE in "${DOWNLOAD_FILE_LIST[@]}"; do
    if [[ "${D_FILE}" == "${1:-}" ]]; then
      echo -e "\\n""${ORANGE}""${BOLD}""Downloading ""${1:-}""${NC}"
      if ! [[ -f "${3:-}" ]]; then
        # Publish only complete downloads. Callers may run without errexit.
        lTEMP_FILE=$(mktemp -- "${3}.part.XXXXXXXX") || exit 1
        if ! curl --disable --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 --output "${lTEMP_FILE}" -- "${2}" ||
          ! download_matches_digest "${lTEMP_FILE}" "${4:-}" ||
          ! chmod 755 "${lTEMP_FILE}" || ! mv -fT -- "${lTEMP_FILE}" "${3}"; then
          rm -f -- "${lTEMP_FILE}"
          echo "Failed to download ${1}" >&2
          exit 1
        fi
      else
        echo -e "${GREEN}""${1}"" is already downloaded - no further action performed.""${NC}"
      fi
    fi
  done
  if [[ -f "${3:-}" ]] && ! [[ -x "${3:-}" ]]; then
    chmod +x "${3:-}"
  fi
}

# Source: https://stackoverflow.com/questions/4023830/how-to-compare-two-strings-in-dot-separated-version-format-in-bash
version() { echo "$@" | awk -F. '{ printf("%d%03d%03d%03d\n", $1,$2,$3,$4); }'; }

create_pipenv() {
  local PENV="${1}"
  echo -e "\\n""${ORANGE}""${BOLD}""Creating Python Environment - ${PENV}""${NC}"
  python3 -m venv "${PENV}"
}

activate_pipenv() {
  local PENV="${1}"
  echo -e "\\n""${ORANGE}""${BOLD}""Activating Python Environment - ${PENV}""${NC}"
  # shellcheck source=/dev/null
  source "${PENV}"/bin/activate
}
