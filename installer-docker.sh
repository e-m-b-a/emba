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
# Author(s): Michael Messner, Pascal Eckmann
# Contributor(s): Stefan Haboeck, Nikolas Papaioannou

# Description:  Installs all dependencies needed inside the EMBA docker image.
#               This installer is only used while building the EMBA docker image - see Dockerfile.
#               For the host installation use installer.sh

# if the installer fails you can try to change it to 0
STRICT_MODE=1

export DEBIAN_FRONTEND=noninteractive
export INSTALL_APP_LIST=()
export DOWNLOAD_FILE_LIST=()
export INSTALLER_DIR="./installer"

if [[ "${STRICT_MODE}" -eq 1 ]]; then
  export DEBUG_SCRIPT=0
  if [[ -f "./helpers/helpers_emba_load_strict_settings.sh" ]]; then
    # shellcheck source=/dev/null
    source ./helpers/helpers_emba_load_strict_settings.sh
  elif [[ -f "/installer/helpers_emba_load_strict_settings.sh" ]]; then
    # in docker this is in /emba/...
    # shellcheck source=/dev/null
    source /installer/helpers_emba_load_strict_settings.sh
  else
    echo "Warning - strict mode module not found"
  fi
  load_strict_mode_settings
  trap 'wickStrictModeFail $? | tee -a /tmp/emba_installer.log' ERR # The ERR trap is triggered when a script catches an error
fi

# we are building the EMBA docker image
export IN_DOCKER=1
export GH_ACTION=0
export SSL_REPOS=0
# the EMBA docker image is based on Kali Linux
export OTHER_OS=0
export UBUNTU_OS=0
export RHEL_OS=0
export WSL=0

if [[ -f /installer/gh_action ]]; then
  export GH_ACTION=1
fi

## Color definition
export RED="\033[0;31m"
export GREEN="\033[0;32m"
export ORANGE="\033[0;33m"
export MAGENTA="\033[0;35m"
export CYAN="\033[0;36m"
export BLUE="\033[0;34m"
export NC="\033[0m" # no color

## Attribute definition
export BOLD="\033[1m"

echo -e "\\n""${ORANGE}""${BOLD}""EMBA - Embedded Linux Analyzer docker image installer""${NC}"
echo -e "${BOLD}""=================================================================""${NC}"

# import all the installation modules
mapfile -t INSTALLERS < <(find "${INSTALLER_DIR}" -iname "*.sh" 2>/dev/null)
INSTALLER_COUNT=0
for INSTALLER_FILE in "${INSTALLERS[@]}"; do
  # https://github.com/koalaman/shellcheck/wiki/SC1090
  # shellcheck source=/dev/null
  source "${INSTALLER_FILE}"
  ((INSTALLER_COUNT += 1))
done

echo ""
echo -e "==> ""${GREEN}""Imported ""${INSTALLER_COUNT}"" installer module files""${NC}"
echo ""

while getopts hs OPT; do
  case ${OPT} in
  h)
    print_help_docker
    exit 0
    ;;
  s)
    export SSL_REPOS=1
    echo -e "${GREEN}${BOLD}HTTPS repos are used for installation${NC}"
    ;;
  *)
    echo -e "${RED}${BOLD}Invalid option: ${OPT}${NC}"
    print_help_docker
    exit 1
    ;;
  esac
done

# Hard workaround to disable the usage of ssl repos for github actions:
if [[ "${GH_ACTION}" -eq 1 ]]; then
  export SSL_REPOS=0
fi

if ! [[ "${EUID}" -eq 0 ]]; then
  echo -e "\\n""${RED}""Run EMBA docker image installation script with root permissions!""${NC}\\n"
  exit 1
fi

HOME_PATH=$(pwd)

if ! [[ -d "external" ]]; then
  echo -e "\\n""${ORANGE}""Created external directory: ./external""${NC}"
  mkdir external
fi

echo -e "\\n""${ORANGE}""Update package lists.""${NC}"
if [[ "${SSL_REPOS}" -eq 1 ]]; then
  apt-get -y update
  apt-get -y install apt-transport-https ca-certificates
  if [[ -f /etc/apt/sources.list ]]; then
    sed -i 's/deb http:\/\//deb https:\/\//g' /etc/apt/sources.list
    sed -i 's/deb-src http:\/\//deb-src https:\/\//g' /etc/apt/sources.list
  fi
  if [[ -f /etc/apt/sources.list.d/kali.sources ]]; then
    sed -i 's/http:\/\//https:\/\//g' /etc/apt/sources.list.d/kali.sources
  fi
fi
apt-get -y update

# setup the python virtual environment in external directory
# external is also setup in the docker image
apt-get -y install python3-venv
create_pipenv "./external/emba_venv"
activate_pipenv "./external/emba_venv"

# basic applications which are needed in the docker image and on the host
I01_default_apps_host

INSTALL_APP_LIST=()

# all the tools which are only needed inside the EMBA docker image
I01_default_apps

I13_disasm

IP00_extractors

IP35_uefi_extraction

IP61_unblob

IP99_binwalk_default

I02_UEFI_fwhunt

I17_apk_check

I20_sourcecode_check

I24_25_kernel_tools

I108_stacs_password_search

I110_yara_check

I199_default_tools_github

I120_cwe_checker

IL10_system_emulator

IL15_emulated_checks_init

IL16_legacy_ssl_curl

IF17_cve_bin_tool

IF50_aggregator_common

deactivate destructive

cd "${HOME_PATH}" || exit 1

echo -e "${GREEN}""EMBA docker image installation finished ""${NC}"
