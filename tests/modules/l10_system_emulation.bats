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
#

# shellcheck disable=SC1091

load ../setup.bash

print_output() { echo "${1}"; }
print_error() { echo "${1}"; }
# handle_fs_mounts finally starts inferService.sh in a chroot
timeout() { :; }

setup() {
  setup_emba_test_env
  # shellcheck source=helpers/helpers_emba_html_generator.sh
  source "${HELP_DIR}/helpers_emba_html_generator.sh"
  # shellcheck source=modules/L10_system_emulation.sh
  source "${MOD_DIR}/L10_system_emulation.sh"

  MNT_POINT="${LOG_DIR}/mnt"
  R_PATH="${LOG_DIR}/firmware/root"
  MODULE_SUB_PATH="${MOD_DIR}/L10_system_emulation"
  INIT_FILE="/etc/init.d/rcS"
  MARKER="${LOG_DIR}/marker"
  mkdir -p "${MNT_POINT}/etc/init.d" "${R_PATH}"
}

teardown() {
  teardown_emba_test_env
}

@test "handle_fs_mounts comments the mount line out and keeps everything else" {
  local lMOUNT="mount -t jffs2 /dev/mtdblock5 /usr/local"
  printf '%s\n' "#!/bin/sh" "mount -t proc proc /proc" "${lMOUNT}" "  ${lMOUNT}" "/sbin/start" >"${MNT_POINT}${INIT_FILE}"

  run handle_fs_mounts "${INIT_FILE}" "${lMOUNT}"
  [ "${status}" -eq 0 ]
  diff "${MNT_POINT}${INIT_FILE}" <(printf '%s\n' "#!/bin/sh" "mount -t proc proc /proc" "#${lMOUNT}" "  #${lMOUNT}" "/sbin/start")
}

@test "handle_fs_mounts does not execute a mount line from the firmware" {
  local lPAYLOAD=""
  local -a lPAYLOADS=(
    "mount -t x mtd /y|touch ${MARKER} #|e;:"
    "mount -t x mtd /y|touch ${MARKER}|e;:"
    "mount -t x mtd /y@touch ${MARKER} #@e;:"
    "mount -t x mtd /y@touch ${MARKER}@e;:"
    "mount -t x mtd /y\\@touch ${MARKER}\\@e;:"
  )

  for lPAYLOAD in "${lPAYLOADS[@]}"; do
    # indented, as in the second example of #2286
    printf '  %s\n' "${lPAYLOAD}" >"${MNT_POINT}${INIT_FILE}"
    run handle_fs_mounts "${INIT_FILE}" "${lPAYLOAD}"
    [ "${status}" -eq 0 ]
    [ ! -e "${MARKER}" ]
    [ "$(<"${MNT_POINT}${INIT_FILE}")" == "  #${lPAYLOAD}" ]
  done
}

@test "handle_fs_mounts takes special characters in a mount line literally" {
  local lMOUNT='mount -t jffs2 -o a&b,c\1,[d],e*,f.g,^h$ /dev/mtdblock5 /usr/{x,y}(z)+?'
  printf '%s\n' "${lMOUNT}" "mount -t jffs2 -o a&b,c1,d,e,fXg,h /dev/mtdblock5 /usr/x" >"${MNT_POINT}${INIT_FILE}"

  run handle_fs_mounts "${INIT_FILE}" "${lMOUNT}"
  [ "${status}" -eq 0 ]
  diff "${MNT_POINT}${INIT_FILE}" <(printf '%s\n' "#${lMOUNT}" "mount -t jffs2 -o a&b,c1,d,e,fXg,h /dev/mtdblock5 /usr/x")
}
