#!/usr/bin/env bats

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

load ../setup.bash

setup() {
  setup_emba_test_env
  # shellcheck source=modules/S14_weak_func_radare_check.sh
  source "${MOD_DIR}/S14_weak_func_radare_check.sh"
}

teardown() {
  teardown_emba_test_env
}

# bats ignores a failing "! cmd" unless it is the last command of a test
refute_match() {
  if grep -E -q "${1}" <<<"${2}"; then
    echo "unexpected match: ${2}"
    return 1
  fi
}

# Regression for #1319: identifiers that only contain a weak function name
# (boost::filesystem, boost::system::error_code) were counted as calls to it.
# The disasm lines below are taken from radare2 'pI $s' / 'pI $ss' output.

@test "S14 call regex matches imports, relocs and fortified variants" {
  local lLINE=""

  [[ -n "$(radare_call_regex "bl" "system")" ]]
  for lLINE in "bl sym.imp.system" "blx rsym.system" "bl reloc.system" "bl sym.system"; do
    grep -E -q "$(radare_call_regex "bl" "system")" <<<"${lLINE}"
  done
  grep -E -q "$(radare_call_regex "call" "system")" <<<"call qword [reloc.system]"
  grep -E -q "$(radare_call_regex "bl" "strcpy")" <<<"blx sym.imp.__strcpy_chk"
  grep -E -q "$(radare_call_regex "call" "sprintf")" <<<"call sym.imp.__vsprintf_chk"
  grep -E -q "$(radare_call_regex "call" "mmap")" <<<"call sym.imp.mmap64"
  grep -E -q "$(radare_call_regex "l[wd] " "strcpy" "\\(gp\\)")" <<<"lw t9, -sym.imp.__strcpy_chk(gp)"
}

@test "S14 call regex ignores identifiers that only contain the name" {
  local lLINE=""

  for lLINE in \
    "blx rsym._ZNK5boost10filesystem4path19find_root_directoryEv" \
    "blx rsym._ZN5boost10filesystem6detail8absoluteERKNS0_4pathES4_PNS_6system10error_codeE" \
    "bl sym.boost::filesystem::detail::copy_boost::system::error_code_" \
    "bl sym.std::system_error::what" \
    "bl sym.imp.systemd_notify"; do
    refute_match "$(radare_call_regex "bl" "system")" "${lLINE}"
  done
  refute_match "$(radare_call_regex "bl" "printf")" "blx sym.imp.__vsnprintf_chk"
  refute_match "$(radare_call_regex "bl" "printf")" "bl sym.imp.fprintf"
  refute_match "$(radare_call_regex "bl" "strcpy")" "bl sym.imp.strcpy_s"
}

@test "S14 call regex still matches lines colored by radare_color_output" {
  local lFUNC_LOG="${LOG_DIR}/vul_func_system.txt"

  printf '%s\n' "blx sym.imp.system" "blx rsym._ZN5boost10filesystem6detail8dot_pathEv" >"${lFUNC_LOG}"
  radare_color_output "system" "${lFUNC_LOG}"

  [ "$(grep -E -c "$(radare_call_regex "bl" "system")" "${lFUNC_LOG}")" -eq 1 ]
}
