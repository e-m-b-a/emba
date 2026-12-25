#!/usr/bin/env bats

# EMBA - EMBEDDED LINUX ANALYZER
# Copyright 2026 Siemens Energy AG
# EMBA is licensed under GPLv3
# SPDX-License-Identifier: GPL-3.0-only

load ../setup.bash

setup() {
  setup_emba_test_env
  # shellcheck source=helpers/helpers_emba_internet_access.sh
  source "${HELP_DIR}/helpers_emba_internet_access.sh"
}

teardown() {
  teardown_emba_test_env
}

@test "kernel downloader reports missing gpgv before staging a download" {
  PATH="${TMP_DIR}" run prepare_kernel_archive "${TMP_DIR}/linux-6.1.tar.gz" https://example.invalid
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Install gpgv"* ]]
}

@test "kernel verification ignores plaintext emitted before signature failure" {
  gpgv() {
    printf '%064d  linux-6.1.tar.gz\n' 0
    return 1
  }
  local lRESULT
  if lRESULT=$(kernel_archive_digest sums linux-6.1.tar.gz); then
    return 1
  fi
  [ -z "${lRESULT}" ]
}

@test "kernel cache requires the exact signed filename and matching archive" {
  local lARCHIVE="${TMP_DIR}/linux-6.1.tar.gz"
  echo "archive" >"${lARCHIVE}"
  sha256sum "${lARCHIVE}" | sed 's@  .*/@  @' >"${lARCHIVE}.sha256sums.asc"
  gpgv() { cat "${!#}"; }
  wget() { return 1; }
  prepare_kernel_archive "${lARCHIVE}" https://example.invalid
  run kernel_archive_digest "${lARCHIVE}.sha256sums.asc" linux-6.10.tar.gz
  [ "${status}" -ne 0 ]
  echo "corrupt" >"${lARCHIVE}"
  run prepare_kernel_archive "${lARCHIVE}" https://example.invalid
  [ "${status}" -ne 0 ]
  run compgen -G "${lARCHIVE}.part.*"
  [ "${status}" -eq 1 ]
}
