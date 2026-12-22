#!/usr/bin/env bats

# EMBA - EMBEDDED LINUX ANALYZER
# Copyright 2026 Siemens Energy AG
# EMBA is licensed under GPLv3
# SPDX-License-Identifier: GPL-3.0-only

load ../setup.bash

setup() {
  setup_emba_test_env
  # shellcheck source=installer/helpers.sh
  source "${INVOCATION_PATH}/installer/helpers.sh"
  # shellcheck source=helpers/helpers_emba_internet_access.sh
  source "${HELP_DIR}/helpers_emba_internet_access.sh"
  DOWNLOAD_FILE_LIST=("tool")
}

teardown() {
  teardown_emba_test_env
}

mock_download() {
  curl() {
    while [[ "$#" -gt 0 && "${1}" != --output ]]; do shift; done
    [[ "$#" -ge 2 ]] || return 1
    echo "complete" >"${2}"
    return "${lTRANSFER_STATUS:-0}"
  }
}

@test "installer rejects plaintext URLs without publishing a file" {
  LC_ALL=C run download_file tool http://127.0.0.1:1/tool "${TMP_DIR}/tool"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"curl: (1)"* ]]
  [ ! -e "${TMP_DIR}/tool" ]
  run compgen -G "${TMP_DIR}/tool.part.*"
  [ "${status}" -eq 1 ]
}

@test "installer cleans up partial transfers before a retry" {
  local lTRANSFER_STATUS=18
  mock_download
  run download_file tool https://example.invalid/tool "${TMP_DIR}/tool"
  [ "${status}" -ne 0 ]
  [ ! -e "${TMP_DIR}/tool" ]
  run compgen -G "${TMP_DIR}/tool.part.*"
  [ "${status}" -eq 1 ]
  lTRANSFER_STATUS=0
  download_file tool https://example.invalid/tool "${TMP_DIR}/tool"
  [ -x "${TMP_DIR}/tool" ]
  [ "$(cat "${TMP_DIR}/tool")" = complete ]
}

@test "installer validates pinned digests for new downloads and cached files" {
  local lDIGEST
  lDIGEST=$(printf 'expected' | sha256sum)
  lDIGEST="${lDIGEST%% *}"
  mock_download
  run download_file tool https://example.invalid/tool "${TMP_DIR}/tool" "${lDIGEST}"
  [ "${status}" -ne 0 ]
  [ ! -e "${TMP_DIR}/tool" ]
  DOWNLOAD_FILE_LIST=()
  printf 'unexpected' >"${TMP_DIR}/tool"
  run download_file tool https://example.invalid/tool "${TMP_DIR}/tool" "${lDIGEST}"
  [ "${status}" -ne 0 ]
  printf 'expected' >"${TMP_DIR}/tool"
  download_file tool https://example.invalid/tool "${TMP_DIR}/tool" "${lDIGEST}"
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
