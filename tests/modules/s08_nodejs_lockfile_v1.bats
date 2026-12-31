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

# shellcheck disable=SC1091

load ../setup.bash

setup() {
  setup_emba_test_env
  source "${HELP_DIR}/helpers_emba_print.sh"
  source "${HELP_DIR}/helpers_emba_helpers.sh"
  source "${HELP_DIR}/helpers_emba_path.sh"
  source "${HELP_DIR}/helpers_emba_sbom_helpers.sh"
  source "${MOD_DIR}/S08_main_package_sbom.sh"
  source "${MOD_DIR}/S09_firmware_base_version_check.sh"
  source "${MOD_DIR}/S08_main_package_sbom_modules/S08_submodule_nodejs_pcklockparser.sh"
  export SBOM_LOG_PATH="${LOG_DIR}/sbom"
  export LOG_PATH_MODULE="${LOG_DIR}/s08"
  export LOG_FILE_NAME="s08_main_package_sbom.txt"
  export S08_DUPLICATES_LOG="${LOG_PATH_MODULE}/SBOM_duplicates.log"
  export P99_CSV_LOG="${CSV_DIR}/p99_prepare_analyzer.csv"
  export CPE_VERSION="2.3"
  export MAX_MOD_THREADS=2
  mkdir -p "${LOG_PATH_MODULE}"
}

teardown() {
  teardown_emba_test_env
}

@test "npm lock parser finds the nested packages of a lock file with lockfileVersion 1" {
  command -v jo >/dev/null || skip "jo is not installed"
  cat >"${LOG_DIR}/package-lock.json" <<'EOT'
{
  "name": "webui", "version": "1.0.0", "lockfileVersion": 1, "requires": true,
  "dependencies": {
    "ms": { "version": "2.1.1" },
    "send": {
      "version": "0.17.1", "requires": { "debug": "2.6.9", "ms": "2.1.1" },
      "dependencies": {
        "debug": { "version": "2.6.9", "requires": { "ms": "2.0.0" }, "dependencies": { "ms": { "version": "2.0.0" } } }
      }
    },
    "patched": { "version": "git+ssh://git@example.com/acme/patched.git#0123abc" }
  }
}
EOT
  echo "P99;${LOG_DIR}/package-lock.json;NA;" >"${P99_CSV_LOG}"
  S08_submodule_node_js_package_lock_parser ""
  [ "$(jq -r '.name + "@" + .version' "${SBOM_LOG_PATH}"/node_js_lock_*.json | sort | paste -sd ' ')" = "debug@2.6.9 ms@2.0.0 ms@2.1.1 patched@ send@0.17.1 webui@1.0.0" ]
  # the dependencies come from requires
  jq -e 'select(.name == "send") | [.properties[] | select(.name | endswith(":dependency")).value] == ["'"'debug(2.6.9)'"'", "'"'ms(2.1.1)'"'"]' "${SBOM_LOG_PATH}"/node_js_lock_send_*.json
}
