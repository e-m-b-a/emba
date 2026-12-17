#!/bin/bash -p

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
# SPDX-License-Identifier: GPL-3.0-only
#
# Author(s): Michael Messner, Pascal Eckmann
# Contributor(s): Mihai Macarie

# Description:  All functions for colorizing terminal output and handling logging

## Color definition
export RED="\033[0;31m"
export GREEN="\033[0;32m"
export ORANGE="\033[0;33m"
export BLUE="\033[0;34m"
export MAGENTA="\033[0;35m"
export CYAN="\033[0;36m"
export NC="\033[0m" # no color

export RED_="\x1b[31m"
export GREEN_="\x1b[32m"
export ORANGE_="\x1b[33m"
export BLUE_="\x1b[34m"
export MAGENTA_="\x1b[35m"
export CYAN_="\x1b[36m"
export NC_="\x1b[0m"

## Attribute definition
export BOLD="\033[1m"
export ITALIC="\033[3m"

export MODULE_NUMBER="--"
export SUB_MODULE_COUNT=0
export GREP_LOG_DELIMITER=";"
export GREP_LOG_LINEBREAK=" || "
export MESSAGE_TYPE=""
export OLD_MESSAGE_TYPE=""

welcome() {
  echo -e "\\n""${BOLD}""╔═══════════════════════════════════════════════════════════════╗""${NC}"
  echo -e "${BOLD}""║""${BLUE}""${BOLD}""${ITALIC}""                            E M B A                            ""${NC}""${BOLD}""║""${NC}"
  echo -e "${BOLD}""║                   EMBEDDED FIRMWARE ANALYZER                  ""${NC}""${BOLD}""║""${NC}"
  echo -e "${BOLD}""╚═══════════════════════════════════════════════════════════════╝""${NC}"
}

module_log_init() {
  export LOG_FILE_NAME="${1:-}"
  local lFILE_NAME=""
  # local lMODULE_NUMBER=""
  # lMODULE_NUMBER="$(echo "${LOG_FILE_NAME}" | cut -d "_" -f1 | cut -c2- )"
  lFILE_NAME="${LOG_FILE_NAME,,}"
  lFILE_NAME="${lFILE_NAME// /_}"
  LOG_FILE="${LOG_DIR}""/""${lFILE_NAME}"".txt"
  LOG_FILE_NAME="${lFILE_NAME}"".txt"

  if [[ -f "${LOG_FILE}" ]]; then
    print_output "[*] Found old module log file ${ORANGE}${LOG_FILE}${NC}... creating a backup" "no_log"
    export OLD_LOG_FILE=""
    OLD_LOG_FILE="${LOG_FILE}".bak."${RANDOM}"
    mv "${LOG_FILE}" "${OLD_LOG_FILE}" || true
  fi

  module_start_log "${lFILE_NAME^}"

  if [[ "${DISABLE_NOTIFICATIONS}" -eq 0 ]]; then
    write_notification "Module ${lFILE_NAME} started"
  fi
}

# $1: module title
# $2: (optional) log file to log -> this is typically used in combination with write_log to write
#                logs to another log file
#                no_log is also valid to just print to cli
module_title() {
  local lMODULE_TITLE="${1:-}"
  local lLOG_FILE_TO_LOG="${2:-}"

  if [[ "${lLOG_FILE_TO_LOG:-}" != "no_log" ]] && ! [[ -f "${lLOG_FILE_TO_LOG}" ]]; then
    lLOG_FILE_TO_LOG="${LOG_FILE}"
  fi

  local lMODULE_TITLE_FORMAT="[""${BLUE}""+""${NC}""] ""${CYAN}""${BOLD}""${lMODULE_TITLE}""${NC}""\\n""${BOLD}""=================================================================""${NC}"
  echo -e "\\n\\n""${lMODULE_TITLE_FORMAT}" || true

  if [[ "${lLOG_FILE_TO_LOG:-}" != "no_log" ]]; then
    echo -e "$(format_log "${lMODULE_TITLE_FORMAT}")" | tee -a "${lLOG_FILE_TO_LOG}" >/dev/null || true
  fi

  SUB_MODULE_COUNT=0
}

# $1: sub module title
# $2: (optional) log file to log -> this is typically used in combination with write_log to write another log file
sub_module_title() {
  local lSUB_MODULE_TITLE="${1:-}"
  local lLOG_FILE_TO_LOG="${2:-}"
  # if $2 is not set, we are going to log to the original LOG_FILE
  if [[ -z "${lLOG_FILE_TO_LOG:-}" ]]; then
    lLOG_FILE_TO_LOG="${LOG_FILE}"
  fi

  local lSUB_MODULE_TITLE_FORMAT=""

  lSUB_MODULE_TITLE_FORMAT="\\n\\n""${BLUE}""==>""${NC}"" ""${CYAN}""${lSUB_MODULE_TITLE}""${NC}""\\n-----------------------------------------------------------------"
  echo -e "${lSUB_MODULE_TITLE_FORMAT}" || true
  if [[ "${lLOG_FILE_TO_LOG:-}" != "no_log" ]]; then
    echo -e "$(format_log "${lSUB_MODULE_TITLE_FORMAT}")" | tee -a "${lLOG_FILE_TO_LOG}" >/dev/null || true
  fi
}

print_error() {
  local lOUTPUT="${1:-\n}"
  # local lLOG_SETTING="${2:-}"

  local lTYPE_CHECK=""
  lTYPE_CHECK="${lOUTPUT:0:3}" # chars 1-3

  if [[ ! -f "${ERROR_LOG}" ]]; then
    touch "${ERROR_LOG}"
  fi

  if ! [[ "${lTYPE_CHECK}" == "[E]" || "${lTYPE_CHECK}" == "[-]" ]]; then
    print_output "[*] Warning: Wrong error output declaration: ${lOUTPUT}" "${ERROR_LOG}"
  fi
  local lCOLOR_OUTPUT_STRING=""
  lCOLOR_OUTPUT_STRING="$(color_output "${lOUTPUT}")"
  safe_echo "$(format_log "${lCOLOR_OUTPUT_STRING}")" "${ERROR_LOG}"
}

# print_debug is print_output but only if DEBUG is set to 1
# in the module header
print_debug() {
  [[ "${DEBUG:-0}" != 1 ]] && return
  print_output "${1}" "${2:-}" "${3:-}" "${4:-}"
}

# usage:
# print_output "asdf" -> logs to screen and to default LOG_FILE
# print_output "asdf" "main" -> logs to screen and to main log
# print_output "asdf" "no_log" -> just logs to screen
# print_output "asdf" "other_log_file" -> logs to screen and to other log file
# print_output "asdf" "" "link" -> logs to LOG_FILE and includes a link (REF)
# print_output "asdf" "other_log_file" "" 0 -> does not log to default LOG_FILE. Logs to screen and to other_log_file
print_output() {
  local lOUTPUT="${1:-}"
  local lLOG_SETTING="${2:-}"
  if [[ -n "${lLOG_SETTING}" && -d "$(dirname "${lLOG_SETTING}")" && "${LOG_FILE:-}" != "${lLOG_SETTING:-}" ]]; then
    local lLOG_FILE_MOD="${2:-}"
  fi
  # add a link as third argument to add a link marker for web report
  local lREF_LINK="${3:-}"
  # log into default log LOG_FILE
  local lDEF_LOG="${4:-1}"
  local lTYPE_CHECK=""
  lTYPE_CHECK="${lOUTPUT:0:3}" # chars 1-3

  if [[ "${lTYPE_CHECK}" == "[-]" || "${lTYPE_CHECK}" == "[*]" || "${lTYPE_CHECK}" == "[!]" || "${lTYPE_CHECK}" == "[+]" ]]; then
    local lCOLOR_OUTPUT_STRING=""
    lCOLOR_OUTPUT_STRING="$(color_output "${lOUTPUT}")"
    # ensure our color_output does not break our REF linking
    lCOLOR_OUTPUT_STRING="${lCOLOR_OUTPUT_STRING//$'\r'/}"
    if [[ "${lCOLOR_OUTPUT_STRING}" == *$'\n'"${NC}" ]]; then
      lCOLOR_OUTPUT_STRING="${lCOLOR_OUTPUT_STRING%$'\n'"${NC}"}${NC}"
    fi
    safe_echo "${lCOLOR_OUTPUT_STRING}"
    if [[ "${lLOG_SETTING}" == "main" ]]; then
      if [[ -z "${lREF_LINK:-}" ]]; then
        safe_echo "$(format_log "${lCOLOR_OUTPUT_STRING}")" "${MAIN_LOG}"
      else
        safe_echo "$(format_log "${lCOLOR_OUTPUT_STRING}")\\r\\n$(format_log "[REF] ${lREF_LINK}" 1)" "${MAIN_LOG}"
      fi
    elif [[ "${lLOG_SETTING}" != "no_log" ]]; then
      if [[ -z "${lREF_LINK:-}" ]]; then
        if [[ "${lDEF_LOG}" -eq 1 ]]; then
          safe_echo "$(format_log "${lCOLOR_OUTPUT_STRING}")" "${LOG_FILE}"
        fi
        if [[ -n "${lLOG_FILE_MOD:-}" ]]; then
          safe_echo "$(format_log "${lCOLOR_OUTPUT_STRING}")" "${lLOG_FILE_MOD}"
        fi
      else
        if [[ "${lDEF_LOG}" -eq 1 ]]; then
          safe_echo "$(format_log "${lCOLOR_OUTPUT_STRING}")\\r\\n$(format_log "[REF] ${lREF_LINK}" 1)" "${LOG_FILE}"
        fi
        if [[ -n "${lLOG_FILE_MOD:-}" ]]; then
          safe_echo "$(format_log "${lCOLOR_OUTPUT_STRING}")\\r\\n$(format_log "[REF] ${lREF_LINK}" 1)" "${lLOG_FILE_MOD}"
        fi
      fi
    fi
  else
    if [[ "${lDEF_LOG}" -eq 1 ]]; then
      safe_echo "${lOUTPUT}"
    fi
    if [[ "${lLOG_SETTING}" == "main" ]]; then
      safe_echo "$(format_log "${lOUTPUT}")" "${MAIN_LOG}"
    elif [[ "${lLOG_SETTING}" != "no_log" ]]; then
      if [[ -z "${lREF_LINK}" ]]; then
        if [[ "${lDEF_LOG}" -eq 1 ]]; then
          safe_echo "$(format_log "${lOUTPUT}")" "${LOG_FILE:-}"
        fi
        if [[ -n "${lLOG_FILE_MOD:-}" ]]; then
          safe_echo "$(format_log "${lOUTPUT}")" "${lLOG_FILE_MOD}"
        fi
      else
        if [[ "${lDEF_LOG}" -eq 1 ]]; then
          safe_echo "$(format_log "${lOUTPUT}")\\r\\n$(format_log "[REF] ${lREF_LINK}" 1)" "${LOG_FILE}"
        fi
        if [[ -n "${lLOG_FILE_MOD:-}" ]]; then
          safe_echo "$(format_log "${lOUTPUT}")\\r\\n$(format_log "[REF] ${lREF_LINK}" 1)" "${lLOG_FILE_MOD}"
        fi
      fi
    fi
  fi
}

# echo unknown data in a consistent way:
safe_echo() {
  local lSTRING_TO_ECHO="${1:-}"

  # %b  ARGUMENT  as a string with '\' escapes interpreted, except that octal escapes are of the form \0 or
  if [[ -v 2 ]]; then
    local lLOG_TO_FILE="${2:-}"
    printf -- "%b" "${lSTRING_TO_ECHO}\r\n" | tee -a "${lLOG_TO_FILE}" >/dev/null || true
  else
    printf -- "%b" "${lSTRING_TO_ECHO}\r\n" || true
  fi
}

# This should be used for using untrusted data as input for other commands:
escape_echo() {
  local lSTRING_TO_ECHO="${1:-}"

  # %q  ARGUMENT is printed in a format that can be reused as shell input, escaping non-printable characters with the proposed POSIX $'' syntax.
  if [[ -v 2 ]]; then
    local lLOG_TO_FILE="${2:-}"
    printf "%q\n" "${lSTRING_TO_ECHO}" | tee -a "${lLOG_TO_FILE}" >/dev/null || true
  else
    printf "%q\n" "${lSTRING_TO_ECHO}" || true
  fi
}

check_int() {
  local lINT_TO_CHECK="${1:-}"
  [[ -z "${lINT_TO_CHECK}" ]] && return
  if [[ -n "${lINT_TO_CHECK//[0-9]/}" ]]; then
    print_output "[-] Invalid input detected - integers only" "no_log"
    exit 1
  fi
}

check_alnum() {
  local lINPUT_TO_CHECK="${1:-}"
  [[ -z "${lINPUT_TO_CHECK}" ]] && return
  if ! [[ "${lINPUT_TO_CHECK}" =~ ^[[:alnum:]]+$ ]]; then
    print_output "[-] Invalid input detected - alphanumerical only" "no_log"
    exit 1
  fi
}

check_vendor() {
  local lINPUT_TO_CHECK="${1:-}"
  [[ -z "${lINPUT_TO_CHECK}" ]] && return
  if ! [[ "${lINPUT_TO_CHECK}" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    print_output "[-] Invalid input detected - alphanumerical only" "no_log"
    exit 1
  fi
}

check_notes() {
  local lINPUT_TO_CHECK="${1:-}"
  [[ -z "${lINPUT_TO_CHECK}" ]] && return
  if ! [[ "${lINPUT_TO_CHECK}" =~ ^[[:alnum:][:blank:][:punct:]]+$ ]]; then
    print_output "[-] Invalid input detected - alphanumerical only allowed in notes" "no_log"
    exit 1
  fi
}

check_path_input() {
  local lINPUT_TO_CHECK="${1:-}"
  [[ -z "${lINPUT_TO_CHECK}" ]] && return
  if ! [[ "${lINPUT_TO_CHECK}" =~ ^[a-zA-Z0-9./_~'-']+$ ]]; then
    print_output "[-] Invalid input detected - paths aka ~/abc/def123/ASDF only" "no_log"
    exit 1
  fi
}

check_version() {
  local lINPUT_TO_CHECK="${1:-}"
  [[ -z "${lINPUT_TO_CHECK}" ]] && return
  if ! [[ "${lINPUT_TO_CHECK}" =~ ^[a-zA-Z0-9./_:\+'-']+$ ]]; then
    print_output "[-] Invalid input detected - versions aka 1.2.3-a:b only" "no_log"
    exit 1
  fi
}

print_ln() {
  local lLOG_SETTING="${1:-}"
  print_output "" "${lLOG_SETTING}"
}

print_dot() {
  [[ "${DISABLE_DOTS:-0}" -eq 1 ]] && return
  echo -n "." 2>/dev/null || true
}

write_log() {
  local lTEXT_ARR=()
  readarray lTEXT_ARR <<<"${1}"
  local lLOG_FILE_ALT="${2:-}"
  if [[ "${lLOG_FILE_ALT}" == "" ]]; then
    local lW_LOG_FILE="${LOG_FILE}"
  else
    local lW_LOG_FILE="${lLOG_FILE_ALT}"
  fi
  local lENTRY=""

  for lENTRY in "${lTEXT_ARR[@]}"; do
    local lTYPE_CHECK=""
    lTYPE_CHECK="${lENTRY:0:3}" # chars 1-3
    if [[ ("${lTYPE_CHECK}" == "[-]" || "${lTYPE_CHECK}" == "[*]" || "${lTYPE_CHECK}" == "[!]" || "${lTYPE_CHECK}" == "[+]") && ("${lENTRY}" != "[*] Statistic"*) ]]; then
      local lCOLOR_OUTPUT_STRING=""
      lCOLOR_OUTPUT_STRING="$(color_output "${lENTRY}")"
      echo -e "$(format_log "${lCOLOR_OUTPUT_STRING}")" | tee -a "${lW_LOG_FILE}" >/dev/null || true
    else
      echo -e "$(format_log "${lENTRY}")" | tee -a "${lW_LOG_FILE}" >/dev/null || true
    fi
  done
}

# for generating csv log file in LOG_DIR/csv_logs/<module_name>.csv
write_csv_log() {
  local lCSV_ITEMS=("$@")
  if ! [[ -d "${CSV_DIR}" ]]; then
    print_output "[-] WARNING: CSV directory ${ORANGE}${CSV_DIR}${NC} not found"
    return
  fi
  local lCSV_LOG="${LOG_FILE_NAME/\.txt/\.csv}"
  lCSV_LOG="${CSV_DIR}""/""${lCSV_LOG}"

  # shellcheck disable=SC2005
  echo "$(printf '%s;' "${lCSV_ITEMS[@]}" && printf '\n')" >>"${lCSV_LOG}" || true
}

# for generating csv log file in somewhere else
# $1: path with filename for csv log file
# $2: source module
# $@: array with csv items
write_csv_log_to_path() {
  local lCSV_LOG="${1:-}"
  local lSOURCE_MODULE="${2:-}"
  shift 2
  local lCSV_ITEMS=("$@")
  local lCSV_LINE=""
  local lUNSAFE_PATH_CHARS='[;[:cntrl:]"'\''`$|&<>()]'

  # All P99 producers must clean their extracted tree before enumerating files.
  # Reject a missed caller rather than corrupting the plain line-based CSV.
  if [[ "${lCSV_LOG}" == "${P99_CSV_LOG:-}" && "${lCSV_ITEMS[0]:-}" =~ ${lUNSAFE_PATH_CHARS} ]]; then
    print_output "[-] Unclean firmware path passed to P99: ${lCSV_ITEMS[0]}" "no_log"
    return 1
  fi

  printf -v lCSV_LINE '%s;%s;' "${lSOURCE_MODULE}" "${lCSV_ITEMS[@]}"
  printf '%s\n' "${lCSV_LINE}" >>"${lCSV_LOG}" || true
}

# Universal module log writer - one call for csv and/or json
# The input is one universal array with "key=value" entries, built like:
#   local lLOG_ARRAY_OUT=("EMBA module name=S12_binary_protection" "Binary path=${lBINARY}")
#   write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
# csv:  the values (text after the first "=") are written as one row to LOG_DIR/csv_logs/<module_name>.csv
#       entries without "=" are written as they are (e.g. an array with the csv header names)
# json: the key=value entries are written via write_json_module_log_entry -> LOG_DIR/json_logs/<module_name>.json
# $1: output format - csv, json or both
# $@: the entries of the universal array
write_module_log_entry() {
  local lLOG_FORMAT="${1:-both}"
  shift || true
  local lLOG_ITEMS_ARR=("$@")
  local lCSV_LOG="${LOG_FILE_NAME/\.txt/\.csv}"
  lCSV_LOG="${CSV_DIR}""/""${lCSV_LOG}"

  if [[ "${lLOG_FORMAT}" != "csv" && "${lLOG_FORMAT}" != "json" && "${lLOG_FORMAT}" != "both" ]]; then
    print_error "[-] WARNING: Unknown log format ${lLOG_FORMAT} - use csv, json or both"
    return
  fi
  if [[ "${#lLOG_ITEMS_ARR[@]}" -eq 0 ]]; then
    print_error "[-] WARNING: write_module_log_entry called without log entries"
    return
  fi

  if [[ "${lLOG_FORMAT}" != "json" ]]; then
    # "${arr[@]#*=}" strips the key from every entry #
    if ! [[ -s "${lCSV_LOG}" ]]; then
      # "${arr[@]%%=*}" keeps only the key of every entry
      write_csv_log "${lLOG_ITEMS_ARR[@]%%=*}"
    fi
    write_csv_log "${lLOG_ITEMS_ARR[@]#*=}"
  fi
  if [[ "${lLOG_FORMAT}" != "csv" ]]; then
    write_json_module_log_entry "${lLOG_ITEMS_ARR[@]}"
  fi
}

# Universal module log writer - one call for csv and/or json
# The input is one universal array with "key=value" entries, built like:
#   local lLOG_ARRAY_OUT=("EMBA module name=S12_binary_protection" "Binary path=${lBINARY}")
#   write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
# csv:  the values (text after the first "=") are written as one row to LOG_DIR/csv_logs/<module_name>.csv
#       entries without "=" are written as they are (e.g. an array with the csv header names)
# json: the key=value entries are written via write_json_module_log_entry -> LOG_DIR/json_logs/<module_name>.json
# $1: output format - csv, json or both
# $@: the entries of the universal array
write_module_log_entry() {
  local lLOG_FORMAT="${1:-both}"
  shift || true
  local lLOG_ITEMS_ARR=("$@")
  local lCSV_LOG="${LOG_FILE_NAME/\.txt/\.csv}"
  lCSV_LOG="${CSV_DIR}""/""${lCSV_LOG}"

  if [[ "${lLOG_FORMAT}" != "csv" && "${lLOG_FORMAT}" != "json" && "${lLOG_FORMAT}" != "both" ]]; then
    print_error "[-] WARNING: Unknown log format ${lLOG_FORMAT} - use csv, json or both"
    return
  fi
  if [[ "${#lLOG_ITEMS_ARR[@]}" -eq 0 ]]; then
    print_error "[-] WARNING: write_module_log_entry called without log entries"
    return
  fi

  if [[ "${lLOG_FORMAT}" != "json" ]]; then
    # "${arr[@]#*=}" strips the key from every entry #
    if ! [[ -s "${lCSV_LOG}" ]]; then
      # "${arr[@]%%=*}" keeps only the key of every entry
      write_csv_log "${lLOG_ITEMS_ARR[@]%%=*}"
    fi
    write_csv_log "${lLOG_ITEMS_ARR[@]#*=}"
  fi
  if [[ "${lLOG_FORMAT}" != "csv" ]]; then
    write_json_module_log_entry "${lLOG_ITEMS_ARR[@]}"
  fi
}

# Universal module log writer - one call for csv and/or json
# The input is one universal array with "key=value" entries, built like:
#   local lLOG_ARRAY_OUT=("EMBA module name=S12_binary_protection" "Binary path=${lBINARY}")
#   write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
# csv:  the values (text after the first "=") are written as one row to LOG_DIR/csv_logs/<module_name>.csv
#       entries without "=" are written as they are (e.g. an array with the csv header names)
# json: the key=value entries are written via write_json_module_log_entry -> LOG_DIR/json_logs/<module_name>.json
# $1: output format - csv, json or both
# $@: the entries of the universal array
write_module_log_entry() {
  local lLOG_FORMAT="${1:-both}"
  shift || true
  local lLOG_ITEMS_ARR=("$@")
  local lCSV_LOG="${LOG_FILE_NAME/\.txt/\.csv}"
  lCSV_LOG="${CSV_DIR}""/""${lCSV_LOG}"

  if [[ "${lLOG_FORMAT}" != "csv" && "${lLOG_FORMAT}" != "json" && "${lLOG_FORMAT}" != "both" ]]; then
    print_error "[-] WARNING: Unknown log format ${lLOG_FORMAT} - use csv, json or both"
    return
  fi
  if [[ "${#lLOG_ITEMS_ARR[@]}" -eq 0 ]]; then
    print_error "[-] WARNING: write_module_log_entry called without log entries"
    return
  fi

  if [[ "${lLOG_FORMAT}" != "json" ]]; then
    # "${arr[@]#*=}" strips the key from every entry #
    if ! [[ -s "${lCSV_LOG}" ]]; then
      # "${arr[@]%%=*}" keeps only the key of every entry
      write_csv_log "${lLOG_ITEMS_ARR[@]%%=*}"
    fi
    write_csv_log "${lLOG_ITEMS_ARR[@]#*=}"
  fi
  if [[ "${lLOG_FORMAT}" != "csv" ]]; then
    write_json_module_log_entry "${lLOG_ITEMS_ARR[@]}"
  fi
}

# For generating json log file in LOG_DIR/json_logs/<module_name>.json
# Usually this is the json equivalent to the write_csv_log
# We write to tmp files which we put together via write_json_module_log(), which is automatically called in module_end_log()
write_json_module_log_entry() {
  local lJSON_ITEMS_ARR=("$@")

  if ! [[ -d "${JSON_DIR}" ]]; then
    print_output "[-] WARNING: JSON directory ${ORANGE}${JSON_DIR}${NC} not found"
    return
  fi
  local lJSON_LOG="${LOG_PATH_MODULE}/JSON_tmp_${RANDOM}${RANDOM}_${LOG_FILE_NAME/\.txt/\.json}"
  while [[ -f "${lJSON_LOG}" ]]; do
    lJSON_LOG="${LOG_PATH_MODULE}/JSON_tmp_${RANDOM}${RANDOM}_${LOG_FILE_NAME/\.txt/\.json}"
  done

  jo -p "${lJSON_ITEMS_ARR[@]}" >>"${lJSON_LOG}" || true
}

# This function collects all temp json files from LOG_PATH_MODULE and puts all temp json files together to a complete json log file
write_json_module_log() {
  local lJSON_TMP_FILES_ARR=()
  mapfile -t lJSON_TMP_FILES_ARR < <(find "${LOG_PATH_MODULE}" -maxdepth 1 -type f -name "JSON_tmp_*.json" | sort -u || true)
  if [[ "${#lJSON_TMP_FILES_ARR[@]}" -eq 0 ]]; then
    return
  fi

  local lJSON_LOG="${JSON_DIR}/${LOG_FILE_NAME/\.txt/\.tmp}"
  local lCOMP_FILE=""
  local lSEPARATOR=""

  echo -n "[" >"${lJSON_LOG}"
  for lCOMP_FILE in "${lJSON_TMP_FILES_ARR[@]}"; do
    if [[ -s "${lCOMP_FILE}" ]]; then
      if (json_pp <"${lCOMP_FILE}" &>/dev/null); then
        printf '%s' "${lSEPARATOR}" >>"${lJSON_LOG}"
        cat "${lCOMP_FILE}" >>"${lJSON_LOG}"
        lSEPARATOR=","
      else
        print_error "[-] WARNING: JSON entry ${lCOMP_FILE} failed to validate with json_pp"
        cat "${lCOMP_FILE}" >>"${LOG_DIR}/emba_error.log"
        continue
      fi
    else
      print_error "[-] WARNING: JSON entry ${lCOMP_FILE} failed to decode"
      continue
    fi
  done
  echo -n "]" >>"${lJSON_LOG}"

  # as our json is not beautiful we remove all \n and further formatting should be done via jq
  tr -d '\n' <"${lJSON_LOG}" >"${lJSON_LOG/\.tmp/\.json}"
  find "${LOG_PATH_MODULE}" -maxdepth 1 -type f -name "JSON_tmp_*.json" -delete || true
  rm -- "${lJSON_LOG}" || true
}

# write_pid_log is a functions used for debugging
# enable it with setting PID_LOGGING to 1 in the main emba script
# additionally you need to add a function call like the following to
# every threaded call you need the PID
# write_pid_log "${FUNCNAME[0]} - emulate_binary - $BIN_ - $TMP_PID"
# with this you can trace the PIDs. Additionally it is sometimes
# useful to enable PID output in wait_for_pid from helpers_emba_helpers.sh
write_pid_log() {
  local lLOG_MESSAGE="${1:-}"
  if [[ "${PID_LOGGING}" -eq 0 ]]; then
    return
  fi
  if ! [[ -d "${TMP_DIR}" ]]; then
    print_output "[-] WARNING: TMP directory ${ORANGE}${TMP_DIR}${NC} not found"
    return
  fi

  # shellcheck disable=SC2153
  echo "${lLOG_MESSAGE}" >>"${TMP_DIR}/${PID_LOG_FILE}" || true
}

write_link() {
  if [[ "${HTML}" -eq 1 ]]; then
    local lLINK="${1:-}"
    lLINK="$(format_log "[REF] ${lLINK}" 1)"
    local lLOG_FILE_ALT="${2:-}"
    if [[ "${lLOG_FILE_ALT}" != "no_log" ]] && [[ "${lLOG_FILE_ALT}" != "main" ]]; then
      if [[ -f "${lLOG_FILE_ALT}" ]]; then
        echo -e "${lLINK}" | tee -a "${lLOG_FILE_ALT}" >/dev/null
      else
        echo -e "${lLINK}" | tee -a "${LOG_FILE}" >/dev/null
      fi
    elif [[ "${lLOG_FILE_ALT}" != "no_log" ]] && [[ "${lLOG_FILE_ALT}" == "main" ]]; then
      echo -e "${lLINK}" | tee -a "${MAIN_LOG}" >/dev/null
    fi
  fi
}

# The copy_and_link_file is used to copy files from the filesystem to the web-report and
# automatically link it
# This is usually used after a print_output "[*] asdf"
# 3rd parameter is optional log file to write this link into
copy_and_link_file() {
  local lSRC_FILE="${1:-}"
  local lDST_FILE="${2:-}"
  # optional
  local lLOG_FILE="${3:-}"

  if ! [[ -d "$(dirname "${lDST_FILE}")" ]]; then
    mkdir -p -- "$(dirname "${lDST_FILE}")" || true
  fi
  # we only copy if the lDST_FILE is not already there
  if ! [[ -f "${lDST_FILE}" ]]; then
    if [[ -f "${lSRC_FILE}" ]]; then
      cp "${lSRC_FILE}" "${lDST_FILE}" 2>/dev/null || true
    fi
  fi
  if [[ -f "${lDST_FILE}" && -n "${lLOG_FILE}" ]]; then
    write_link "${lDST_FILE}" "${lLOG_FILE}"
  elif [[ -f "${lDST_FILE}" ]]; then
    write_link "${lDST_FILE}"
  fi
}

write_anchor() {
  if [[ "${HTML}" -eq 1 ]]; then
    local lANCHOR="${1:-}"
    lANCHOR="$(format_log "[ANC] ""${lANCHOR}" 1)"
    local lLOG_FILE_ALT="${2:-}"
    if [[ "${lLOG_FILE_ALT}" != "no_log" ]] && [[ "${lLOG_FILE_ALT}" != "main" ]]; then
      if [[ -f "${lLOG_FILE_ALT}" ]]; then
        echo -e "${lANCHOR}" | tee -a "${lLOG_FILE_ALT}" >/dev/null
      else
        echo -e "${lANCHOR}" | tee -a "${LOG_FILE}" >/dev/null
      fi
    fi
  fi
}

reset_module_count() {
  export MODULE_NUMBER="--"
  export SUB_MODULE_COUNT=0
}

color_output() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray lTEXT_ARR <<<"${1:-}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    local lTYPE_CHECK=""
    lTYPE_CHECK="${lENTRY:0:3}" # chars 1-3
    if [[ "${lTYPE_CHECK}" == "[-]" || "${lTYPE_CHECK}" == "[*]" || "${lTYPE_CHECK}" == "[!]" || "${lTYPE_CHECK}" == "[+]" ]]; then
      local lSTR=""
      lSTR="${lENTRY:3}" # chars 4-
      if [[ "${lTYPE_CHECK}" == "[-]" ]]; then
        lTEXT="${lTEXT}""[""${RED}""-""${NC}""]""${lSTR}"
      elif [[ "${lTYPE_CHECK}" == "[*]" ]]; then
        lTEXT="${lTEXT}""[""${ORANGE}""*""${NC}""]""${lSTR}"
      elif [[ "${lTYPE_CHECK}" == "[!]" ]]; then
        lTEXT="${lTEXT}""[""${MAGENTA}""!""${NC}""]""${MAGENTA}""${lSTR}""${NC}"
      elif [[ "${lTYPE_CHECK}" == "[+]" ]]; then
        lTEXT="${lTEXT}""[""${GREEN}""+""${NC}""]""${GREEN}""${lSTR}""${NC}"
      else
        lTEXT="${lTEXT}""${lENTRY}"
      fi
    else
      lTEXT="${lTEXT}""${lENTRY}"
    fi
  done
  echo "${lTEXT}"
}

white() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${NC}""${lENTRY}""\\n"
  done
  echo -e "${lTEXT}"
}

red() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${RED}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

green() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${GREEN}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

blue() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${BLUE}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

cyan() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${CYAN}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

magenta() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${MAGENTA}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

orange() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${ORANGE}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

bold() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${BOLD}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

italic() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""${ITALIC}""${lENTRY}""${NC}""\\n"
  done
  echo -e "${lTEXT}"
}

indent() {
  local lTEXT_ARR=()
  local lTEXT=""
  local lENTRY=""
  readarray -t lTEXT_ARR <<<"${1}"

  for lENTRY in "${lTEXT_ARR[@]}"; do
    lTEXT="${lTEXT}""    ""${lENTRY}""\\n"
  done
  echo -e "${lTEXT}"
}

format_log() {
  local lLOG_STRING="${1:-}"
  # remove log formatting, even if EMBA is set to format it (for [REF] markers used)
  local lOVERWRITE_SETTING="${2:-}"
  if [[ "${FORMAT_LOG}" -eq 0 ]] || [[ "${lOVERWRITE_SETTING}" -eq 1 ]]; then
    echo "${lLOG_STRING}" | sed -r "s/\\\033\[([0-9]{1,2}(;[0-9]{1,2})?)?[m|K]//g" |
      sed -r "s/\\\x1B\[([0-9]{1,2}(;[0-9]{1,2})?)?[m|K]//g" |
      sed -r "s/\[([0-9]{1,2}(;[0-9]{1,2}(;[0-9]{1,2})?)?)?[m|K]//g" |
      sed -e "s/\\\\n/\\n/g"
  else
    echo "${lLOG_STRING}"
  fi
}

format_grep_log() {
  local lLOG_STRING="${1:-}"
  echo "${lLOG_STRING}" | sed -r "s/\\\033\[([0-9]{1,2}(;[0-9]{1,2})?)?[m|K]//g" |
    sed -r "s/\\\x1B\[([0-9]{1,2}(;[0-9]{1,2})?)?[m|K]//g" |
    sed -r "s/\[([0-9]{1,2}(;[0-9]{1,2}(;[0-9]{1,2})?)?)?[m|K]//g" |
    sed -e "s/^ *//" |
    sed -e "s/\\\\n/\n/g" |
    sed -e "s/${GREP_LOG_DELIMITER}/,/g"
}

add_info_grep_log() {
  echo "${MODULE_NUMBER}""${GREP_LOG_DELIMITER}""${SUB_MODULE_COUNT}""${GREP_LOG_DELIMITER}"
}

print_firmware_info() {
  local lVENDOR="${1:-}"
  local lVERSION="${2:-}"
  local lDEVICE="${3:-}"
  local lNOTES="${4:-}"

  if [[ -n "${lVENDOR}" || -n "${lVERSION}" || -n "${lDEVICE}" || -n "${lNOTES}" ]]; then
    print_bar "no_log"
    print_output "[*] Firmware information:" "no_log"
    if [[ -n "${lVENDOR}" ]]; then
      print_output "$(indent "${BOLD}""Vendor:\t""${NC}""${ORANGE}""${lVENDOR}""${NC}")" "no_log"
    fi
    if [[ -n "${lVERSION}" ]]; then
      print_output "$(indent "${BOLD}""Version:\t""${NC}""${ORANGE}""${lVERSION}""${NC}")" "no_log"
    fi
    if [[ -n "${lDEVICE}" ]]; then
      print_output "$(indent "${BOLD}""Device:\t""${NC}""${ORANGE}""${lDEVICE}""${NC}")" "no_log"
    fi
    if [[ -n "${lNOTES}" ]]; then
      print_output "$(indent "${BOLD}""Additional notes:\t""${NC}""${ORANGE}""${lNOTES}""${NC}")" "no_log"
    fi
    print_bar "no_log"
  fi
}

print_etc() {
  local lETC=""

  if [[ ${#ETC_PATHS[@]} -gt 1 ]]; then
    print_ln "no_log"
    print_output "[*] Found more paths for etc (these are automatically taken into account):" "no_log"
    for lETC in "${ETC_PATHS[@]}"; do
      if [[ "${lETC}" != "${FIRMWARE_PATH}""/etc" ]]; then
        print_output "$(indent "$(orange "$(print_path "${lETC}")")")" "no_log"
      fi
    done
  fi
}

print_excluded() {
  local lEXCL=""
  local lEXCLUDE_PATHS_ARR=()

  readarray -t lEXCLUDE_PATHS_ARR < <(printf '%s' "${EXCLUDE_PATHS}")
  if [[ ${#lEXCLUDE_PATHS_ARR[@]} -gt 0 ]]; then
    print_ln "no_log"
    print_output "[*] Excluded: " "no_log"
    for lEXCL in "${lEXCLUDE_PATHS_ARR[@]}"; do
      print_output ".""$(indent "$(orange "$(print_path "${lEXCL}")")")" "no_log"
    done
    print_ln "no_log"
  fi
}

print_bar() {
  local lLOG_SETTINGS="${1:-}"

  if [[ -n "${lLOG_SETTINGS}" ]]; then
    print_output "\\n-----------------------------------------------------------------\\n" "${lLOG_SETTINGS}"
  else
    print_output "\\n-----------------------------------------------------------------\\n"
  fi
}

module_start_log() {
  local lMODULE_MAIN_NAME="${1:-}"
  print_output "[*] $(print_date) - ${lMODULE_MAIN_NAME} starting" "main"
  export LOG_PATH_MODULE=""
  if [[ "${LOG_DIR: -1}" == "/" ]]; then
    # strip final slash from log dir
    LOG_DIR="${LOG_DIR::-1}"
  fi
  # LOG_PATH_MODULE=$(abs_path "${LOG_DIR}""/""$(echo "${lMODULE_MAIN_NAME}" | tr '[:upper:]' '[:lower:]')")
  LOG_PATH_MODULE=$(abs_path "${LOG_DIR}""/""${lMODULE_MAIN_NAME,,}")
  if [[ -d "${LOG_PATH_MODULE}" ]]; then
    print_output "[*] Found old module log path for ${ORANGE}${lMODULE_MAIN_NAME}${NC} ... creating a backup" "no_log"
    export OLD_LOG_DIR=""
    OLD_LOG_DIR="${LOG_PATH_MODULE}".bak."${RANDOM}" || true
    mv "${LOG_PATH_MODULE}" "${OLD_LOG_DIR}" || true
  fi
  if ! [[ -d "${LOG_PATH_MODULE}" ]]; then
    mkdir -- "${LOG_PATH_MODULE}" || true
  fi
}

pre_module_reporter() {
  local lMODULE_MAIN_NAME="${1:-}"
  local lREPORT_TEMPLATE=""
  lREPORT_TEMPLATE="$(basename -s ".sh" "${lMODULE_MAIN_NAME}")-pre"

  # We handle .txt and .sh files in report_template folder.
  # .txt are just echoed on cli and report
  # .sh are executed via source -> you can use variables, color codes, execute further commands
  if [[ -f "${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.txt" ]]; then
    tee -a "${LOG_FILE}" <"${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.txt"
  elif [[ -f "${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.sh" ]]; then
    # shellcheck source=/dev/null
    source "${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.sh"
  fi
  print_ln
}

# on module end we log that the module is finished in emba.log
# additionally we log that EMBA has nothing found -> this is used for index generation of the web reporter
# additionally we generate the HTML file of the web reporter if web reporting is enabled
module_end_log() {
  local lMODULE_MAIN_NAME="${1:-}"
  local lMODULE_REPORT_STATE="${2:-}"

  if [[ "${lMODULE_REPORT_STATE}" -eq 0 ]]; then
    print_output "[-] $(print_date) - ${lMODULE_MAIN_NAME} nothing reported"
  fi
  print_output "[*] $(print_date) - ${lMODULE_MAIN_NAME} finishing report ... stay tuned" "no_log"

  # we do not report the templates on restarted tests
  if [[ "${lMODULE_REPORT_STATE}" -ne 0 ]]; then
    lREPORT_TEMPLATE="$(basename -s ".sh" "${lMODULE_MAIN_NAME}")-post"
    # We handle .txt and .sh files in report_template folder.
    # .txt are just echoed on cli and report
    # .sh are executed via source -> you can use variables, color codes, execute further commands
    if [[ -f "${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.txt" ]]; then
      print_bar ""
      tee -a "${LOG_FILE}" <"${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.txt"
      print_bar ""
    elif [[ -f "${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.sh" ]]; then
      print_bar ""
      # shellcheck source=/dev/null
      source "${CONFIG_DIR}/report_templates/${lREPORT_TEMPLATE}.sh"
      print_bar ""
    fi
  fi

  # if we have json logs we need to put them together now
  write_json_module_log

  [[ "${HTML}" -eq 1 ]] && run_web_reporter_mod_name "${lMODULE_MAIN_NAME}"
  if [[ -v LOG_PATH_MODULE ]]; then
    if [[ -d "${LOG_PATH_MODULE}" ]]; then
      if [[ -z "$(find "${LOG_PATH_MODULE}" -type f -print -quit)" ]]; then
        rm -r -- "${LOG_PATH_MODULE}"
      fi
    fi
  fi

  # check if there is some content in the csv log file. If there is only
  # one entry line we remove the file at all
  lCSV_LOG="${LOG_FILE/\.txt/\.csv}"
  if [[ -f "${lCSV_LOG}" ]]; then
    if [[ $(wc -l "${lCSV_LOG}" | awk '{print $1}') -lt 2 ]]; then
      rm -- "${lCSV_LOG}"
    fi
  fi

  if [[ "${DISABLE_NOTIFICATIONS}" -eq 0 ]]; then
    write_notification "Module ${lMODULE_MAIN_NAME} finished"
  fi
  if [[ "${HTML}" -eq 1 ]]; then
    # Todo: While we add the link marker here it is not further processed from the HTML report generator
    print_output "[*] $(print_date) - ${lMODULE_MAIN_NAME} finished" "main" "${lMODULE_MAIN_NAME//_*/}"
  else
    print_output "[*] $(print_date) - ${lMODULE_MAIN_NAME} finished" "main"
  fi
}

strip_color_codes() {
  echo "${1:-}" | sed -r "s/\x1B\[([0-9]{1,3}(;[0-9]{1,2})?)?[mGK]//g"
}

banner_printer() {
  local lBANNER_TO_PRINT=""

  echo ""
  lBANNER_TO_PRINT=$(find "${CONFIG_DIR}"/banner/ -type f -name "*${EMBA_VERSION}*" | shuf -n 1)
  if [[ "${RELEASE}" -ne 1 ]]; then
    lBANNER_TO_PRINT=$(find "${CONFIG_DIR}"/banner/ -type f | shuf -n 1)
  fi

  if [[ -f "${lBANNER_TO_PRINT}" ]]; then
    cat "${lBANNER_TO_PRINT}"
    echo ""
  fi
}

info_printer() {
  local lLOG_DETAILS="${1:-no_log}"

  print_bar "${lLOG_DETAILS}"
  print_output "${BOLD}Current state of your personal todo list:${NC}" "${lLOG_DETAILS}"
  print_output "$(indent "[${GREEN}✓${NC}] Installed EMBA")" "${lLOG_DETAILS}"
  print_output "$(indent "[${GREEN}✓${NC}] Started EMBA")" "${lLOG_DETAILS}"
  print_output "$(indent "[${GREEN}✓${NC}] Improved the pentesting workflow and results with EMBA")" "${lLOG_DETAILS}"
  print_output "$(indent "[${GREEN}✓${NC}] Enjoyed the results")" "${lLOG_DETAILS}"
  print_output "$(indent "[${ORANGE}-${NC}] Spread the word about security testing with EMBA ${ORANGE}https://github.com/e-m-b-a/emba${NC}")" "${lLOG_DETAILS}"
  print_output "$(indent "[${ORANGE}-${NC}] Reviewed some EMBA code and opened some issues")" "${lLOG_DETAILS}"
  print_output "$(indent "[${ORANGE}-${NC}] Found some EMBA bugs, fixed them and opened a pull request")" "${lLOG_DETAILS}"
  print_output "$(indent "[${ORANGE}-${NC}] Sponsored the EMBA project - ${ORANGE}https://github.com/sponsors/e-m-b-a${NC}")" "${lLOG_DETAILS}"
  print_bar "${lLOG_DETAILS}"
}

# write notification is the central notification area
# if you want to print a notification via the notification system
# call this function with the message as parameter
write_notification() {
  [[ "${DISABLE_NOTIFICATIONS}" -eq 1 ]] && return
  # in case DISPLAY is not set we are not able to show notifications
  if ! [[ -v DISPLAY ]]; then
    return
  fi

  local lMESSAGE="${1:-}"

  if [[ "${IN_DOCKER}" -eq 1 ]] && [[ -d "${TMP_DIR}" ]]; then
    # we are in the docker container and so we need to write the
    # notification to a temp file which is checked via print_notification
    local lNOTIFICATION_LOCATION="${TMP_DIR}"/notifications.log
    echo "${lMESSAGE}" >"${lNOTIFICATION_LOCATION}" || true
  else
    # if we are on the host (e.g., in developer mode) we can directly handle
    # the notification
    NOTIFICATION_ID=$(notify-send -p -r "${NOTIFICATION_ID}" --icon="${EMBA_ICON}" "EMBA" "${lMESSAGE}" -t 2 || true)
  fi
}

# print_notification handles the monitoring of the notification tmp file
# from the docker container. If someone prints something into this file
# this function will handle it and generate a desktop notification
print_notification() {
  [[ "${DISABLE_NOTIFICATIONS}" -eq 1 ]] && return
  if ! [[ -v DISPLAY ]]; then
    # in case DISPLAY is not set we are not able to show notifications
    return
  fi
  local lNOTIFICATION_LOCATION="${TMP_DIR}"/notifications.log

  until [[ -f "${lNOTIFICATION_LOCATION}" ]]; do
    sleep 1
    if check_emba_ended; then
      exit
    fi
  done

  local lCURRENT=""
  lCURRENT=$(<"${lNOTIFICATION_LOCATION}")

  disable_strict_mode "${STRICT_MODE}" 0
  inotifywait -q -m -e modify "${lNOTIFICATION_LOCATION}" --format "%e" | while read -r EVENT; do
    if [[ "${EVENT}" == "MODIFY" ]]; then
      if ! [[ -f "${lNOTIFICATION_LOCATION}" ]]; then
        return
      fi
      local lPREV="${lCURRENT}"
      lCURRENT=$(<"${lNOTIFICATION_LOCATION}")
      if ! [[ "${lCURRENT}" == "${lPREV}" ]]; then
        # notification replacement see https://super-unix.com/ubuntu/ubuntu-how-to-use-notify-send-to-immediately-replace-an-existing-notification/
        export NOTIFICATION_ID=""
        NOTIFICATION_ID=$(notify-send -p -r "${NOTIFICATION_ID}" --icon="${EMBA_ICON}" "EMBA" "${lCURRENT}" -t 2)
      fi
    fi
  done
}

# writes inputs into csv for chatgpt
# Args: "${GPT_INPUT_FILE_}" "${GPT_ANCHOR_}" "${GPT_PRIO_}" "${GPT_QUESTION_}" "${GPT_OUTPUT_FILE_}" "cost=${GPT_TOKENS_}" "${GPT_RESPONSE_}"
write_csv_AI() {
  local lCSV_ITEMS_ARR=("$@")
  if ! [[ -d "${CSV_DIR}" ]]; then
    print_output "[-] WARNING: CSV directory ${ORANGE}${CSV_DIR}${NC} not found"
    return
  fi
  printf '%s;' "${lCSV_ITEMS_ARR[@]}" >>"${CSV_DIR}/ai_question.csv" || true
  printf '\n' >>"${CSV_DIR}/ai_question.csv" || true
}

# writes inputs into tmp csv for chatgpt
# Args: "${GPT_INPUT_FILE_}" "${GPT_ANCHOR_}" "${GPT_PRIO_}" "${GPT_QUESTION_}" "${GPT_OUTPUT_FILE_}" "cost=${GPT_TOKENS_}" "${GPT_RESPONSE_}"
write_csv_AI_tmp() {
  local lCSV_ITEMS_ARR=("$@")
  if ! [[ -d "${CSV_DIR}" ]]; then
    print_output "[-] WARNING: CSV directory ${ORANGE}${CSV_DIR}${NC} not found"
    return
  fi
  printf '%s;' "${lCSV_ITEMS_ARR[@]}" >>"${CSV_DIR}/ai_question.csv.tmp" || true
  printf '\n' >>"${CSV_DIR}/ai_question.csv.tmp" || true
}

write_anchor_AI() {
  if [[ "${HTML}" -eq 1 ]]; then
    local lLINK="${1:-}"
    lLINK="$(format_log "[ASK_AI] ""${lLINK}" 1)"
    local lLOG_FILE_ALT="${2:-}"
    if [[ "${lLOG_FILE_ALT}" != "no_log" ]] && [[ "${lLOG_FILE_ALT}" != "main" ]]; then
      if [[ -f "${lLOG_FILE_ALT}" ]]; then
        echo -e "${lLINK}" | tee -a "${lLOG_FILE_ALT}" >/dev/null
      else
        echo -e "${lLINK}" | tee -a "${LOG_FILE}" >/dev/null
      fi
    fi
  fi
}

# secure sleep is for longer sleeps
# it checks every 10 secs if EMBA is running
# if EMBA is finished it returns and the caller can exit also
# paramter: $1 is sleep time in seconds
secure_sleep() {
  local lSLEEP_TIME="${1:-}"
  local lCUR_SLEEP_TIME=0

  while [[ "${lCUR_SLEEP_TIME}" -lt "${lSLEEP_TIME}" ]]; do
    sleep 10
    lCUR_SLEEP_TIME=$((lCUR_SLEEP_TIME + 10))
    if check_emba_ended; then
      exit
    fi
  done
}

print_running_modules() {
  while true; do
    if [[ -f "${LOG_DIR}""/""${MAIN_LOG_FILE}" ]]; then
      if check_emba_ended; then
        exit
      fi
    fi

    # we print status about running modules every hour
    secure_sleep 3600

    local lSTARTED_EMBA_PROCESSES_ARR=()
    local lEMBA_STARTED_PROC=""
    mapfile -t lSTARTED_EMBA_PROCESSES_ARR < <(grep starting "${LOG_DIR}""/""${MAIN_LOG_FILE}" | cut -d '-' -f2 | awk '{print $1}' || true)

    for lEMBA_STARTED_PROC in "${lSTARTED_EMBA_PROCESSES_ARR[@]}"; do
      if ! grep -i -q "${lEMBA_STARTED_PROC}"" finished" "${LOG_DIR}""/""${MAIN_LOG_FILE}"; then
        print_output "[*] $(print_date) - ${ORANGE}${lEMBA_STARTED_PROC}${NC} currently running" "no_log"
      fi
    done
  done
}

show_runtime() {
  local lSHORT="${1:-0}"
  if [[ "${lSHORT}" -eq 1 ]]; then
    date -ud "@${SECONDS}" +"$((SECONDS / 3600 / 24)):%H:%M:%S"
  else
    date -ud "@${SECONDS}" +"$((SECONDS / 3600 / 24)) days and %H:%M:%S"
  fi
}

print_date() {
  local LANG=""
  LANG=en date
}

sanitize_kernel_config() {
  local lINPUT_CONFIG="${1:-}"
  local lOUTPUT_CONFIG="${2:-}"

  if ! [[ -f "${lINPUT_CONFIG}" ]]; then
    print_output "[-] Invalid config file for sanitization: ${lINPUT_CONFIG}" "no_log"
    return 1
  fi

  # Remove lines containing dangerous shell constructs
  # Pattern matches: $(...), ${...}, `...`
  # shellcheck disable=SC2016
  grep -vE '\$\([^)]+\)|\$\{[^}]+\}|`[^`]+`' "${lINPUT_CONFIG}" >"${lOUTPUT_CONFIG}" 2>/dev/null
  local lGREP_EXIT=$?
  [[ ${lGREP_EXIT} -eq 0 || ${lGREP_EXIT} -eq 1 ]] || return 1

  local lORIGINAL_LINES=""
  local lSANITIZED_LINES=""
  lORIGINAL_LINES="$(wc -l <"${lINPUT_CONFIG}")"
  lSANITIZED_LINES="$(wc -l <"${lOUTPUT_CONFIG}")"

  if [[ "${lORIGINAL_LINES}" -ne "${lSANITIZED_LINES}" ]]; then
    local lREMOVED=""
    lREMOVED="$((lORIGINAL_LINES - lSANITIZED_LINES))"
    print_output "[!] Removed ${lREMOVED} lines with potential shell injection from kernel config" "no_log"
  fi
}

sanitize_shell_input() {
  local lINPUT="${1:-}"
  local lADDITIONAL_WHITE_LIST_CHARACTERS="${2:-}"

  # Remove all dangerous shell metacharacters and non-printable characters
  # Allow: alphanumeric, underscore, hyphen, dot, colon, slash only
  # Use tr to filter entire input stream including newlines
  printf '%s' "${lINPUT}" | tr -cd "a-zA-Z0-9_./:${lADDITIONAL_WHITE_LIST_CHARACTERS}-"
}
