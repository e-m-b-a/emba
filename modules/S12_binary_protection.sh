#!/bin/bash -p

# EMBA - EMBEDDED LINUX ANALYZER
#
# Copyright 2020-2026 Siemens Energy AG
# Copyright 2020-2023 Siemens AG
#
# EMBA comes with ABSOLUTELY NO WARRANTY. This is free software, and you are
# welcome to redistribute it under the terms of the GNU General Public License.
# See LICENSE file for usage of this software.
#
# EMBA is licensed under GPLv3
# SPDX-License-Identifier: GPL-3.0-only
#
# Author(s): Michael Messner, Pascal Eckmann

# Description:  This module looks for protection mechanisms in the binaries via checksec.

# Threading priority - if set to 1, these modules will be executed first
export THREAD_PRIO=1

S12_binary_protection() {
  module_log_init "${FUNCNAME[0]}"
  module_title "Check binary protection mechanisms"
  pre_module_reporter "${FUNCNAME[0]}"

  local lNEG_LOG=0
  local lWAIT_PIDS_S12=()

  if [[ -f "${EXT_DIR}"/checksec ]]; then
<<<<<<< HEAD
    write_csv_log "RELRO" "STACK CANARY" "NX" "PIE" "RPATH" "RUNPATH" "Symbols" "FORTIFY" "Fortified" "Fortifiable" "FILE"
=======

>>>>>>> cad4ef0e (using the universal module for all the P Modules zo create both json and csv and changing the layout for the csv)
    printf "\t%-13.13s  %-16.16s  %-11.11s  %-11.11s  %-11.11s  %-11.11s  %-11.11s  %-5.5s  %s\n" \
      "RELRO" "CANARY" "NX" "PIE" "RPATH" "RUNPATH" "SYMBOLS" "FORTIFY" "FILE" | tee -a "${TMP_DIR}"/s12.tmp

    while read -r lBINARY; do
      binary_protection_threader "${lBINARY}" &
      local lTMP_PID="$!"
      store_kill_pids "${lTMP_PID}"
      lWAIT_PIDS_S12+=("${lTMP_PID}")
      max_pids_protection "${MAX_MOD_THREADS}" lWAIT_PIDS_S12
    done < <(grep ";ELF" "${P99_CSV_LOG}" | cut -d ';' -f2 | sort -u || true)

    wait_for_pid "${lWAIT_PIDS_S12[@]}"

    if [[ "$(wc -l <"${TMP_DIR}"/s12.tmp)" -gt 1 ]]; then
      cat "${TMP_DIR}"/s12.tmp >>"${LOG_FILE}"
      lNEG_LOG=1
    fi
  else
    print_output "[-] Binary protection analyzer ${ORANGE}${EXT_DIR}/checksec${NC} not found - check your installation."
  fi

  module_end_log "${FUNCNAME[0]}" "${lNEG_LOG}"
}

binary_protection_threader() {
  local lBINARY="${1:-}"
<<<<<<< HEAD
=======

>>>>>>> cad4ef0e (using the universal module for all the P Modules zo create both json and csv and changing the layout for the csv)
  local lCANARY=""
  local lFORTIFY=""
  local lNX=""
  local lPIE=""
  local lRELRO=""
  local lRPATH=""
  local lRUNPATH=""
  local lSYMBOLS=""
  local lFILE=""
  local lCSV_BIN_OUT=""
  # lLOG_ARRAY_OUT is the universal log entry for the csv and the json log
  local lLOG_ARRAY_OUT=()

  lCSV_BIN_OUT=$("${EXT_DIR}"/checksec --format=csv --file="${lBINARY}")

  # we usually use ; instead of , for csv ...
  lCSV_BIN_OUT=${lCSV_BIN_OUT//,/\;}
<<<<<<< HEAD
  write_csv_log "${lCSV_BIN_OUT}"
=======
>>>>>>> cad4ef0e (using the universal module for all the P Modules zo create both json and csv and changing the layout for the csv)

  # coloring the output from csv
  lCSV_BIN_OUT=$(sed -r "s/(No\ RELRO)/${RED_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  lCSV_BIN_OUT=$(sed -r "s/(Partial\ RELRO)/${ORANGE_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  lCSV_BIN_OUT=$(sed -r "s/(Full\ RELRO)/${GREEN_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")

  lCSV_BIN_OUT=$(sed -r "s/(NX\ enabled)/${GREEN_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  lCSV_BIN_OUT=$(sed -r "s/(NX\ disabled)/${RED_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")

  if [[ "${lCSV_BIN_OUT}" == *"No PIE"* ]]; then
    lCSV_BIN_OUT=$(sed -r "s/(No\ PIE)/${RED_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  elif [[ "${lCSV_BIN_OUT}" == *"PIE enabled"* ]]; then
    lCSV_BIN_OUT=$(sed -r "s/(PIE\ enabled)/${GREEN_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  elif [[ "${lCSV_BIN_OUT}" == *"DSO"* ]]; then
    lCSV_BIN_OUT=$(sed -r "s/(DSO)/${ORANGE_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  elif [[ "$(cut -d ';' -f4 <<<"${lCSV_BIN_OUT}")" == "REL" ]]; then # field 4
    lCSV_BIN_OUT=$(echo "${lCSV_BIN_OUT}" | awk -F ';' -v repl="${ORANGE_}REL${NC_}" '$4 == "REL"{OFS = ";"; $4=repl}1')
  fi

  if [[ "${lCSV_BIN_OUT}" == *"No Canary found"* ]]; then
    lCSV_BIN_OUT=$(sed -r "s/(No\ Canary\ found)/${RED_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  else
    lCSV_BIN_OUT=$(sed -r "s/(Canary\ found)/${GREEN_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  fi

  if [[ "${lCSV_BIN_OUT}" == *"No RPATH"* ]]; then
    lCSV_BIN_OUT=$(sed -r "s/(No\ RPATH)/${GREEN_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  else
    lCSV_BIN_OUT=$(sed -r "s/(RPATH)/${RED_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  fi

  if [[ "${lCSV_BIN_OUT}" == *"No RUNPATH"* ]]; then
    lCSV_BIN_OUT=$(sed -r "s/(No\ RUNPATH)/${GREEN_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  else
    lCSV_BIN_OUT=$(sed -r "s/(RUNPATH)/${RED_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  fi

  if [[ "${lCSV_BIN_OUT}" == *"No Symbols"* ]]; then
    lCSV_BIN_OUT=$(sed -r "s/(No\ Symbols)/${GREEN_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  else
    lCSV_BIN_OUT=$(sed -r "s/(Symbols)/${RED_}&${NC_}/g" <<<"${lCSV_BIN_OUT}")
  fi

  lRELRO="${lCSV_BIN_OUT%%;*}"                    # field 1
  lCANARY=$(cut -d ';' -f2 <<<"${lCSV_BIN_OUT}")  # field 2
  lNX=$(cut -d ';' -f3 <<<"${lCSV_BIN_OUT}")      # field 3
  lPIE=$(cut -d ';' -f4 <<<"${lCSV_BIN_OUT}")     # field 4
  lRPATH=$(cut -d ';' -f5 <<<"${lCSV_BIN_OUT}")   # field 5
  lRUNPATH=$(cut -d ';' -f6 <<<"${lCSV_BIN_OUT}") # field 6
  lSYMBOLS=$(cut -d ';' -f7 <<<"${lCSV_BIN_OUT}") # field 7
  lFORTIFY=$(cut -d ';' -f8 <<<"${lCSV_BIN_OUT}") # field 8
  lFILE=$(cut -d ';' -f11 <<<"${lCSV_BIN_OUT}")   # field 11
  lFILE=$(print_path "${lFILE}")

  printf "\t%-22.22s  %-25.25s  %-20.20s  %-20.20s  %-20.20s  %-20.20s  %-20.20s  %-5.5s  %s\n" \
    "${lRELRO}" "${lCANARY}" "${lNX}" "${lPIE}" "${lRPATH}" "${lRUNPATH}" "${lSYMBOLS}" "${lFORTIFY}" "${lFILE}" | tee -a "${TMP_DIR}"/s12.tmp || true

  lLOG_ARRAY_OUT+=("EMBA module name=S12_binary_protection")
  lLOG_ARRAY_OUT+=("Source of results=checksec")
  lLOG_ARRAY_OUT+=("Binary path=${lBINARY}")
  lLOG_ARRAY_OUT+=("Binary name=$(basename "${lBINARY}")")
  lLOG_ARRAY_OUT+=("RELRO=$(strip_color_codes "${lRELRO}")")
  lLOG_ARRAY_OUT+=("Stack Canaries=$(strip_color_codes "${lCANARY}")")
  lLOG_ARRAY_OUT+=("NX Memory protection=$(strip_color_codes "${lNX}")")
  lLOG_ARRAY_OUT+=("PIE=$(strip_color_codes "${lPIE}")")
  lLOG_ARRAY_OUT+=("RPATH=$(strip_color_codes "${lRPATH}")")
  lLOG_ARRAY_OUT+=("RUNPATH=$(strip_color_codes "${lRUNPATH}")")
  lLOG_ARRAY_OUT+=("SYMBOLS=$(strip_color_codes "${lSYMBOLS}")")
  lLOG_ARRAY_OUT+=("FORTIFY=$(strip_color_codes "${lFORTIFY}")")
  lLOG_ARRAY_OUT+=("Fortified=$(cut -d ';' -f9 <<<"${lCSV_BIN_OUT}")")
  lLOG_ARRAY_OUT+=("Fortifiable=$(cut -d ';' -f10 <<<"${lCSV_BIN_OUT}")")

  write_module_log_entry "both" "${lLOG_ARRAY_OUT[@]}"
}
