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

# Description:  Enriches the generated CycloneDX SBOM with data that is required for the
#               EU Cyber Resilience Act (CRA) software documentation:
#               * licenses and suppliers for the package ecosystems Debian/Ubuntu, Alpine,
#                 RPM distributions, OpenWrt, Arch Linux and PyPI - resolved offline from the
#                 extracted rootfs package databases and online from the distribution services
#               * repair of dangling dependency references
#               * vulnerability documentation status from the F17 VEX results
#               * a CRA compliance report with the complete coverage of the SBOM
#               This module is opt-in via the profile variable CRA_SBOM_ENRICH=1.
#               Optional profile variables: CRA_MANUFACTURER_NAME, CRA_MANUFACTURER_CONTACT,
#               CRA_PRODUCT_NAME, CRA_PRODUCT_VERSION.

F18_sbom_cra_enrichment() {
  module_log_init "${FUNCNAME[0]}"

  if [[ "${CRA_SBOM_ENRICH:-0}" -ne 1 ]]; then
    module_end_log "${FUNCNAME[0]}" 0
    return
  fi

  module_title "SBOM CRA enrichment"
  pre_module_reporter "${FUNCNAME[0]}"

  local lSBOM_JSON="${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom.json"
  local lSBOM_OUT_JSON="${SBOM_LOG_PATH}/EMBA_cyclonedx_sbom_cra.json"
  local lCRA_REPORT="${SBOM_LOG_PATH}/CRA_SBOM_report.md"
  local lMAP_FILE="${TMP_DIR}/f18_enrichment_map.json"
  local lLICENSE_CACHE_DIR="${TMP_DIR}/f18_license_cache"
  local lROOT_PATH=""
  local lSEARCH_ROOT="${FIRMWARE_PATH}"
  local lVEX_DIR="${LOG_DIR}/f17_cve_bin_tool/json"
  local lVEX_SBOM="${SBOM_LOG_PATH}/EMBA_sbom_vex_only.json"
  local lPURL_COMPONENTS_ARR=()
  local lKMOD_COMPONENTS_ARR=()
  local lKMOD_COMPONENT=""
  local lKMOD_REF=""
  local lKMOD_PATH=""
  local lPURL_COMPONENT=""
  local lBOM_REF=""
  local lPURL=""
  local lPKG_TYPE=""
  local lOS_ID=""
  local lAPP_NAME=""
  local lAPP_VERS=""
  local lAPP_ARCH=""
  local lAPP_DISTRO=""
  local lPURL_REST=""
  local lNAME_VER=""
  local lVERS_QUALIFIERS=""
  local lRESOLVER_OUT_ARR=()
  local lRESOLVER_LINE=""
  local lSOURCE=""
  local lSUPPLIER=""
  local lLICENSE_TOKEN=""
  local lLICENSE_TOKENS_ARR=()
  local lEXCEPTIONS_ARR=()
  local lLICENSE_EXPR=""
  local lEXCEPTION=""
  local lSPDX_ID=""
  local lLIC_ENTRIES_ARR=()
  local lLIC_ENTRY=""
  local lEXCEPTION_PROPS_JSON=""
  local lLICENSES_JSON=""
  local lENRICHED_CNT=0
  local lFAIL_CNT=0
  local lSKIP_CNT=0
  local lVEX_COMP_CNT=0
  local lCVE_CNT=0
  local lCOMP_TOTAL=0
  local lCOMP_PURL=0
  local lCOMP_CPE=0
  local lCOMP_IDENTIFIER=0
  local lCOMP_SUPPLIER=0
  local lCOMP_LICENSES=0
  local lDEP_REPAIRED=0
  local lDEP_DROPPED=0
  local lDEP_BEFORE=0
  local lDEP_TOTAL=0
  local lDEP_AFTER=0
  local lSBOM_TMP=""

  if ! command -v jq >/dev/null; then
    print_output "[-] jq not available - CRA enrichment not possible" "no_log"
    module_end_log "${FUNCNAME[0]}" 0
    return
  fi
  if ! [[ -f "${lSBOM_JSON}" ]]; then
    print_output "[-] No SBOM available (${lSBOM_JSON}) - CRA enrichment not possible" "no_log"
    module_end_log "${FUNCNAME[0]}" 0
    return
  fi

  # shellcheck disable=SC2153
  [[ "${#ROOT_PATH[@]}" -gt 0 ]] && lROOT_PATH="${ROOT_PATH[0]}"

  mkdir -p "${lLICENSE_CACHE_DIR}"
  rm -f -- "${SBOM_LOG_PATH}/CRA_metadata_urls.txt"
  rm -f -- "${lMAP_FILE}"
  mapfile -t lPURL_COMPONENTS_ARR < <(jq -r '.components[] | select(.purl != null) | [.["bom-ref"], .purl] | @tsv' "${lSBOM_JSON}")

  for lPURL_COMPONENT in "${lPURL_COMPONENTS_ARR[@]}"; do
    lBOM_REF="${lPURL_COMPONENT%%$'\t'*}"
    lPURL="${lPURL_COMPONENT#*$'\t'}"
    lPURL_REST="${lPURL#pkg:}"
    lPKG_TYPE="${lPURL_REST%%/*}"
    lPURL_REST="${lPURL_REST#*/}"
    lOS_ID="${lPURL_REST%%/*}"
    lNAME_VER="${lPURL_REST#*/}"
    lAPP_NAME="${lNAME_VER%@*}"
    lVERS_QUALIFIERS="${lNAME_VER##*@}"
    [[ "${lVERS_QUALIFIERS}" == "${lNAME_VER}" ]] && lVERS_QUALIFIERS=""
    lAPP_VERS="${lVERS_QUALIFIERS%%\?*}"
    lAPP_VERS="${lAPP_VERS%%&*}"
    lAPP_ARCH="$(echo "${lVERS_QUALIFIERS}" | sed -n 's/.*arch=\([^&]*\).*/\1/p')"
    lAPP_DISTRO="$(echo "${lVERS_QUALIFIERS}" | sed -n 's/.*distro=\([^&]*\).*/\1/p')"
    if [[ -z "${lAPP_NAME}" || -z "${lAPP_VERS}" || -z "${lBOM_REF}" ]]; then
      lSKIP_CNT=$((lSKIP_CNT + 1))
      continue
    fi

    mapfile -t lRESOLVER_OUT_ARR < <(cra_resolve_license "${lPKG_TYPE}" "${lOS_ID}" "${lAPP_NAME}" "${lAPP_VERS}" "${lAPP_ARCH}" "${lAPP_DISTRO}" "${lROOT_PATH}" "${lSEARCH_ROOT}" "${lLICENSE_CACHE_DIR}")
    if [[ "${#lRESOLVER_OUT_ARR[@]}" -eq 0 ]]; then
      lFAIL_CNT=$((lFAIL_CNT + 1))
      continue
    fi

    lSOURCE=""
    lSUPPLIER=""
    lLICENSE_TOKENS_ARR=()
    lEXCEPTIONS_ARR=()
    lLICENSE_EXPR=""
    for lRESOLVER_LINE in "${lRESOLVER_OUT_ARR[@]}"; do
      [[ "${lRESOLVER_LINE}" == source=* ]] && lSOURCE="${lRESOLVER_LINE#source=}"
      [[ "${lRESOLVER_LINE}" == supplier=* ]] && lSUPPLIER="${lRESOLVER_LINE#supplier=}"
      [[ "${lRESOLVER_LINE}" == license=* ]] && lLICENSE_TOKENS_ARR+=("${lRESOLVER_LINE#license=}")
      [[ "${lRESOLVER_LINE}" == exception=* ]] && lEXCEPTIONS_ARR+=("${lRESOLVER_LINE#exception=}")
      [[ "${lRESOLVER_LINE}" == license_expr=* ]] && lLICENSE_EXPR="${lRESOLVER_LINE#license_expr=}"
    done
    if [[ "${#lLICENSE_TOKENS_ARR[@]}" -eq 0 && -z "${lLICENSE_EXPR}" ]]; then
      # OS identification rows carry supplier information but no license
      if [[ "${lSOURCE}" != "os-identification" ]]; then
        lFAIL_CNT=$((lFAIL_CNT + 1))
        continue
      fi
    fi

    lLIC_ENTRIES_ARR=()
    if [[ -n "${lLICENSE_EXPR}" ]]; then
      # an SPDX expression carries its operators - keep it intact.
      # CycloneDX expects the expression as a direct licenses array item
      lLIC_ENTRY="$(jq -cn --arg lEXPR "${lLICENSE_EXPR}" '{expression:$lEXPR}')"
      lLIC_ENTRIES_ARR+=("${lLIC_ENTRY}")
    fi
    for lLICENSE_TOKEN in "${lLICENSE_TOKENS_ARR[@]}"; do
      lSPDX_ID=$(map_debian_license_shortname "${lLICENSE_TOKEN}")
      if [[ -n "${lSPDX_ID}" ]]; then
        lLIC_ENTRY="$(jq -cn --arg lID "${lSPDX_ID}" '{license:{id:$lID}}')"
      else
        lLIC_ENTRY="$(jq -cn --arg lNAME "${lLICENSE_TOKEN}" '{license:{name:$lNAME}}')"
      fi
      lLIC_ENTRIES_ARR+=("${lLIC_ENTRY}")
    done
    lLICENSES_JSON="$(jq -cs '.' <<<"$(printf '%s\n' "${lLIC_ENTRIES_ARR[@]}")")"

    lEXCEPTION_PROPS_JSON="[]"
    for lEXCEPTION in "${lEXCEPTIONS_ARR[@]}"; do
      lEXCEPTION_PROPS_JSON="$(jq -cn --arg lEXC "${lEXCEPTION}" --argjson lARR "${lEXCEPTION_PROPS_JSON}" '$lARR + [{name:"ema:cra:license-exception", value:$lEXC}]')"
    done

    if jq -n --arg lREF "${lBOM_REF}" --arg lSOURCE "${lSOURCE}" --arg lSUPPLIER "${lSUPPLIER}" --argjson lLICENSES "${lLICENSES_JSON}" --argjson lEXC_PROPS "${lEXCEPTION_PROPS_JSON}" \
      '{ref:$lREF, licenses:$lLICENSES, supplier:{name:$lSUPPLIER}, properties:([{name:"ema:cra:license-source", value:$lSOURCE}] + $lEXC_PROPS)}' >>"${lMAP_FILE}"; then
      lENRICHED_CNT=$((lENRICHED_CNT + 1))
      print_dot
    else
      lFAIL_CNT=$((lFAIL_CNT + 1))
    fi
  done

  # kernel modules carry no purl - they are resolved offline via modinfo on the
  # extracted module files referenced by their source path property
  mapfile -t lKMOD_COMPONENTS_ARR < <(jq -r '.components[] | select(.group == "kernel_module") | [.["bom-ref"], ([.properties[]? | select(.name | endswith(":source_path"))] | .[0].value // "")] | @tsv' "${lSBOM_JSON}")
  for lKMOD_COMPONENT in "${lKMOD_COMPONENTS_ARR[@]}"; do
    lKMOD_REF="${lKMOD_COMPONENT%%$'\t'*}"
    lKMOD_PATH="${lKMOD_COMPONENT#*$'\t'}"
    mapfile -t lRESOLVER_OUT_ARR < <(cra_resolve_kernel_module "${lKMOD_PATH}" "${LOG_DIR}")
    if [[ "${#lRESOLVER_OUT_ARR[@]}" -eq 0 ]]; then
      continue
    fi
    lSOURCE=""
    lSUPPLIER=""
    lLICENSE_TOKENS_ARR=()
    lEXCEPTIONS_ARR=()
    lLICENSE_EXPR=""
    for lRESOLVER_LINE in "${lRESOLVER_OUT_ARR[@]}"; do
      [[ "${lRESOLVER_LINE}" == source=* ]] && lSOURCE="${lRESOLVER_LINE#source=}"
      [[ "${lRESOLVER_LINE}" == supplier=* ]] && lSUPPLIER="${lRESOLVER_LINE#supplier=}"
      [[ "${lRESOLVER_LINE}" == license=* ]] && lLICENSE_TOKENS_ARR+=("${lRESOLVER_LINE#license=}")
      [[ "${lRESOLVER_LINE}" == exception=* ]] && lEXCEPTIONS_ARR+=("${lRESOLVER_LINE#exception=}")
      [[ "${lRESOLVER_LINE}" == license_expr=* ]] && lLICENSE_EXPR="${lRESOLVER_LINE#license_expr=}"
    done
    if [[ "${#lLICENSE_TOKENS_ARR[@]}" -eq 0 && -z "${lLICENSE_EXPR}" ]]; then
      continue
    fi

    lLIC_ENTRIES_ARR=()
    if [[ -n "${lLICENSE_EXPR}" ]]; then
      lLIC_ENTRY="$(jq -cn --arg lEXPR "${lLICENSE_EXPR}" '{expression:$lEXPR}')"
      lLIC_ENTRIES_ARR+=("${lLIC_ENTRY}")
    fi
    for lLICENSE_TOKEN in "${lLICENSE_TOKENS_ARR[@]}"; do
      lSPDX_ID=$(map_debian_license_shortname "${lLICENSE_TOKEN}")
      if [[ -n "${lSPDX_ID}" ]]; then
        lLIC_ENTRY="$(jq -cn --arg lID "${lSPDX_ID}" '{license:{id:$lID}}')"
      else
        lLIC_ENTRY="$(jq -cn --arg lNAME "${lLICENSE_TOKEN}" '{license:{name:$lNAME}}')"
      fi
      lLIC_ENTRIES_ARR+=("${lLIC_ENTRY}")
    done
    lLICENSES_JSON="$(jq -cs '.' <<<"$(printf '%s\n' "${lLIC_ENTRIES_ARR[@]}")")"

    lEXCEPTION_PROPS_JSON="[]"
    for lEXCEPTION in "${lEXCEPTIONS_ARR[@]}"; do
      lEXCEPTION_PROPS_JSON="$(jq -cn --arg lEXC "${lEXCEPTION}" --argjson lARR "${lEXCEPTION_PROPS_JSON}" '$lARR + [{name:"ema:cra:license-exception", value:$lEXC}]')"
    done

    if jq -n --arg lREF "${lKMOD_REF}" --arg lSOURCE "${lSOURCE}" --arg lSUPPLIER "${lSUPPLIER}" --argjson lLICENSES "${lLICENSES_JSON}" --argjson lEXC_PROPS "${lEXCEPTION_PROPS_JSON}" \
      '{ref:$lREF, licenses:$lLICENSES, supplier:{name:$lSUPPLIER}, properties:([{name:"ema:cra:license-source", value:$lSOURCE}] + $lEXC_PROPS)}' >>"${lMAP_FILE}"; then
      lENRICHED_CNT=$((lENRICHED_CNT + 1))
      print_dot
    fi
  done

  if [[ "${lENRICHED_CNT}" -eq 0 ]]; then
    print_output "[-] No package components enriched - the dependency repair and the CRA report are still generated" "no_log"
  fi

  # an empty map file keeps the merge working with zero enrichments
  [[ -f "${lMAP_FILE}" ]] || : >"${lMAP_FILE}"
  lSBOM_TMP="$(mktemp "${TMP_DIR}/f18_sbom_merge.XXXXXX")" || return 1
  if jq --slurpfile lENRICH "${lMAP_FILE}" \
    --arg lENRICH_DATE "$(date -Iseconds)" \
    --arg lMANUFACTURER "${CRA_MANUFACTURER_NAME:-}" \
    --arg lCONTACT "${CRA_MANUFACTURER_CONTACT:-}" \
    --arg lPRODUCT "${CRA_PRODUCT_NAME:-}" \
    --arg lPRODUCT_VERS "${CRA_PRODUCT_VERSION:-}" \
    '($lENRICH | INDEX(.ref)) as $lIDX |
     .properties += [ {name:"ema:cra:enrichment-date", value:$lENRICH_DATE},
                      {name:"ema:cra:scope", value:"package components and kernel modules resolvable from the extracted rootfs package databases (best-effort enrichment; the SBOM covers all components detected in the firmware)"} ] +
                    [ if $lMANUFACTURER != "" then {name:"ema:cra:manufacturer", value:$lMANUFACTURER} else empty end ] +
                    [ if $lCONTACT != "" then {name:"ema:cra:manufacturer-contact", value:$lCONTACT} else empty end ] +
                    [ if $lPRODUCT != "" then {name:"ema:cra:product", value:$lPRODUCT} else empty end ] +
                    [ if $lPRODUCT_VERS != "" then {name:"ema:cra:product-version", value:$lPRODUCT_VERS} else empty end ] |
     (.components // []) as $lCOMPONENTS |
     ($lCOMPONENTS | INDEX(.["bom-ref"])) as $by_ref |
     (reduce $lCOMPONENTS[] as $c ({}; .[$c.name] += [$c])) as $by_name |
     (.dependencies // []) as $lDEPS |
     .dependencies = [ $lDEPS[] | $by_ref[.ref] as $source | if ((.dependsOn // []) | length) > 0 then
        .dependsOn = ([ .dependsOn[] | if (type == "string") and test(".*-NO_VALID_REF-(.*)$") then
          (capture(".*-NO_VALID_REF-(?<name>.*)$").name as $name |
           ($by_name[$name] // [] | map(select(($source.group == null or .group == $source.group) and
             ($source.purl == null or .purl == null or (.purl | split("/")[0]) == ($source.purl | split("/")[0]))))) |
           if length == 1 then .[0]["bom-ref"] else "" end)
        else . end ] | map(select(. != "")))
      else . end ] |
     .components |= map(. as $lC | ($lIDX[($lC["bom-ref"] // "")] // {}) as $lE |
       $lC + (if (($lC.licenses // []) | length) > 0 then ($lE | del(.licenses)) else $lE end | del(.ref)) |
       if (($lE.supplier // null) != null) then .supplier = (if ((($lC.supplier.name // "Unknown") == "Unknown") or (($lC.supplier.name // null) == null)) then $lE.supplier else $lC.supplier end) else . end |
       if ((($lE.properties // []) | length) > 0) then .properties = (($lC.properties // []) + (if (($lC.licenses // []) | length) > 0 then [] else $lE.properties end)) else . end)' \
    "${lSBOM_JSON}" >"${lSBOM_TMP}"; then
    mv -- "${lSBOM_TMP}" "${lSBOM_OUT_JSON}"
  else
    rm -f -- "${lSBOM_TMP}"
    print_output "[-] SBOM merge failed - CRA enrichment not possible" "no_log"
    module_end_log "${FUNCNAME[0]}" 0
    return
  fi

  # Only unresolved placeholders can be removed during the merge.
  lDEP_BEFORE=$(jq -r '[.dependencies[]?.dependsOn[]? | select(type == "string" and test(".*-NO_VALID_REF-"))] | length' "${lSBOM_JSON}" 2>/dev/null || echo 0)
  lDEP_AFTER=$(jq '[.dependencies[]?.dependsOn[]?] | length' "${lSBOM_OUT_JSON}")
  lDEP_TOTAL=$(jq '[.dependencies[]?.dependsOn[]?] | length' "${lSBOM_JSON}")
  lDEP_DROPPED=$((lDEP_TOTAL - lDEP_AFTER))
  lDEP_REPAIRED=$((lDEP_BEFORE - lDEP_DROPPED))

  if [[ -f "${lVEX_SBOM}" ]]; then
    lVEX_COMP_CNT=$(jq -r '[.vulnerabilities[]?.affects[]?.ref? // empty] | unique | length' "${lVEX_SBOM}" 2>/dev/null || echo 0)
    lCVE_CNT=$(jq -r '[.vulnerabilities[]?.id? // empty] | unique | length' "${lVEX_SBOM}" 2>/dev/null || echo 0)
  fi
  if [[ "${lCVE_CNT}" -eq 0 ]] && [[ -d "${lVEX_DIR}" ]] && [[ -n "$(find "${lVEX_DIR}" -maxdepth 1 -name '*.json' 2>/dev/null | head -n1)" ]]; then
    lCVE_CNT=$(jq -s '[.[].id // empty] | unique | length' "${lVEX_DIR}"/*.json 2>/dev/null || echo 0)
    lVEX_COMP_CNT=$(jq -s '[.[].affects[]?.ref? // empty] | unique | length' "${lVEX_DIR}"/*.json 2>/dev/null || echo 0)
  fi
  if [[ "${lCVE_CNT}" -gt 0 ]] || [[ "${lVEX_COMP_CNT}" -gt 0 ]]; then
    print_output "[*] Vulnerability documentation: ${ORANGE}${lVEX_COMP_CNT}${NC} components with ${ORANGE}${lCVE_CNT}${NC} known CVEs (from F17 VEX)" "no_log"
  else
    print_output "[-] No F17 VEX results available - vulnerability documentation missing (enable F17 for CRA compliance)" "no_log"
  fi

  lCOMP_TOTAL=$(jq -r '.components | length' "${lSBOM_OUT_JSON}")
  lCOMP_PURL=$(jq -r '[.components[] | select(.purl != null)] | length' "${lSBOM_OUT_JSON}")
  lCOMP_CPE=$(jq -r '[.components[] | select(.cpe != null)] | length' "${lSBOM_OUT_JSON}")
  lCOMP_IDENTIFIER=$(jq -r '[.components[] | select(.purl != null or .cpe != null)] | length' "${lSBOM_OUT_JSON}")
  lCOMP_SUPPLIER=$(jq -r '[.components[] | select((.supplier.name? // null) != null and .supplier.name != "Unknown")] | length' "${lSBOM_OUT_JSON}")
  lCOMP_LICENSES=$(jq -r '[.components[] | select(.licenses != null)] | length' "${lSBOM_OUT_JSON}")

  write_cra_report "${lCRA_REPORT}" "${lCOMP_TOTAL}" "${lCOMP_PURL}" "${lCOMP_CPE}" "${lCOMP_IDENTIFIER}" "${lCOMP_SUPPLIER}" "${lCOMP_LICENSES}" "${lENRICHED_CNT}" "${lFAIL_CNT}" "${lSKIP_CNT}" "${lVEX_COMP_CNT}" "${lCVE_CNT}" "${lDEP_REPAIRED}" "${lDEP_DROPPED}" "${lVEX_SBOM}" "${lSBOM_OUT_JSON}"

  print_ln
  print_output "[+] Enriched ${ORANGE}${lENRICHED_CNT}${NC} package components with license and supplier data"
  if [[ "${lDEP_REPAIRED}" -gt 0 ]]; then
    print_output "[+] Repaired ${ORANGE}${lDEP_REPAIRED}${NC} dangling dependency references" "no_log"
  fi
  print_output "$(indent "$(orange "-> Download CRA enriched SBOM as JSON${NC}")")" "" "${lSBOM_OUT_JSON}"
  print_output "$(indent "$(orange "-> Download CRA compliance report${NC}")")" "" "${lCRA_REPORT}"
  if [[ "${lFAIL_CNT}" -gt 0 || "${lSKIP_CNT}" -gt 0 ]]; then
    print_output "[-] License data could not be resolved for ${ORANGE}${lFAIL_CNT}${NC} components (${ORANGE}${lSKIP_CNT}${NC} skipped) - see the CRA report" "no_log"
  fi

  write_csv_log "CRA components" "CRA enriched" "CRA purl" "CRA CPE" "CRA supplier" "CRA licenses" "CRA VEX components" "CRA CVEs"
  write_csv_log "${lCOMP_TOTAL}" "${lENRICHED_CNT}" "${lCOMP_PURL}" "${lCOMP_CPE}" "${lCOMP_SUPPLIER}" "${lCOMP_LICENSES}" "${lVEX_COMP_CNT}" "${lCVE_CNT}"

  module_end_log "${FUNCNAME[0]}" "${lENRICHED_CNT}"
}

write_cra_report() {
  local lCRA_REPORT="${1:-}"
  local lCOMP_TOTAL="${2:-0}"
  local lCOMP_PURL="${3:-0}"
  local lCOMP_CPE="${4:-0}"
  local lCOMP_IDENTIFIER="${5:-0}"
  local lCOMP_SUPPLIER="${6:-0}"
  local lCOMP_LICENSES="${7:-0}"
  local lENRICHED_CNT="${8:-0}"
  local lFAIL_CNT="${9:-0}"
  local lSKIP_CNT="${10:-0}"
  local lVEX_COMP_CNT="${11:-0}"
  local lCVE_CNT="${12:-0}"
  local lDEP_REPAIRED="${13:-0}"
  local lDEP_DROPPED="${14:-0}"
  local lVEX_SBOM="${15:-}"
  local lSBOM_JSON_REPORT="${16:-}"
  local lECO_TYPE=""
  local lECO_TOTAL=0
  local lECO_ENRICHED=0
  local lECO_NO_SUPPLIER=0
  local lECO_ARR=("deb" "apk" "rpm" "opkg" "pacman" "pypi" "binary" "exe" "files")
  local lVENDOR_COMPONENTS=""

  {
    echo "# CRA SBOM compliance report"
    echo
    echo "Generated by EMBA module F18_sbom_cra_enrichment on $(date -Iseconds)"
    echo
    echo "Regulatory reference: EU Cyber Resilience Act (Regulation (EU) 2024/2847),"
    echo "Annex I, Part II, 2(a): identification and documentation of components and"
    echo "vulnerabilities via a machine-readable SBOM covering at least the top-level"
    echo "dependencies of the product."
    echo
    echo "## Product identification"
    echo
    if [[ -n "${CRA_MANUFACTURER_NAME:-}" ]]; then
      echo "- Manufacturer: ${CRA_MANUFACTURER_NAME}"
    else
      echo "- Manufacturer: NOT RECORDED - set CRA_MANUFACTURER_NAME before using this documentation for CRA compliance"
    fi
    if [[ -n "${CRA_PRODUCT_NAME:-}" ]]; then
      echo "- Product: ${CRA_PRODUCT_NAME} ${CRA_PRODUCT_VERSION:-}"
    else
      echo "- Product: NOT RECORDED - set CRA_PRODUCT_NAME (and CRA_PRODUCT_VERSION) before using this documentation for CRA compliance"
    fi
    if [[ -n "${CRA_MANUFACTURER_CONTACT:-}" ]]; then
      echo "- Contact: ${CRA_MANUFACTURER_CONTACT}"
    fi
    echo
    echo "## Component coverage"
    echo
    echo "| Metric | Count |"
    echo "|---|---|"
    echo "| Total components | ${lCOMP_TOTAL} |"
    echo "| Components with purl | ${lCOMP_PURL} |"
    echo "| Components with CPE | ${lCOMP_CPE} |"
    echo "| Components with identifier (purl/CPE) | ${lCOMP_IDENTIFIER} |"
    echo "| Components with supplier | ${lCOMP_SUPPLIER} |"
    echo "| Components with licenses | ${lCOMP_LICENSES} |"
    echo "| Package components enriched by F18 | ${lENRICHED_CNT} |"
    echo "| Package components without resolvable license data | ${lFAIL_CNT} |"
    echo "| Package components skipped (unparsable purl) | ${lSKIP_CNT} |"
    echo "| Dependency edges repaired by F18 | ${lDEP_REPAIRED} |"
    echo "| Unmatched or ambiguous dependency edges removed | ${lDEP_DROPPED} |"
    echo
    echo "## License coverage by ecosystem"
    echo
    echo "| Ecosystem | Total | Enriched | Failed | Without supplier |"
    echo "|---|---|---|---|---|"
    for lECO_TYPE in "${lECO_ARR[@]}"; do
      if [[ "${lECO_TYPE}" == "files" ]]; then
        lECO_TOTAL=$(jq -r '[.components[] | select(.purl == null)] | length' "${lSBOM_JSON_REPORT}" 2>/dev/null || echo 0)
        lECO_ENRICHED=$(jq -r '[.components[] | select(.purl == null and .licenses != null)] | length' "${lSBOM_JSON_REPORT}" 2>/dev/null || echo 0)
        lECO_NO_SUPPLIER=$(jq -r '[.components[] | select(.purl == null) | select((.supplier.name? // "Unknown") == "Unknown")] | length' "${lSBOM_JSON_REPORT}" 2>/dev/null || echo 0)
      else
        lECO_TOTAL=$(jq -r --arg lECO "${lECO_TYPE}" '[.components[] | select(.purl != null) | select((.purl | sub("^pkg:"; "") | split("/")[0]) == $lECO)] | length' "${lSBOM_JSON_REPORT}" 2>/dev/null || echo 0)
        lECO_ENRICHED=$(jq -r --arg lECO "${lECO_TYPE}" '[.components[] | select(.purl != null) | select((.purl | sub("^pkg:"; "") | split("/")[0]) == $lECO and .licenses != null)] | length' "${lSBOM_JSON_REPORT}" 2>/dev/null || echo 0)
        lECO_NO_SUPPLIER=$(jq -r --arg lECO "${lECO_TYPE}" '[.components[] | select(.purl != null) | select((.purl | sub("^pkg:"; "") | split("/")[0]) == $lECO) | select((.supplier.name? // "Unknown") == "Unknown")] | length' "${lSBOM_JSON_REPORT}" 2>/dev/null || echo 0)
      fi
      echo "| ${lECO_TYPE} | ${lECO_TOTAL} | ${lECO_ENRICHED} | $((lECO_TOTAL - lECO_ENRICHED)) | ${lECO_NO_SUPPLIER} |"
    done
    echo
    echo "## Vendor and OS components"
    echo
    lVENDOR_COMPONENTS="$(jq -r '.components[] | select(.purl != null and .licenses == null) | [.name, (.version // ""), .purl] | @tsv' "${lSBOM_JSON_REPORT}" 2>/dev/null | sort -u || true)"
    if [[ -n "${lVENDOR_COMPONENTS}" ]]; then
      echo "The following components carry no resolvable license data - the manufacturer"
      echo "must document their license terms:"
      echo
      echo '```'
      echo "${lVENDOR_COMPONENTS}"
      echo '```'
    else
      echo "- All package components carry license data."
    fi
    echo
    echo "## Vulnerability documentation"
    echo
    if [[ "${lVEX_COMP_CNT}" -gt 0 ]] || [[ "${lCVE_CNT}" -gt 0 ]]; then
      echo "- Components with known vulnerabilities (F17 VEX): ${lVEX_COMP_CNT}"
      echo "- Documented CVEs: ${lCVE_CNT}"
      if [[ -f "${lVEX_SBOM}" ]]; then
        echo "- VEX document: ${lVEX_SBOM}"
      fi
      echo "- The SBOM documents the components; the vulnerability documentation is kept in the separate F17 VEX document (per BSI TR-03183)."
    else
      echo "- No F17 VEX results available - run F17_cve_bin_tool to document known vulnerabilities."
    fi
    echo
    echo "## Gaps"
    echo
    echo "- Components without identifier (purl/CPE): $((lCOMP_TOTAL - lCOMP_IDENTIFIER)) - untracked binaries and kernel modules are only documented by name and hash."
    echo "- Components without supplier: $((lCOMP_TOTAL - lCOMP_SUPPLIER)) - mostly untracked binaries."
    echo "- Components without license data: $((lCOMP_TOTAL - lCOMP_LICENSES)) - license data was resolved offline from the rootfs package databases and online from the distribution services where available."
    echo
    echo "## Files"
    echo
    echo "- CRA enriched SBOM: EMBA_cyclonedx_sbom_cra.json"
    echo "- Original SBOM: EMBA_cyclonedx_sbom.json"
    if [[ -f "${lVEX_SBOM}" ]]; then
      echo "- VEX document: EMBA_sbom_vex_only.json"
    fi
  } >"${lCRA_REPORT}"
}
