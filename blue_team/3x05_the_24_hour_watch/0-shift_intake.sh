#!/bin/bash
# 0-shift_intake.sh - acknowledge the shift: verify the toolchain, the prior
# project bins, the capstone pack and its context files, create the locked
# workspace layout and write runtime/shift_start.json (the shift clock).
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=intake

# --- toolchain: name and version on one line each ---------------------------
for bin in jq python3 yq sha256sum; do
    command -v "$bin" > /dev/null || fail $T "required binary not on PATH: $bin"
done
SIGMA_BIN=$(command -v sigma-cli || command -v sigma || true)
[[ -n $SIGMA_BIN ]] || fail $T "required binary not on PATH: sigma-cli (sigma)"
V_JQ=$(jq --version 2>&1 | sed 's/^jq-//')
V_PY=$(python3 --version 2>&1 | awk '{print $2}')
V_YQ=$(yq --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
V_SIGMA=$(python3 -c 'from importlib.metadata import version; print(version("sigma-cli"))' 2> /dev/null) ||
    fail $T "sigma-cli package version unreadable"
echo "[$T] jq $V_JQ OK"
echo "[$T] python3 $V_PY OK"
echo "[$T] yq $V_YQ OK"
echo "[$T] sigma-cli $V_SIGMA OK"
echo "[$T] sha256sum OK"

# --- prior project bins ------------------------------------------------------
for var in PIPELINE_BIN BASELINE_BIN; do
    [[ -f ${!var} && -x ${!var} ]] || fail $T "$var not an executable file: ${!var}"
    echo "[$T] $var OK"
done
[[ -d $CATALOG_DIR && -r $CATALOG_DIR ]] || fail $T "CATALOG_DIR not a readable directory: $CATALOG_DIR"
RULES=$(find "$CATALOG_DIR/rules/sigma" -maxdepth 1 -name '*.yml' 2> /dev/null | wc -l)
[[ $RULES -gt 0 ]] || fail $T "CATALOG_DIR has no .yml rules: $CATALOG_DIR/rules/sigma"
echo "[$T] CATALOG_DIR OK ($RULES rules)"
[[ -f $TRIAGE_BIN && -x $TRIAGE_BIN ]] || fail $T "TRIAGE_BIN not an executable file: $TRIAGE_BIN"
echo "[$T] TRIAGE_BIN OK"

# --- capstone pack -----------------------------------------------------------
[[ -d $CAPSTONE_PACK && -r $CAPSTONE_PACK && -x $CAPSTONE_PACK ]] ||
    fail $T "CAPSTONE_PACK not an accessible directory: $CAPSTONE_PACK"
[[ -n $(find "$CAPSTONE_PACK" -mindepth 1 -maxdepth 1 -print -quit) ]] || fail $T "CAPSTONE_PACK is empty"
PACK_REAL=$(cd "$CAPSTONE_PACK" && pwd -P)
echo "[$T] CAPSTONE_PACK OK"
echo "[$T]   subdirs: $(find "$PACK_REAL" -mindepth 1 -maxdepth 1 -type d -printf '%f/\n' | sort | tr '\n' ' ')"

# --- context and export files ------------------------------------------------
META=(assets.json ioc_feed.json hc_red7_advisory.md change_tickets.json prior_shift_notes.md)
for f in "${META[@]}"; do
    [[ -s $ASSETS_DIR/$f ]] || fail $T "ASSETS_DIR missing $f ($ASSETS_DIR)"
done
echo "[$T] ASSETS_DIR: ${#META[@]} meta files OK"
EXPORTS=(incident_A_search_results.json incident_B_search_results.json incident_C_search_results.json
    campaign_dashboard_summary.md)
for f in "${EXPORTS[@]}"; do
    [[ -s $WAZUH_EXPORTS/$f ]] || fail $T "WAZUH_EXPORTS missing $f ($WAZUH_EXPORTS)"
done
echo "[$T] WAZUH_EXPORTS: ${#EXPORTS[@]} export files OK"

IOC_COUNT=$(jq '.iocs | length' "$ASSETS_DIR/ioc_feed.json" 2> /dev/null) ||
    fail $T "ioc_feed.json unreadable"
[[ $IOC_COUNT -gt 0 ]] || fail $T "ioc_feed.json has no IOCs"
echo "[$T] ioc_feed.json OK ($IOC_COUNT entries)"
CLUSTER=$(grep -m1 -oE 'HC-RED7' "$ASSETS_DIR/hc_red7_advisory.md" || true)
[[ -n $CLUSTER ]] || fail $T "advisory has no HC-RED7 cluster line"
echo "[$T] advisory $CLUSTER loaded"

# --- workspace layout --------------------------------------------------------
for f in "${LAYOUT[@]}"; do
    mkdir -p "$WS/$(dirname "$f")"
    [[ -e $WS/$f ]] || : > "$WS/$f"
done
echo "[$T] workspace layout created at $WS"

STARTED=$(now_utc)
jq -n --arg id "SHIFT-$(date -u -d "$STARTED" +%Y%m%d-%H%M)" --arg host "$(hostname)" \
    --arg at "$STARTED" --arg jq "$V_JQ" --arg py "$V_PY" --arg yq "$V_YQ" --arg sigma "$V_SIGMA" \
    --arg pack "$PACK_REAL" --argjson iocs "$IOC_COUNT" --arg cluster "$CLUSTER" '{
    shift_id: $id, analyst_host: $host, started_at: $at,
    tools: {jq: $jq, python3: $py, yq: $yq, "sigma-cli": $sigma, sha256sum: "present"},
    prior_project_bins: {pipeline: true, baseline: true, catalog: true, triage: true},
    capstone_pack: $pack, ioc_feed_count: $iocs, advisory_cluster_id: $cluster,
    wazuh_exports_verified: true}' | write_json "$WS/runtime/shift_start.json"
echo "[$T] shift_start.json written"
