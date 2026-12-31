#!/bin/bash
# 0-tool_check.sh - verify the CLI toolkit, the environment, the upstream
# handoff directories and the Wazuh export set before the evaluation week.
#
# Usage: ./0-tool_check.sh
# Reads  $HANDOFF_DIR/data/enriched_events.json, $CATALOG_DIR/rules/sigma/
#        $ASSETS_DIR/anchor_event.json, $ASSETS_DIR/wazuh_exports/
# Exit status is non-zero when any check fails; every check is still run so
# one invocation reports every problem.
set -uo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
CATALOG_DIR="${CATALOG_DIR:-$HOME/3x02_package/detection_catalog}"
TRIAGE_PKG="${TRIAGE_PKG:-$HOME/3x03_package/triage_package}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
WAZUH_EXPORTS="${WAZUH_EXPORTS:-$ASSETS_DIR/wazuh_exports}"

FAILED=0
line() { printf '%-13s : %s\n' "$1" "$2"; }
fail() { line "$1" "FAIL ($2)"; FAILED=1; }

# Version of one tool, empty when it cannot be determined.
tool_version() {
    case $1 in
        jq)        jq --version 2>/dev/null | sed 's/^jq-//' ;;
        yq)        yq --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 ;;
        python3)   python3 --version 2>/dev/null | awk '{print $2}' ;;
        # sigma-cli is a Python entry point: read the package metadata instead of
        # "sigma version", which queries pypi.org and stalls without network.
        sigma-cli) python3 -c 'from importlib.metadata import version; print(version("sigma-cli"))' 2>/dev/null ||
                   timeout 20 sigma version 2>/dev/null | awk 'NR == 1 {print $1}' ;;
        xmllint)   xmllint --version 2>&1 | grep -oE 'version [0-9]+' | awk '{print $2}' ;;
        curl)      curl --version 2>/dev/null | awk 'NR == 1 {print $2}' ;;
    esac
}

for tool in jq yq python3 sigma-cli xmllint curl; do
    binary=$tool
    [[ $tool == sigma-cli ]] && binary=sigma
    if ! command -v "$binary" > /dev/null; then
        fail "$tool" "not on PATH"
        continue
    fi
    version=$(tool_version "$tool")
    if [[ -n $version ]]; then line "$tool" "$version"; else fail "$tool" "version unreadable"; fi
done

for var in HANDOFF_DIR BASELINE_PKG CATALOG_DIR TRIAGE_PKG ASSETS_DIR; do
    [[ -d ${!var} ]] || fail "$var" "not a directory: ${!var}"
done

EVENTS="$HANDOFF_DIR/data/enriched_events.json"
if [[ -s $EVENTS ]]; then
    line handoff "ok (enriched_events.json present)"
else
    fail handoff "missing or empty: $EVENTS"
fi

shopt -s nullglob
rules=("$CATALOG_DIR"/rules/sigma/*.yml)
shopt -u nullglob
if [[ -d $CATALOG_DIR/rules/sigma && ${#rules[@]} -gt 0 ]]; then
    line catalog "ok (${#rules[@]} sigma rules)"
else
    fail catalog "no sigma rules in $CATALOG_DIR/rules/sigma"
fi

missing=()
for f in field_mapping.json index_metadata.json \
         {anchor,scenario_a,scenario_b,scenario_c}_search_results.json \
         {anchor,scenario_a,scenario_b,scenario_c}_dashboard_trace.json; do
    [[ -s $WAZUH_EXPORTS/$f ]] && jq empty "$WAZUH_EXPORTS/$f" 2> /dev/null || missing+=("$f")
done
if [[ ${#missing[@]} -eq 0 ]]; then
    line wazuh_exports "ok (field_mapping, index_metadata, 4 search_results, 4 dashboard_traces)"
else
    fail wazuh_exports "missing or invalid: ${missing[*]}"
fi

# Anchor: at least one enriched event on the target host (by name or IP) inside
# the anchor window. grep only narrows the 400 MB file; jq makes the decision.
ANCHOR="$ASSETS_DIR/anchor_event.json"
if [[ -s $ANCHOR && -s $EVENTS ]]; then
    host=$(jq -r '.target_host' "$ANCHOR")
    ip=$(jq -r '.target_ip // empty' "$ANCHOR")
    start=$(jq -r '.time_window.start' "$ANCHOR")
    end=$(jq -r '.time_window.end' "$ANCHOR")
    matched=$(grep -F -e "\"$host\"" ${ip:+-e "\"$ip\""} "$EVENTS" |
        jq -c --arg h "$host" --arg ip "$ip" --arg s "$start" --arg e "$end" \
            'select(.timestamp >= $s and .timestamp <= $e
                    and (.hostname == $h or ($ip != "" and .dst_ip == $ip)))' | wc -l)
    if [[ $matched -gt 0 ]]; then
        line anchor "ok ($host matched in enriched_events.json, $matched events in $start..$end)"
    else
        fail anchor "no event for $host in $start..$end"
    fi
else
    fail anchor "cannot read $ANCHOR or $EVENTS"
fi

if [[ $FAILED -eq 0 ]]; then
    line "all checks" passed
else
    line "all checks" FAILED
fi
exit $FAILED
