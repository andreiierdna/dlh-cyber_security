#!/bin/bash
# 9-investigate_C.sh - INC-*-C read through two interfaces:
#   Part 1 CLI: the shared jq investigation -> investigations/incident_C_cli.json
#   Part 2 Wazuh export: $WAZUH_EXPORTS/incident_C_search_results.json, the
#          field mapping and exported_dashboard_workflow.json ->
#          investigations/incident_C_export.json. Its techniques are the ones
#          the export itself documents (dashboard_trace.attack_techniques),
#          not a copy of the CLI list, so Part 3 compares two readings.
#   Part 3 agreement: the two technique lists must overlap, else exit 1.
set -euo pipefail
DIR="$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=shift_env.sh
source "$DIR/shift_env.sh"
# shellcheck source=inv_lib.sh
source "$DIR/inv_lib.sh"

EXPORT="$WAZUH_EXPORTS/incident_C_search_results.json"
WORKFLOW="$WAZUH_EXPORTS/exported_dashboard_workflow.json"
MAPPING="$FIELD_MAPPING"
[[ -s $MAPPING ]] || MAPPING="$WAZUH_EXPORTS/../../3x04_assets/wazuh_exports/field_mapping.json"

inv_init inv-C C
need_json "$TAG" "$EXPORT"
need_json "$TAG" "$WORKFLOW"
need_json "$TAG" "$MAPPING"

echo "[$TAG] --- CLI investigation ---"
inv_pull_events
inv_timeline 6
inv_ioc_check
inv_baseline
inv_rules
inv_hypothesis
inv_write_finding "$WS/investigations/incident_C_cli.json" cli 4
CLI_TECH=$(jq -c '.attack_techniques' "$WS/investigations/incident_C_cli.json")
echo "[$TAG] cli: techniques=$(jq -r 'join(",")' <<< "$CLI_TECH") conf=$CONFIDENCE"

echo "[$TAG] --- Wazuh export investigation ---"
ACT_FILE="$INV_DIR/C_export_actions.txt"
: > "$ACT_FILE"
INV_START=$(now_utc)
INV_T0=$(date +%s)
HITS=$(q '.hits_total' "$EXPORT")
echo "[$TAG] reading $(basename "$EXPORT") (hits_total=$HITS)"
q -r '"[inv-C] kql: \(.query.kql)", "[inv-C] time range: \(.query.time_start) -> \(.query.time_end)",
    "[inv-C] export describes: \(.description)"' "$EXPORT"
if [[ $(q '.events | length' "$EXPORT") -eq 0 ]]; then
    echo "[$TAG] events array is empty: no @timestamp/agent.name/source.ip/destination.ip/rule.description to show"
else
    q -r '.events[:3][] | "[inv-C]   @timestamp=\(."@timestamp" // ._source."@timestamp") agent.name=\(._source.agent.name) source.ip=\(._source.source.ip) destination.ip=\(._source.destination.ip) rule.description=\(._source.rule.description)"' "$EXPORT"
fi
echo "[$TAG] field translation (3x00 schema -> Wazuh):"
q -r '.mappings[] | select(.normalized | IN("timestamp", "hostname", "src_ip", "dst_ip", "dst_port", "event_ref"))
    | "[inv-C]   \(.normalized) -> \(.wazuh)"' "$MAPPING"
FIRST_ANSWER=$(($(date +%s) - INV_T0))
mapfile -t STEPS < <(q -r '.steps[]' "$WORKFLOW")
echo "[$TAG] click path: ${#STEPS[@]} steps loaded from $(basename "$WORKFLOW")"
EXP_TECH=$(q -c '[.dashboard_trace.attack_techniques[]?] + [.description | scan("T[0-9]{4}(?:\\.[0-9]{3})?")] | unique' "$EXPORT")
EXP_REFS=$(q -c '[.events[]? | ._id // empty]' "$EXPORT")
EXP_START=$(q -r '.query.time_start' "$EXPORT")
EXP_END=$(q -r '.query.time_end' "$EXPORT")
INC_FIRST=$(jq -r '.first_seen' <<< "$INC")
INC_LAST=$(jq -r '.last_seen' <<< "$INC")
EXP_CONF=low
EXP_AMB=""
if [[ $HITS -gt 0 && $EXP_START < $INC_LAST && $EXP_END > $INC_FIRST ]]; then
    EXP_CONF=high
else
    EXP_AMB="The export (generated from $(jq -r '.generated_from' "$EXPORT")) covers $EXP_START..$EXP_END with hits_total=$HITS, while $INC_ID spans $INC_FIRST..$INC_LAST on $(jq -r '.host_list | join(",")' <<< "$INC"): the dashboard view does not contain this incident's events. Resolve by re-running the KQL against the capstone index for the incident window and hosts."
fi
EXP_HYP=$(jq -r --argjson t "$EXP_TECH" '"Export view: \(.description) via KQL \(.query.kql); \(.hits_total) hit(s); techniques \($t | join(" + "))."' "$EXPORT")
END=$(now_utc)
jq -n --arg inc "$INC_ID" --arg s "$INV_START" --arg e "$END" --argjson tta "$FIRST_ANSWER" \
    --rawfile acts "$ACT_FILE" --argjson steps "$(printf '%s\n' "${STEPS[@]}" | jq -R . | jq -s .)" \
    --argjson refs "$EXP_REFS" --argjson t "$EXP_TECH" --arg h "$EXP_HYP" --arg c "$EXP_CONF" --arg amb "$EXP_AMB" '{
    finding_id: "F-\($inc)-wazuh_export", incident_id: $inc, interface: "wazuh_export",
    investigation_start: $s, investigation_end: $e, time_to_first_answer_seconds: $tta,
    actions: ($steps + ($acts | split("\n") | map(select(length > 0)))),
    event_refs: $refs, attack_techniques: $t, hypothesis: $h, confidence: $c,
    ambiguity_notes: $amb, created_at: $e}' | write_json "$WS/investigations/incident_C_export.json"
echo "[$TAG] export: techniques=$(jq -r 'join(",")' <<< "$EXP_TECH") conf=$EXP_CONF"
echo "[$TAG] incident_C_export.json written"

echo "[$TAG] --- Agreement check ---"
SHARED=$(jq -c -n --argjson a "$CLI_TECH" --argjson b "$EXP_TECH" '$a - ($a - $b)')
IDENTICAL=$(jq -n --argjson a "$CLI_TECH" --argjson b "$EXP_TECH" '($a | sort) == ($b | sort)')
echo "[$TAG] cli techniques:    $(jq -r 'join(",")' <<< "$CLI_TECH")"
echo "[$TAG] export techniques: $(jq -r 'join(",")' <<< "$EXP_TECH")"
echo "[$TAG] shared: $(jq -r 'if length > 0 then join(",") else "none" end' <<< "$SHARED") identical=$IDENTICAL"
[[ $(jq 'length' <<< "$SHARED") -gt 0 ]] ||
    fail "$TAG" "techniques do not overlap: CLI and export readings disagree (resolve before grading)"
echo "[$TAG] techniques match: OK"
echo "[$TAG] both findings complete"
