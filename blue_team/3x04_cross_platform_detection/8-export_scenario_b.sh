#!/bin/bash
# 8-export_scenario_b.sh - investigate scenario B (off-hours privileged logon on
# clin-ws-07) through the Wazuh export artifacts.
#
# Usage: ./8-export_scenario_b.sh
# Reads  $WAZUH_EXPORTS/scenario_b_search_results.json, scenario_b_dashboard_trace.json
#        $HANDOFF_DIR/context/asset_inventory.json (fallback only: when
#        agent.labels carries no data_classification)
#        findings/scenario_b_cli.json (optional, for the comparison line)
# Writes findings/scenario_b_export.json (finding schema, interface wazuh_export)
#
# Business hours are BUSINESS_START <= hour < BUSINESS_END UTC (default 06-18).
# time_to_first_answer_seconds: wall clock from the first file read until the
# off-hours privileged logon and the host data classification are known.
# Techniques: the trace list minus T1530 (cloud storage) unless the suspect
# PowerShell connection reaches an INTERNET destination.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
WAZUH_EXPORTS="${WAZUH_EXPORTS:-$ASSETS_DIR/wazuh_exports}"
BUSINESS_START="${BUSINESS_START:-6}"
BUSINESS_END="${BUSINESS_END:-18}"
SEARCH_EXPORT="$WAZUH_EXPORTS/scenario_b_search_results.json"
TRACE="$WAZUH_EXPORTS/scenario_b_dashboard_trace.json"
INVENTORY="$HANDOFF_DIR/context/asset_inventory.json"
CLI_FINDING=findings/scenario_b_cli.json

die() { echo "error: $*" >&2; exit 1; }

# --- finding writer (identical in tasks 2-9) ---------------------------------
ACTIONS=()
act() { ACTIONS+=("$1"); }
clock() { date +%s.%N; }
iso_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
elapsed() { awk -v a="$1" -v b="$(clock)" 'BEGIN { printf "%d", b - a + 0.5 }'; }
# write_finding SCENARIO INTERFACE START TTFA FIELDS REFS TECHNIQUES HYPOTHESIS CONFIDENCE
# FIELDS, REFS and TECHNIQUES are JSON arrays; ACTIONS supplies the action list.
write_finding() {
    local out="findings/${1}_${2#wazuh_}.json" now
    now=$(iso_now)
    mkdir -p findings
    printf '%s\n' "${ACTIONS[@]}" | jq -R . | jq -s \
        --arg s "$1" --arg i "$2" --arg start "$3" --arg fin "$now" --argjson ttfa "$4" \
        --argjson fields "$5" --argjson refs "$6" --argjson techs "$7" \
        --arg hyp "$8" --arg conf "$9" '
        def check(c; msg): if c then . else error(msg) end;
        check($s | IN("anchor", "scenario_a", "scenario_b", "scenario_c"); "bad scenario_id \($s)")
        | check($i | IN("cli", "wazuh_export"); "bad interface \($i)")
        | check($conf | IN("low", "medium", "high"); "bad confidence \($conf)")
        | check(length <= 20; "\(length) actions, max 20")
        | check([$hyp | scan("[.!?](\\s|$)")] | length <= 2; "hypothesis exceeds 2 sentences")
        | {finding_id: ($s + "_" + $i), scenario_id: $s, interface: $i,
           investigation_start: $start, investigation_end: $fin,
           time_to_first_answer_seconds: $ttfa, actions: .,
           fields_touched: $fields, event_refs: $refs, attack_techniques: $techs,
           hypothesis: $hyp, confidence: $conf, created_at: $fin}' > "$out.tmp"
    mv "$out.tmp" "$out"
    echo "finding     : $out written"
}
# compare_cli CLI_FINDING EXPORT_TTFA EXPORT_ACTIONS: delta line against the CLI finding.
compare_cli() {
    if [[ ! -s $1 ]]; then
        echo "delta_vs_cli: n/a ($1 not found, run the CLI task first)"
        return
    fi
    jq -r --argjson t "$2" --argjson a "$3" '
        (.time_to_first_answer_seconds) as $c | ($t - $c) as $d
        | "delta_vs_cli: \(if $d < 0 then "\(-$d) seconds faster via export"
                           elif $d > 0 then "\($d) seconds slower via export"
                           else "same time" end) (cli \($c)s, export \($t)s; actions cli \(.actions | length), export \($a))"' "$1"
}
# -----------------------------------------------------------------------------

for f in "$SEARCH_EXPORT" "$TRACE"; do [[ -s $f ]] || die "not found: $f"; done
hhmmss() { sed -E 's/^.*T([0-9:]+Z)$/\1/' <<< "$1"; }

T0=$(clock)
START=$(iso_now)
READS=1
EVENTS=$(jq -c '.events | sort_by(."@timestamp")' "$SEARCH_EXPORT")
echo "reading     : $(basename "$SEARCH_EXPORT") ($(jq 'length' <<< "$EVENTS") events)"
jq -r '.[] | ._source | "  \(."@timestamp")  agent.name=\(.agent.name)  winlog.event_id=\(.winlog.event_id)  user.name=\(.user.name // "null")"' <<< "$EVENTS"

PRIV=$(jq -c 'map(select(._source.winlog.event_id == 4672)) | first // empty' <<< "$EVENTS")
[[ -n $PRIV ]] || die "no 4672 document in the export"
HOST=$(jq -r '._source.agent.name' <<< "$PRIV")
USER_NAME=$(jq -r '._source.user.name' <<< "$PRIV")
P_TS=$(jq -r '."@timestamp"' <<< "$PRIV")
LOGON=$(jq -c --arg u "$USER_NAME" --arg t "$P_TS" \
    'map(select(._source.winlog.event_id == 4624 and ._source.user.name == $u and ."@timestamp" <= $t)) | last // empty' <<< "$EVENTS")
[[ -n $LOGON ]] || die "no 4624 for $USER_NAME before the privilege assignment"
G_TS=$(jq -r '."@timestamp"' <<< "$LOGON")
G_TYPE=$(jq -r '._source.event_data.LogonType // "?"' <<< "$LOGON")
G_SRC=$(jq -r '._source.source.ip // "?"' <<< "$LOGON")
echo "host        : $HOST (from agent.name)"
echo "user        : $USER_NAME (from user.name)"

# Data classification: agent.labels first; the inventory only as a fallback.
LABELS=$(jq -c '._source.agent.labels // {}' <<< "$PRIV")
DCLASS=$(jq -r '.data_classification // empty' <<< "$LABELS")
if [[ -n $DCLASS ]]; then
    echo "data_class  : $DCLASS (from agent.labels, resolved without fallback)"
    FALLBACK=no
else
    READS=$((READS + 1))
    [[ -s $INVENTORY ]] || die "agent.labels has no data_classification and $INVENTORY is missing"
    DCLASS=$(jq -r --arg h "$HOST" 'first(.assets[] | select(.hostname == $h) | .data_classification) // "unknown"' "$INVENTORY")
    echo "data_class  : $DCLASS (agent.labels has $(jq -r 'keys | join(",")' <<< "$LABELS") but no data_classification: fallback to asset_inventory.json)"
    FALLBACK=yes
fi
G_HOUR=$((10#$(sed -E 's/^.*T([0-9]{2}).*$/\1/' <<< "$G_TS")))
OFF_HOURS=no
(( G_HOUR < BUSINESS_START || G_HOUR >= BUSINESS_END )) && OFF_HOURS=yes
TTFA=$(elapsed "$T0")
WINDOW=$(printf '%02d:00-%02d:00' "$BUSINESS_START" "$BUSINESS_END")
if [[ $OFF_HOURS == yes ]]; then
    echo "off_hours   : $(hhmmss "$G_TS" | cut -c1-5)Z outside $WINDOW window"
else
    echo "off_hours   : no ($(hhmmss "$G_TS") inside $WINDOW)"
fi
PRIVS=$(jq -r '._source.event_data.PrivilegeList // "" | [scan("Se[A-Za-z]+")] | join(" ")' <<< "$PRIV")
PROC=$(jq -c --arg t "$G_TS" 'map(select(._source.winlog.event_id == 1 and ."@timestamp" >= $t
                                         and (._source.process.name // "" | test("^(powershell|pwsh)\\.exe$"; "i")))) | first // empty' <<< "$EVENTS")
X_CMD=$(jq -r '._source.event_data.CommandLine // "-"' <<< "$PROC")
CONN=$(jq -c --arg p "$(jq -r '._source.process.name' <<< "$PROC")" --arg t "$(jq -r '."@timestamp"' <<< "$PROC")" \
    'map(select(._source.winlog.event_id == 3 and ._source.process.name == $p and ."@timestamp" >= $t)) | first // empty' <<< "$EVENTS")
C_DEST=$(jq -r '"\(._source.event_data.DestinationIp):\(._source.event_data.DestinationPort)"' <<< "$CONN")
echo "EID 4672    : $PRIVS at $(hhmmss "$P_TS")"
echo "EID 1       : $X_CMD"
echo "EID 3       : $C_DEST (destination.zone $(jq -r '._source.destination.zone // "null"' <<< "$CONN"))"

READS=$((READS + 1))
mapfile -t CLICKS < <(jq -r '.click_path[]' "$TRACE")
for step in "${CLICKS[@]}"; do act "$step"; done
echo "click_path  : ${#CLICKS[@]} steps (estimated $(jq '.estimated_time_seconds' "$TRACE")s in a browser)"
TRACE_KQL=$(jq -r '.click_path[] | select(startswith("Type KQL: ")) | sub("^Type KQL: "; "")' "$TRACE")
if [[ -n $TRACE_KQL && $TRACE_KQL != "$(jq -r '.query.kql' "$SEARCH_EXPORT")" ]]; then
    act "Discrepancy: the click path types $TRACE_KQL but the export query is $(jq -r '.query.kql' "$SEARCH_EXPORT")"
    echo "discrepancy : click path KQL omits EID 3; the export query includes it"
fi
if [[ $FALLBACK == yes ]]; then
    act "Fallback: agent.labels has no data_classification; look up $HOST in asset_inventory.json -> $DCLASS"
fi
# Sysmon 3 documents leave destination.ip null: the target is only in
# event_data, and naming it takes the inventory.
if [[ $(jq -r '._source.destination.ip // "null"' <<< "$CONN") == null && -s $INVENTORY ]]; then
    C_HOST=$(jq -r --arg ip "${C_DEST%%:*}" 'first(.assets[] | select(.ip == $ip) | "\(.hostname) (\(.data_classification))") // "unknown"' "$INVENTORY")
    act "destination.ip is null in the EID 3 document: read event_data.DestinationIp ${C_DEST%%:*} and name it in asset_inventory.json -> $C_HOST"
    echo "destination : ${C_DEST%%:*} = $C_HOST (event_data + inventory; destination.ip is null)"
    C_DEST="$C_HOST:${C_DEST##*:}"
fi

INTERNET=0
[[ -n $CONN ]] && INTERNET=$(jq '[select(._source.destination.zone == "INTERNET")] | length' <<< "$CONN")
TECHS=$(jq -c --argjson internet "$INTERNET" '.attack_techniques | map(select(. != "T1530" or $internet > 0))' "$TRACE")
if [[ $(jq length <<< "$TECHS") -lt $(jq '.attack_techniques | length' "$TRACE") ]]; then
    act "Drop T1530 from the trace mapping: the PowerShell connection stays internal (no INTERNET destination)"
fi
echo "attack      : $(jq -r 'join(" ")' <<< "$TECHS")"

TIMING="outside business hours"
[[ $OFF_HOURS == yes ]] || TIMING="during business hours"
HYP="$USER_NAME logged on to $DCLASS workstation $HOST (LogonType $G_TYPE from $G_SRC) at $(hhmmss "$G_TS"), $TIMING, received $PRIVS and ran $X_CMD, which connected to $C_DEST. The account is authorized for EHR access, but the timing and the execution policy bypass make this a probable misuse of valid privileged credentials that must be escalated."
FIELDS='["agent.name","agent.labels","user.name","winlog.event_id","@timestamp","source.ip","event_data.LogonType","event_data.PrivilegeList","process.name","event_data.CommandLine","event_data.DestinationIp","destination.zone","_id"]'
REFS=$(jq -c --arg u "$USER_NAME" --arg p "$(jq -r '._source.process.name' <<< "$PROC")" \
    'map(select(._source.user.name == $u or (._source.process.name == $p and (._source.winlog.event_id | IN(1, 3))))) | map(._id)' <<< "$EVENTS")

echo "elapsed     : $(elapsed "$T0") seconds, $READS file reads (first answer after ${TTFA}s)"
compare_cli "$CLI_FINDING" "$TTFA" "${#ACTIONS[@]}"
write_finding scenario_b wazuh_export "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" medium
