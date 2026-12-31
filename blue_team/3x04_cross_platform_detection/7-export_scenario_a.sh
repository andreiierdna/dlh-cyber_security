#!/bin/bash
# 7-export_scenario_a.sh - investigate scenario A (credential theft chain on
# clin-ws-12) through the Wazuh export artifacts.
#
# Usage: ./7-export_scenario_a.sh
# Reads  $WAZUH_EXPORTS/scenario_a_search_results.json, scenario_a_dashboard_trace.json
#        $ASSETS_DIR/dashboard_exports/scenario_a_dashboard_summary.md
#        findings/scenario_a_cli.json (optional, for the comparison line)
# Writes findings/scenario_a_export.json (finding schema, interface wazuh_export)
#
# actions = the dashboard click path, then every step the export forced on top
# of it (a field the trace names but the documents do not carry).
# time_to_first_answer_seconds: wall clock from the first file read until the
# LSASS access is identified in the exported documents.
set -euo pipefail
export LC_ALL=C

ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
WAZUH_EXPORTS="${WAZUH_EXPORTS:-$ASSETS_DIR/wazuh_exports}"
SEARCH_EXPORT="$WAZUH_EXPORTS/scenario_a_search_results.json"
TRACE="$WAZUH_EXPORTS/scenario_a_dashboard_trace.json"
SUMMARY="$ASSETS_DIR/dashboard_exports/scenario_a_dashboard_summary.md"
CLI_FINDING=findings/scenario_a_cli.json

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

for f in "$SEARCH_EXPORT" "$TRACE" "$SUMMARY"; do [[ -s $f ]] || die "not found: $f"; done
hhmmss() { sed -E 's/^.*T([0-9:]+Z)$/\1/' <<< "$1"; }

T0=$(clock)
START=$(iso_now)
READS=1
echo "reading     : $(basename "$SEARCH_EXPORT") ($(jq '.events | length' "$SEARCH_EXPORT") events)"
echo "kql         : $(jq -r '.query.kql' "$SEARCH_EXPORT")"
echo "hits_total  : $(jq '.hits_total' "$SEARCH_EXPORT")"

CHAIN=$(jq -c '.events | map(select(._source.winlog.event_id | IN(10, 11, 3))) | sort_by(."@timestamp")' "$SEARCH_EXPORT")
jq -r '.[] | ._source as $s
    | "EID \($s.winlog.event_id | tostring | . + " " * (2 - length))      : \(."@timestamp" | sub("^.*T"; ""))  "
      + "process.name=\($s.process.name // "null")  "
      + (if $s.winlog.event_id == 10 then "event_data.SourceImage=\($s.event_data.SourceImage) TargetImage=\($s.event_data.TargetImage) GrantedAccess=\($s.event_data.GrantedAccess)"
         elif $s.winlog.event_id == 11 then "full_log=\($s.full_log)"
         else "destination.ip=\($s.event_data.DestinationIp // $s.destination.ip):\($s.event_data.DestinationPort // $s.destination.port)" end)' <<< "$CHAIN"

LSASS=$(jq -c 'map(select(._source.winlog.event_id == 10
                          and (._source.event_data.TargetImage // "" | ascii_downcase | endswith("\\lsass.exe")))) | first // empty' <<< "$CHAIN")
[[ -n $LSASS ]] || die "no EID 10 access to lsass.exe in the export"
TTFA=$(elapsed "$T0")
L_TS=$(jq -r '."@timestamp"' <<< "$LSASS")
L_PROC=$(jq -r '._source.event_data.SourceImage | split("\\") | last' <<< "$LSASS")
L_ACCESS=$(jq -r '._source.event_data.GrantedAccess' <<< "$LSASS")
DUMP=$(jq -c --arg t "$L_TS" 'map(select(._source.winlog.event_id == 11 and ."@timestamp" >= $t
                                         and (._source.event_data.TargetFilename // null) != null)) | first // empty' <<< "$CHAIN")
D_TS=$(jq -r '."@timestamp"' <<< "$DUMP")
D_FILE=$(jq -r '._source.event_data.TargetFilename' <<< "$DUMP")
NET=$(jq -c --arg t "$D_TS" 'map(select(._source.winlog.event_id == 3 and ."@timestamp" >= $t
                                        and ((._source.event_data.DestinationPort // "") | IN("445", "135", "3389", "5985", "5986"))))
                             | first // empty' <<< "$CHAIN")
N_TS=$(jq -r '."@timestamp"' <<< "$NET")
N_PROC=$(jq -r '._source.process.name' <<< "$NET")
N_IP=$(jq -r '._source.event_data.DestinationIp' <<< "$NET")
N_PORT=$(jq -r '._source.event_data.DestinationPort' <<< "$NET")

READS=$((READS + 1))
mapfile -t CLICKS < <(jq -r '.click_path[]' "$TRACE")
for step in "${CLICKS[@]}"; do act "$step"; done
EST=$(jq '.estimated_time_seconds' "$TRACE")
echo "click_path  : ${#CLICKS[@]} steps (estimated ${EST}s in a browser)"
echo "field_map   : $(jq -r '.field_name_translation | to_entries | map("\(.key) -> \(.value)") | join(", ")' "$TRACE")"

# The trace reads the accessing process from process.name; Sysmon 10 documents
# leave it null and carry the process in event_data.SourceImage instead.
if [[ $(jq -r '._source.process.name // "null"' <<< "$LSASS") == null ]]; then
    act "EID 10 process.name is null: read event_data.SourceImage / TargetImage / GrantedAccess instead"
    echo "gap         : EID 10 process.name is null, the accessing process is only in event_data.SourceImage"
fi
act "Map destination.ip $N_IP to a hostname: not in the document (agent.labels describe the source host only)"

READS=$((READS + 1))
echo "attack map  : (dashboard summary)"
# The summaries have CRLF line ends: strip the CR before testing for content.
awk '{ sub(/\r$/, "") } /^## ATT&CK Mapping/ { on = 1; next } /^## / { on = 0 } on && NF' "$SUMMARY" | sed 's/^/  /'
TECHS=$(jq -c '.attack_techniques' "$TRACE")
echo "attack      : $(jq -r 'join(" ")' <<< "$TECHS")"

HYP="$L_PROC opened lsass.exe (GrantedAccess $L_ACCESS) on $(jq -r '._source.agent.name' <<< "$LSASS") at $(hhmmss "$L_TS") and wrote $D_FILE at $(hhmmss "$D_TS"), an LSASS memory dump. At $(hhmmss "$N_TS") $N_PROC connected to $N_IP:$N_PORT over SMB, consistent with reuse of the dumped credentials for lateral movement."
FIELDS=$(jq -c '[.fields_examined[], "_id", "full_log", "event_data.SourceImage", "event_data.TargetImage", "event_data.GrantedAccess", "event_data.TargetFilename", "event_data.DestinationPort"] | unique' "$TRACE")
REFS=$(jq -c 'map(._id)' <<< "$CHAIN")

echo "elapsed     : $(elapsed "$T0") seconds, $READS file reads (first answer after ${TTFA}s)"
compare_cli "$CLI_FINDING" "$TTFA" "${#ACTIONS[@]}"
write_finding scenario_a wazuh_export "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" high
