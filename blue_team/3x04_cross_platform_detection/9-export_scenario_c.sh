#!/bin/bash
# 9-export_scenario_c.sh - investigate scenario C (medical IoT egress from
# med-mri-02) through the Wazuh export artifacts.
#
# Usage: ./9-export_scenario_c.sh
# Reads  $WAZUH_EXPORTS/scenario_c_search_results.json, scenario_c_dashboard_trace.json
#        $HANDOFF_DIR/context/network_zones.json (fallback only: when
#        source.zone is not populated)
#        findings/scenario_c_cli.json (optional, for the comparison line)
# Writes findings/scenario_c_export.json (finding schema, interface wazuh_export)
#
# Beacons are the firewall documents (agent.type firewall); IDS documents on
# the same pair are reported apart. time_to_first_answer_seconds: wall clock
# from the first file read until the beacon pattern and the source zone are known.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
WAZUH_EXPORTS="${WAZUH_EXPORTS:-$ASSETS_DIR/wazuh_exports}"
SEARCH_EXPORT="$WAZUH_EXPORTS/scenario_c_search_results.json"
TRACE="$WAZUH_EXPORTS/scenario_c_dashboard_trace.json"
ZONES="$HANDOFF_DIR/context/network_zones.json"
CLI_FINDING=findings/scenario_c_cli.json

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
hhmm() { sed -E 's/^.*T([0-9]{2}:[0-9]{2}).*$/\1Z/' <<< "$1"; }

T0=$(clock)
START=$(iso_now)
READS=1
EVENTS=$(jq -c '.events | sort_by(."@timestamp")' "$SEARCH_EXPORT")
echo "reading     : $(basename "$SEARCH_EXPORT") ($(jq length <<< "$EVENTS") events)"
jq -r '.[] | ._source | "  \(."@timestamp")  \(.agent.type | . + " " * (14 - length)) \(.source.ip) [\(.source.zone // "null")] -> \(.destination.ip):\(.destination.port)  \(.full_log | .[:70])"' <<< "$EVENTS"

read -r SRC DST DPORT < <(jq -r 'first._source | [.source.ip, .destination.ip, .destination.port] | @tsv' <<< "$EVENTS")
echo "src_ip      : $SRC"
echo "dst_ip      : $DST:$DPORT"

FLOWS=$(jq -c 'map(select(._source.agent.type == "firewall"))' <<< "$EVENTS")
jq -r '. as $f | range(0; length) as $i | $f[$i]
    | "beacon_\($i + 1)    : \(."@timestamp")  bytes_out \(._source.event_data.bytes_out // "?")"
      + (if $i == 0 then "" else "  (\(((."@timestamp" | fromdate) - ($f[$i - 1]."@timestamp" | fromdate)) / 60 | round) min interval)" end)' <<< "$FLOWS"
read -r N_FLOWS F_FIRST F_LAST TOTAL_OUT INTERVALS < <(jq -r '
    [length, first."@timestamp", last."@timestamp", (map(._source.event_data.bytes_out // "0" | tonumber) | add),
     ([range(1; length) as $i | ((.[$i]."@timestamp" | fromdate) - (.[$i - 1]."@timestamp" | fromdate)) / 60 | round]
      | unique | map(tostring) | join(","))] | @tsv' <<< "$FLOWS")
ALERTS=$(jq -r 'map(select(._source.agent.type != "firewall") | "\(."@timestamp") \(._source.rule.description)") | join("; ")' <<< "$EVENTS")
[[ -n $ALERTS ]] && echo "ids alert   : $ALERTS"

ZONE=$(jq -r 'map(._source.source.zone // empty) | unique | join(",")' <<< "$EVENTS")
if [[ -n $ZONE ]]; then
    echo "src_zone    : $ZONE (from source.zone, immediately available)"
    FALLBACK=no
else
    READS=$((READS + 1))
    [[ -s $ZONES ]] || die "source.zone is empty and $ZONES is missing"
    ZONE=$(jq -r --arg ip "$SRC" '
        def ip2n: split(".") | map(tonumber) | .[0] * 16777216 + .[1] * 65536 + .[2] * 256 + .[3];
        [.zones[] | .zone_id as $z | .cidrs[]
         | (split("/")) as [$net, $len] | pow(2; 32 - ($len | tonumber)) as $size
         | select((($ip | ip2n) / $size | floor) == (($net | ip2n) / $size | floor))
         | {zone: $z, len: ($len | tonumber)}] | max_by(.len) | .zone // "unknown"' "$ZONES")
    echo "src_zone    : $ZONE (source.zone empty: fallback to network_zones.json)"
    FALLBACK=yes
fi
DST_ZONE=$(jq -r 'map(._source.destination.zone // empty) | unique | join(",")' <<< "$EVENTS")
TTFA=$(elapsed "$T0")

READS=$((READS + 1))
mapfile -t CLICKS < <(jq -r '.click_path[]' "$TRACE")
for step in "${CLICKS[@]}"; do act "$step"; done
echo "click_path  : ${#CLICKS[@]} steps (estimated $(jq '.estimated_time_seconds' "$TRACE")s in a browser)"
[[ $FALLBACK == yes ]] && act "Fallback: source.zone empty; resolve $SRC in network_zones.json -> $ZONE"

# Hold the trace narrative against the documents: flow count and byte trend.
TRACE_FLOWS=$(jq -r '.click_path[] | capture("Note (?<n>[0-9]+) matching flows") | .n' "$TRACE" | head -1)
if [[ -n $TRACE_FLOWS ]]; then
    act "Count check: trace notes $TRACE_FLOWS flows; export holds $N_FLOWS firewall flows + $(( $(jq length <<< "$EVENTS") - N_FLOWS )) IDS alert (hits_total $(jq '.hits_total' "$SEARCH_EXPORT"))"
fi
INCREASING=$(jq -r '[.[] | ._source.event_data.bytes_out // "0" | tonumber] | . as $b
                    | [range(1; length) | $b[.] > $b[. - 1]] | all' <<< "$FLOWS")
BYTES=$(jq -r '[.[] | ._source.event_data.bytes_out // "0" | tonumber | . / 1024 | round | tostring + "KB"] | join(", ")' <<< "$FLOWS")
if [[ $INCREASING != true ]] && jq -e '.click_path | any(test("increasing"))' "$TRACE" > /dev/null; then
    act "Discrepancy: trace claims bytes_out increasing per flow; documents show $BYTES"
    echo "discrepancy : trace says bytes_out increases; documents show $BYTES"
fi

TECHS=$(jq -c '.attack_techniques' "$TRACE")
echo "attack      : $(jq -r 'join(" ")' <<< "$TECHS")"
PERIOD="every $INTERVALS minutes"
[[ $INTERVALS == *,* ]] && PERIOD="at irregular intervals ($INTERVALS min)"
HYP="$SRC ($ZONE zone) made $N_FLOWS firewall-allowed connections to $DST:$DPORT ($DST_ZONE) $PERIOD from $(hhmm "$F_FIRST") to $(hhmm "$F_LAST"), sending $((TOTAL_OUT / 1024)) KB in total, and the IDS flagged the segment. A medical device must never reach the internet directly, so this is C2 beaconing with probable data exfiltration."
FIELDS=$(jq -c '[.fields_examined[], "source.zone", "destination.zone", "event_data.bytes_out", "full_log", "agent.type", "rule.description", "_id"] | unique' "$TRACE")
REFS=$(jq -c 'map(._id)' <<< "$EVENTS")

echo "elapsed     : $(elapsed "$T0") seconds, $READS file reads (first answer after ${TTFA}s)"
compare_cli "$CLI_FINDING" "$TTFA" "${#ACTIONS[@]}"
write_finding scenario_c wazuh_export "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" high
