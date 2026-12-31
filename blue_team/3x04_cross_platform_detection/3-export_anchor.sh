#!/bin/bash
# 3-export_anchor.sh - investigate the anchor SSH brute force through the Wazuh
# export artifacts (export mode: no live dashboard).
#
# Usage: ./3-export_anchor.sh
# Reads  $WAZUH_EXPORTS/anchor_search_results.json, anchor_dashboard_trace.json,
#        field_mapping.json
# Writes findings/anchor_export.json (finding schema, interface wazuh_export)
#
# actions = the dashboard click path from the trace, then any step this
# investigation had to add (discrepancies, unanswered questions).
# time_to_first_answer_seconds: wall clock from the first file read until the
# hit set and its time span are known. event_refs are the Wazuh _id values.

set -euo pipefail
export LC_ALL=C

ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
WAZUH_EXPORTS="${WAZUH_EXPORTS:-$ASSETS_DIR/wazuh_exports}"
SEARCH_EXPORT="$WAZUH_EXPORTS/anchor_search_results.json"
TRACE="$WAZUH_EXPORTS/anchor_dashboard_trace.json"
MAPPING="$WAZUH_EXPORTS/field_mapping.json"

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
# -----------------------------------------------------------------------------

for f in "$SEARCH_EXPORT" "$TRACE" "$MAPPING"; do [[ -s $f ]] || die "not found: $f"; done

T0=$(clock)
START=$(iso_now)
READS=0

echo "reading     : $SEARCH_EXPORT"
READS=$((READS + 1))
HITS=$(jq '.hits_total' "$SEARCH_EXPORT")
RETURNED=$(jq '.events | length' "$SEARCH_EXPORT")
KQL=$(jq -r '.query.kql' "$SEARCH_EXPORT")
echo "hits_total  : $HITS"
[[ $RETURNED == "$HITS" ]] || echo "returned    : $RETURNED of $HITS hits in the export"
echo "kql_query   : $KQL"
echo "time range  : $(jq -r '.query.time_start + " -> " + .query.time_end' "$SEARCH_EXPORT")"
# Export hit order is not chronological: sort before taking first and last.
read -r FIRST FIRST_IP LAST LAST_IP < <(jq -r '
    .events | sort_by(."@timestamp")
    | [first."@timestamp", first._source.source.ip, last."@timestamp", last._source.source.ip] | @tsv' "$SEARCH_EXPORT")
TTFA=$(elapsed "$T0")
echo "first event : $FIRST (source.ip $FIRST_IP)"
echo "last event  : $LAST (source.ip $LAST_IP)"
read -r SOURCES TYPES AUTH_HITS < <(jq -r '
    .events | [(map(._source.source.ip) | unique | length),
               (map(._source.agent.type) | unique | join(",")),
               (map(select(._source.user.name != null or (._source.full_log | test("Accepted|Failed password")))) | length)]
    | @tsv' "$SEARCH_EXPORT")
echo "hit sources : $SOURCES distinct source.ip, agent.type $TYPES, $AUTH_HITS authentication records"

READS=$((READS + 1))
mapfile -t CLICKS < <(jq -r '.click_path[]' "$TRACE")
EST=$(jq '.estimated_time_seconds' "$TRACE")
for step in "${CLICKS[@]}"; do act "$step"; done
echo "click_path  : ${#CLICKS[@]} steps loaded from dashboard_trace"
echo "trace time  : ${EST}s estimated for the browser click path"

# Five normalized -> Wazuh translations (src_ip -> source.ip, hostname ->
# agent.name, user -> user.name, event_ref -> _id, raw_message -> full_log),
# taken from field_mapping.json; each Wazuh field must exist in the anchor
# export (as a hit key or a _source path; user.name is present but null in
# these firewall hits).
READS=$((READS + 1))
jq -r -e --slurpfile r "$SEARCH_EXPORT" '
    def present($f): $r[0].events | any(has($f) or (._source | has($f))
        or ([._source | paths | map(tostring) | join(".")] | index([$f]) != null));
    (.mappings | map({(.normalized): .wazuh}) | add) as $m
    | ["src_ip", "hostname", "user", "event_ref", "raw_message"]
    | map({n: ., w: ($m[.] // error("field_mapping.json has no entry for \(.)"))})
    | map(if present(.w) then . else error("\(.w) does not appear in the anchor export") end)
    | to_entries[]
    | (if .key == 0 then "field map   : " else "              " end)
      + "\(.value.n | . + " " * (13 - length)) -> \(.value.w)"' \
    "$MAPPING" || die "field mapping check failed"

# The trace narrates a successful root login, but the KQL filters on
# destination.ip, which auth.log records do not carry: the exported hit set is
# firewall flows only, so the outcome cannot be confirmed from this export.
TRACE_COUNT=$(jq -r '.click_path[] | capture("Note (?<n>[0-9]+) matching") | .n' "$TRACE" | head -1)
if [[ -n $TRACE_COUNT && $TRACE_COUNT != "$HITS" ]]; then
    act "Discrepancy: trace counts $TRACE_COUNT matching events, hits_total is $HITS"
    echo "discrepancy : trace says $TRACE_COUNT events, export returned $HITS"
fi
if [[ $AUTH_HITS -eq 0 ]]; then
    act "Look for the accepted root login in the hits: none (all hits are firewall flows; the KQL on destination.ip excludes auth.log records)"
    echo "login result: not in export (0 authentication records among $HITS hits)"
    CONF=medium
    HYP="$SOURCES external IPs opened $HITS firewall-allowed TCP sessions to SSH on $(jq -r '.events[0]._source.destination.ip' "$SEARCH_EXPORT") between $FIRST and $LAST, a brute force pattern. The export holds no authentication record, so the successful root login named in the dashboard trace cannot be confirmed from this interface."
else
    CONF=high
    HYP="$SOURCES external IPs hit SSH on the target $HITS times between $FIRST and $LAST and the hits include authentication records. The pattern is a brute force with a recorded login outcome."
fi

FIELDS=$(jq -c '[.fields_examined[], "_id", "full_log", "agent.type"] | unique' "$TRACE")
REFS=$(jq -c '.events | sort_by(."@timestamp", ._id) | map(._id)' "$SEARCH_EXPORT")
TECHS=$(jq -c '.attack_techniques' "$TRACE")

echo "elapsed     : $(elapsed "$T0") seconds, $READS file reads (first answer after ${TTFA}s)"
write_finding anchor wazuh_export "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" "$CONF"
