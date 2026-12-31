#!/bin/bash
# 2-cli_anchor.sh - investigate the anchor SSH brute force with CLI tools only.
#
# Usage: ./2-cli_anchor.sh
# Reads  $ASSETS_DIR/anchor_event.json
#        $HANDOFF_DIR/data/enriched_events.json (NDJSON, one event per line)
#        $CATALOG_DIR/rules/sigma/001_ssh_brute_force.yml (optional)
# Writes findings/anchor_cli.json (finding schema, interface cli)
#
# Scope: events inside the anchor window (inclusive) whose src_ip is one of the
# attacker IPs and whose hostname or dst_ip is the target. grep -F only narrows
# the 400 MB file to lines containing an attacker IP; jq applies the filter.
# time_to_first_answer_seconds: wall clock from the first command until the
# scoped query has answered "did the brute force succeed".
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
CATALOG_DIR="${CATALOG_DIR:-$HOME/3x02_package/detection_catalog}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
EVENTS="$HANDOFF_DIR/data/enriched_events.json"
ANCHOR="$ASSETS_DIR/anchor_event.json"
RULE="$CATALOG_DIR/rules/sigma/001_ssh_brute_force.yml"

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

[[ -s $ANCHOR ]] || die "not found: $ANCHOR"
[[ -s $EVENTS ]] || die "not found: $EVENTS"
SCOPE=$(mktemp)
trap 'rm -f "$SCOPE"' EXIT

T0=$(clock)
START=$(iso_now)

echo "reading     : $ANCHOR"
act "jq '{target_host, target_ip, time_window, attacker_ips}' anchor_event.json"
HOST=$(jq -r '.target_host' "$ANCHOR")
IP=$(jq -r '.target_ip' "$ANCHOR")
WSTART=$(jq -r '.time_window.start' "$ANCHOR")
WEND=$(jq -r '.time_window.end' "$ANCHOR")
ATTACKERS=$(jq -c '.attacker_ips' "$ANCHOR")
echo "host        : $HOST ($IP)"
echo "window      : $WSTART -> $WEND"
echo "attacker ips: $(jq -r '.attacker_ips | join(" ")' "$ANCHOR")"

act "grep -F -e <attacker ips> enriched_events.json | jq -c 'select(window and src_ip in attacker_ips and (hostname == \"$HOST\" or dst_ip == \"$IP\"))' > scope"
mapfile -t patterns < <(jq -r '.attacker_ips[] | "\"" + . + "\""' "$ANCHOR")
grep -F "${patterns[@]/#/-e}" "$EVENTS" |
    jq -c --arg s "$WSTART" --arg e "$WEND" --arg h "$HOST" --arg ip "$IP" \
        --argjson ips "$ATTACKERS" '
        select(.timestamp >= $s and .timestamp <= $e
               and (.src_ip as $x | $ips | index($x))
               and (.hostname == $h or .dst_ip == $ip))' > "$SCOPE" || true
MATCHED=$(wc -l < "$SCOPE")
[[ $MATCHED -gt 0 ]] || die "no event matches the anchor scope"

act "jq -s 'count firewall flows, failed and accepted logins' scope"
BREAKDOWN=$(jq -rs '
    (map(select(.source_type == "firewall")) | length) as $flows
    | (map(select(.event_category == "authentication" and .event_outcome == "failure")) | length) as $fail
    | (map(select(.event_category == "authentication" and .event_outcome == "success")) | length) as $ok
    | "\($flows) firewall flows to :22, \($fail) failed logins, \($ok) accepted"' "$SCOPE")
echo "matched     : $MATCHED events in enriched_events.json ($BREAKDOWN)"

act "jq -s 'sort_by(.timestamp) | first, last' scope"
FIRST=$(jq -rs 'sort_by(.timestamp) | first | .timestamp' "$SCOPE")
LAST=$(jq -rs 'sort_by(.timestamp) | last | .timestamp' "$SCOPE")
echo "first event : $FIRST"
echo "last event  : $LAST"

act "jq 'select(event_category == \"authentication\" and event_outcome == \"success\")' scope"
SUCCESS=$(jq -c 'select(.event_category == "authentication" and .event_outcome == "success")' "$SCOPE" |
    jq -s 'sort_by(.timestamp) | first // empty')
TTFA=$(elapsed "$T0")
if [[ -n $SUCCESS ]]; then
    echo "success     : $(jq -r '"\(.user) from \(.src_ip) at \(.timestamp)"' <<< "$SUCCESS")"
else
    echo "success     : none in window"
fi

act "jq -s 'failed logins: distinct user, src_ip, first/last timestamp' scope"
read -r FAILS USERS SOURCES FAIL_FIRST FAIL_LAST < <(jq -rs '
    map(select(.event_category == "authentication" and .event_outcome == "failure"))
    | [length, (map(.user) | unique | length), (map(.src_ip) | unique | length),
       (min_by(.timestamp).timestamp // "-"), (max_by(.timestamp).timestamp // "-")] | @tsv' "$SCOPE")
echo "failures    : $FAILS from $SOURCES IPs against $USERS accounts ($FAIL_FIRST -> $FAIL_LAST)"

RULE_TAGS="-"
if [[ -f $RULE ]]; then
    act "yq '.logsource, .detection' 001_ssh_brute_force.yml"
    RULE_TAGS=$(yq -r '[.tags[] | select(test("^attack\\.t[0-9]")) | sub("^attack\\."; "") | upcase] | join(" ")' "$RULE")
    echo "rule        : 001_ssh_brute_force ($RULE_TAGS)"
    yq '{"logsource": .logsource, "detection": .detection}' "$RULE" | sed 's/^/  /'
fi

# One account targeted from the sources = password guessing (T1110.001); the
# same few passwords across many accounts = password spraying (T1110.003).
if [[ $USERS -ge 3 ]]; then TECHS='["T1110.003"]'; else TECHS='["T1110.001"]'; fi
if [[ -n $SUCCESS ]]; then
    read -r OK_USER OK_IP OK_TS < <(jq -r '[.user, .src_ip, .timestamp] | @tsv' <<< "$SUCCESS")
    HYP="$SOURCES external IPs made $FAILS failed SSH logins against $USERS accounts on $HOST between $FAIL_FIRST and $FAIL_LAST, then $OK_IP logged in as $OK_USER at $OK_TS. This is a successful credential attack on a CRITICAL PHI database server and the $OK_USER session must be treated as hostile."
    CONF=high
else
    HYP="$SOURCES external IPs made $FAILS failed SSH logins against $USERS accounts on $HOST between $FAIL_FIRST and $FAIL_LAST. No successful login follows in the window, so the attack is unconfirmed beyond the attempts."
    CONF=medium
fi
FIELDS='["timestamp","src_ip","dst_ip","dst_port","hostname","source_type","event_category","event_outcome","user","record_id"]'
REFS=$(jq -s 'sort_by(.timestamp, .record_id) | map(.record_id)' "$SCOPE")

echo "elapsed     : $(elapsed "$T0") seconds, ${#ACTIONS[@]} commands (first answer after ${TTFA}s)"
write_finding anchor cli "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" "$CONF"
