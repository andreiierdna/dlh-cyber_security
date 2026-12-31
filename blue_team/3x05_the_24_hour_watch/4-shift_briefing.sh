#!/bin/bash
# 4-shift_briefing.sh - join the IOC feed, the advisory, the change tickets,
# the prior shift notes and the baseline deviations into
# alerts/shift_briefing.json, the lookup reference for triage.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=brief

ADV="$ASSETS_DIR/hc_red7_advisory.md"
FEED="$ASSETS_DIR/ioc_feed.json"
TICKETS="$ASSETS_DIR/change_tickets.json"
NOTES="$ASSETS_DIR/prior_shift_notes.md"
BRUN="$WS/runtime/baseline_run.json"
for f in "$ADV" "$NOTES"; do
    [[ -s $f ]] || fail $T "missing input: $f"
done
for f in "$FEED" "$TICKETS" "$BRUN" "$WS/runtime/shift_start.json" "$WS/enriched/source_stats.json"; do
    need_json $T "$f"
done
echo "[$T] checking input files... OK"

CLUSTER=$(grep -m1 -oE 'HC-RED7' "$ADV" || true)
[[ -n $CLUSTER ]] || fail $T "advisory names no HC-RED7 cluster"
echo "[$T] cluster $CLUSTER loaded"
START_ID=$(jq -r '.advisory_cluster_id' "$WS/runtime/shift_start.json")
[[ $START_ID == "$CLUSTER" ]] || fail $T "cluster ID mismatch: advisory $CLUSTER vs shift_start $START_ID"
# Techniques as written in the advisory, first appearance order.
mapfile -t TACTICS < <(grep -oE '\bT1[0-9]{3}(\.[0-9]{3})?\b' "$ADV" | awk '!seen[$0]++')
NOTE_COUNT=$(awk '/^## Analyst Notes/{f=1; next} /^## /{f=0} f && /^- /{n++} END{print n+0}' "$ADV")
echo "[$T] tactics: ${TACTICS[*]}"
echo "[$T] advisory analyst notes: $NOTE_COUNT"

# Open items: numbered entries under "## Open Items", continuation lines joined.
OPEN_ITEMS=$(awk '
    /^## Open Items/ {f = 1; next}
    /^## / {f = 0}
    !f {next}
    /^[0-9]+\. / {if (item != "") print item; sub(/^[0-9]+\. /, ""); item = $0; next}
    /^[[:space:]]+[^[:space:]]/ && item != "" {sub(/^[[:space:]]+/, ""); item = item " " $0}
    END {if (item != "") print item}' "$NOTES" | jq -R . | jq -s .)

# Tickets whose window overlaps the evidence window are active for the shift.
jq -n --arg cluster "$CLUSTER" --argjson tactics "$(printf '%s\n' "${TACTICS[@]}" | jq -R . | jq -s .)" \
    --argjson notes "$NOTE_COUNT" --argjson open "$OPEN_ITEMS" \
    --slurpfile feed "$FEED" --slurpfile tk "$TICKETS" --slurpfile br "$BRUN" \
    --slurpfile st "$WS/enriched/source_stats.json" '
    $st[0].window as $w |
    {cluster_id: $cluster,
     cluster_tactics: $tactics,
     advisory_note_count: $notes,
     ioc_count: ($feed[0].iocs | length),
     ioc_by_type: ({ip: 0, domain: 0, hash: 0, account: 0, service_name: 0, port: 0}
        + ($feed[0].iocs | group_by(.type) | map({key: .[0].type, value: length}) | from_entries)),
     ioc_values: [$feed[0].iocs[].value | tostring],
     iocs: [$feed[0].iocs[] | {type, value: (.value | tostring), confidence}],
     active_change_tickets: [$tk[0].tickets[]
        | (.window | split("/")) as $win
        | select($win[0] <= $w.last_event and $win[1] >= $w.first_event)
        | {ticket_id, window_start: $win[0], window_end: $win[1], hosts, owner, approved_activity,
           note: (.note // null)}],
     prior_shift_open_items: $open,
     baseline_hot_hosts: $br[0].hot_hosts,
     hosts_with_deviations: $br[0].hosts_with_deviations,
     evidence_window: $w}' | write_json "$WS/alerts/shift_briefing.json"

B="$WS/alerts/shift_briefing.json"
jq -r '"[brief] IOCs: " + (.ioc_by_type | to_entries | map("\(.key)=\(.value)") | join(" ")) + " total=\(.ioc_count)",
    "[brief] active change tickets in window: \(.active_change_tickets | length)",
    "[brief] prior shift open items: \(.prior_shift_open_items | length)",
    "[brief] baseline hot hosts: \(.baseline_hot_hosts | length) (\(.baseline_hot_hosts | join(" ")))"' "$B"
echo "[$T] cluster ID cross-check: OK"
echo "[$T] shift_briefing.json written"
