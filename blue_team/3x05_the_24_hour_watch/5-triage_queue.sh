#!/bin/bash
# 5-triage_queue.sh - classify every alert of the shift queue (TP, FP or
# NOISE) with the 3x03 triage runner ($TRIAGE_BIN) into
# alerts/triage_log.jsonl and prove nothing is left unclassified.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=triage

Q="$WS/alerts/alert_queue.json"
B="$WS/alerts/shift_briefing.json"
LOGF="$WS/alerts/triage_log.jsonl"
need_json $T "$Q"
need_json $T "$B"
need_json $T "$WS/enriched/baseline.json"
need_json $T "$ASSETS_DIR/assets.json"
TOTAL=$(jq 'length' "$Q")
echo "[$T] alert_queue: $TOTAL alerts"
jq -r '"[triage] briefing loaded (\(.ioc_count) IOCs, \(.active_change_tickets | length) change tickets)"' "$B"
echo "[$T] invoking $TRIAGE_BIN"
echo "[$T] classifying $TOTAL alerts"

# A rerun replaces the log: one record per alert, never appended twice.
TMP=$(mktemp "$LOGF.XXXXXX")
ENRICHED_EVENTS="$ENRICHED" IOC_FEED="$ASSETS_DIR/ioc_feed.json" \
    "$TRIAGE_BIN" "$Q" "$B" "$WS/enriched/baseline.json" "$ASSETS_DIR/assets.json" "$TMP" > /dev/null ||
    { rm -f "$TMP"; fail $T "triage runner failed"; }
mv -f "$TMP" "$LOGF"

jq -e -s 'all(.[]; (.classification | IN("TP", "FP", "NOISE"))
    and (.severity | IN("critical", "high", "medium", "low"))
    and (.matches_ioc | type == "array") and (.baseline_deviation | type == "boolean")
    and (.analyst_note | length <= 200) and (.host == (.host | ascii_downcase)))' "$LOGF" > /dev/null ||
    fail $T "triage_log.jsonl has a record outside the schema"
UNCLASSIFIED=$(jq -n --slurpfile q "$Q" --slurpfile l "$LOGF" \
    '([$q[0][].alert_id] - [$l[].alert_id]) | length')
DUPES=$(jq -s '(map(.alert_id) | length) - (map(.alert_id) | unique | length)' "$LOGF")
jq -r -s --argjson u "$UNCLASSIFIED" '"[triage] TP=\(map(select(.classification == "TP")) | length)" +
    " FP=\(map(select(.classification == "FP")) | length)" +
    " NOISE=\(map(select(.classification == "NOISE")) | length) unclassified=\($u)"' "$LOGF"
[[ $UNCLASSIFIED -eq 0 ]] || fail $T "$UNCLASSIFIED alert(s) missing from triage_log.jsonl"
[[ $DUPES -eq 0 ]] || fail $T "$DUPES alert(s) classified more than once"
echo "[$T] triage_log.jsonl written"
