#!/bin/bash
# 1-run_pipeline.sh - run the 3x00 pipeline ($PIPELINE_BIN) on the capstone
# pack into enriched/, log it to runtime/pipeline_run.log and record the run
# in runtime/pipeline_run.json.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=pipeline

need_json $T "$WS/runtime/shift_start.json"
echo "[$T] intake check: OK"
OUT="$WS/enriched"
LOG="$WS/runtime/pipeline_run.log"
VERSION=$("$PIPELINE_BIN" --version 2> /dev/null || echo unknown)
echo "[$T] invoking $PIPELINE_BIN"
echo "[$T] input: $CAPSTONE_PACK"
echo "[$T] output: $OUT/"

STARTED=$(now_utc)
SECONDS=0
set +e
PIPELINE_WORK="$SHIFT_WORK" "$PIPELINE_BIN" "$CAPSTONE_PACK" "$OUT/" 2>&1 | tee "$LOG" |
    while IFS= read -r line; do
        [[ $line == stage\ * ]] && echo "[$T] $line"
    done
RC=${PIPESTATUS[0]}
set -e
DURATION=$SECONDS
ENDED=$(now_utc)
[[ $RC -eq 0 ]] || fail $T "pipeline exited $RC (see $LOG)"
echo "[$T] duration ${DURATION}s"

for pair in "enriched_events.jsonl enriched_events.json" "timeline.jsonl timeline_index.json" \
    "source_stats.json source_stats.json"; do
    read -r a b <<< "$pair"
    [[ -s $OUT/$a || -s $OUT/$b ]] || fail $T "missing or empty: $OUT/$a"
done
STATS="$OUT/source_stats.json"
need_json $T "$STATS"

NONZERO=$(jq '[.source_counts[] | select(. > 0)] | length' "$STATS")
jq -r '.source_counts | to_entries[] | "[pipeline]   \(.key): \(.value) events"' "$STATS"
[[ $NONZERO -ge 4 ]] || fail $T "only $NONZERO source type(s) with events (need 4)"
EVENTS_OUT=$(grep -c '' "$OUT/enriched_events.jsonl")
EVENTS_IN=$(jq '.records_in' "$STATS")

jq -n --arg v "$VERSION" --arg s "$STARTED" --arg e "$ENDED" --argjson d "$DURATION" \
    --arg pack "$CAPSTONE_PACK" --argjson in "$EVENTS_IN" --argjson out "$EVENTS_OUT" \
    --slurpfile st "$STATS" '$st[0] as $x | {
    pipeline_version: $v, started_at: $s, ended_at: $e, duration_seconds: $d,
    input_pack: $pack, events_in: $in, events_out: $out,
    events_dropped: ([$in - $out, 0] | max),
    source_counts: {
        windows_json: ($x.source_counts.windows_json // 0),
        linux_text: ($x.source_counts.linux_text // 0),
        firewall: ($x.source_counts.firewall // 0),
        suricata_alert: ($x.source_counts.suricata // 0),
        pcap_flow: ($x.source_counts.pcap // 0)},
    dirty_data_detected: [$x.dirty_data[] | "\(.type): \(.count)"],
    exit_status: 0}' | write_json "$WS/runtime/pipeline_run.json"

jq -r '"[pipeline] events_in=\(.events_in) events_out=\(.events_out) dropped=\(.events_dropped)",
    "[pipeline] source " + (.source_counts | to_entries | map("\(.key)=\(.value)") | join(" ")),
    "[pipeline] dirty data: " + (if (.dirty_data_detected | length) > 0
        then (.dirty_data_detected | join(", ")) else "none detected" end)' "$WS/runtime/pipeline_run.json"
echo "[$T] pipeline_run.json written"
