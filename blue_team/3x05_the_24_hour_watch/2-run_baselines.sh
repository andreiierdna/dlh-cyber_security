#!/bin/bash
# 2-run_baselines.sh - run the 3x01 baselining ($BASELINE_BIN) over the
# enriched events, write enriched/baseline.json and summarise the per-host
# deviation markers in runtime/baseline_run.json.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=baseline

need_json $T "$WS/runtime/pipeline_run.json"
[[ $(jq '.exit_status' "$WS/runtime/pipeline_run.json") == 0 ]] || fail $T "pipeline_run.json exit_status is not 0"
echo "[$T] pipeline check: OK"
[[ -s $ENRICHED ]] || fail $T "enriched events missing: $ENRICHED"
OUT="$WS/enriched/baseline.json"
LOG="$SHIFT_WORK/logs/baseline_run.log"
mkdir -p "$(dirname "$LOG")"
VERSION=$("$BASELINE_BIN" --version 2> /dev/null || echo unknown)
echo "[$T] invoking $BASELINE_BIN"
echo "[$T] input: $ENRICHED"
echo "[$T] output: $OUT"

STARTED=$(now_utc)
HANDOFF_DIR="$SHIFT_WORK/handoff" BASELINE_PKG="$SHIFT_WORK/baseline_package" \
    "$BASELINE_BIN" "$ENRICHED" "$OUT" > "$LOG" 2>&1 || fail $T "baseline script failed (see $LOG)"
ENDED=$(now_utc)
need_json $T "$OUT"

jq --arg v "$VERSION" --arg s "$STARTED" --arg e "$ENDED" '{
    baseline_version: $v,
    hosts_total: .hosts_total,
    hosts_with_deviations: .hosts_with_deviations,
    deviation_markers: [.deviation_markers[] | {host, marker, field, observed_value,
        baseline_reference, deviation_score}],
    hot_hosts: .hot_hosts,
    started_at: $s, ended_at: $e, exit_status: 0}' "$OUT" | write_json "$WS/runtime/baseline_run.json"

R="$WS/runtime/baseline_run.json"
HOSTS=$(jq '.hosts_total' "$R")
[[ $HOSTS -gt 0 ]] || fail $T "hosts_total is 0"
echo "[$T] hosts processed: $HOSTS"
echo "[$T] hosts with deviations: $(jq '.hosts_with_deviations' "$R")"
echo "[$T] hot hosts: $(jq -r '.hot_hosts | join(" ")' "$R")"
jq -r --slurpfile b "$OUT" '.hot_hosts[] as $h | $b[0].hosts[$h] |
    "[baseline]   \($h): score=\(.deviation_score) markers=\(.markers) types=\(.marker_types | join(","))"' "$R"
jq -r '"[baseline] markers: \(.deviation_markers | length) total (" +
    ([.deviation_markers | group_by(.marker)[] | "\(.[0].marker): \(length)"] | join("  ")) + ")"' "$R"
jq -r '"[baseline] 3x01 self-check: \(.validation.verdict); unmapped 3x01 anomalies: \(.unmapped_anomalies | length)"' "$OUT"
echo "[$T] baseline_run.json written"
