#!/bin/bash
# 3-run_detections.sh - run the 3x02 catalog over the shift's evaluation
# window and write alerts/alert_queue.json and runtime/catalog_run.json.
#
# Runner: $CATALOG_DIR/runtime/15-generate_alerts.sh (the 3x02 queue
# generator; each rule goes through 3-sigma_runner.sh). It reads the
# evidence of this shift through HANDOFF_DIR/BASELINE_PKG (the same records
# as enriched/enriched_events.jsonl, joined with the 3x01 labels) and the
# evaluation window from the shift baseline. Correlation primitives are
# rebuilt for this evidence, never reused from an earlier dataset.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=detect

need_json $T "$WS/runtime/pipeline_run.json"
[[ $(jq '.exit_status' "$WS/runtime/pipeline_run.json") == 0 ]] || fail $T "pipeline_run.json exit_status is not 0"
echo "[$T] pipeline check: OK"
RULES_TOTAL=$(find "$CATALOG_DIR/rules/sigma" -maxdepth 1 -name '*.yml' | wc -l)
[[ $RULES_TOTAL -gt 0 ]] || fail $T "no rules in $CATALOG_DIR/rules/sigma"
echo "[$T] catalog loaded: $RULES_TOTAL rules"
RUNTIME="$CATALOG_DIR/runtime"
for f in 15-generate_alerts.sh 3-sigma_runner.sh 8-correlation_primitives.py; do
    [[ -f $RUNTIME/$f ]] || fail $T "catalog runtime missing $f"
done

# Work dir in the layout 15-generate_alerts.sh expects: rules/*.yml with the
# accepted tuned variants under rules/tuned/, plus the catalog metrics.
DET="$SHIFT_WORK/detect"
rm -rf "$DET"
mkdir -p "$DET/rules/tuned" "$SHIFT_WORK/logs"
cp "$CATALOG_DIR"/rules/sigma/*.yml "$DET/rules/"
if compgen -G "$CATALOG_DIR/rules/tuned/*.yml" > /dev/null; then
    cp "$CATALOG_DIR"/rules/tuned/*.yml "$DET/rules/tuned/"
fi
cp "$CATALOG_DIR/coverage/rule_prioritization.json" "$CATALOG_DIR/metrics/fp_baseline.json" "$DET/"
LOG="$SHIFT_WORK/logs/detection_run.log"

export HANDOFF_DIR="$SHIFT_WORK/handoff" BASELINE_PKG="$SHIFT_WORK/baseline_package"
export ASSETS_DIR_3X02="${ASSETS_DIR_3X02:-$HOME/3x02_assets}"
export CORRELATION_PRIMITIVES="$DET/correlation_primitives.json"
echo "[$T] invoking detection runner"
STARTED=$(now_utc)
(
    cd "$DET"
    python3 "$RUNTIME/8-correlation_primitives.py" "$CORRELATION_PRIMITIVES"
    ASSETS_DIR="$ASSETS_DIR_3X02" RULES_DIR=rules "$RUNTIME/15-generate_alerts.sh"
) > "$LOG" 2>&1 || fail $T "detection runner failed (see $LOG)"
ENDED=$(now_utc)
[[ -s $DET/alert_queue.json ]] || fail $T "runner wrote no alert_queue.json"
write_json "$WS/alerts/alert_queue.json" < "$DET/alert_queue.json"
need_json $T "$WS/alerts/alert_queue.json"

TOTAL=$(jq 'length' "$WS/alerts/alert_queue.json")
STATUS=0
[[ $TOTAL -gt 0 ]] || STATUS=1
jq --argjson rules "$RULES_TOTAL" --arg s "$STARTED" --arg e "$ENDED" --argjson st "$STATUS" '
    def sev: if (.rule_level | IN("critical", "high", "medium", "low")) then .rule_level else "low" end;
    def rid: .rule_file | sub("\\.yml$"; "") | split("/") | last;
    {catalog_rules_total: $rules,
     catalog_rules_fired: (map(rid) | unique | length),
     alerts_total: length,
     alerts_by_severity: ({critical: 0, high: 0, medium: 0, low: 0}
        + (group_by(sev) | map({key: (.[0] | sev), value: length}) | from_entries)),
     alerts_by_rule: (group_by(rid) | sort_by(-length, (.[0] | rid))
        | map({key: (.[0] | rid), value: length}) | from_entries),
     started_at: $s, ended_at: $e, exit_status: $st}' "$WS/alerts/alert_queue.json" |
    write_json "$WS/runtime/catalog_run.json"

C="$WS/runtime/catalog_run.json"
jq -r '"[detect] matched: \(.catalog_rules_fired) rules / \(.alerts_total) alerts",
    "[detect] severity " + (.alerts_by_severity | to_entries | map("\(.key)=\(.value)") | join(" ")),
    "[detect] top rules:",
    (.alerts_by_rule | to_entries[] | "  \(.key | . + (" " * ([40 - length, 1] | max))): \(.value) alerts")' "$C"
grep -E '^(rules executed|rule withheld|raw matches|after deduplication)' "$LOG" | sed 's/^/[detect] runner: /' || true
echo "[$T] alert_queue.json written"
echo "[$T] catalog_run.json written"
[[ $STATUS -eq 0 ]] || fail $T "alerts_total is 0: catalog produced no alerts on this evidence"
