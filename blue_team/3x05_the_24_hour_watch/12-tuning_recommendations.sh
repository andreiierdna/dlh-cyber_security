#!/bin/bash
# 12-tuning_recommendations.sh - tuning grounded in counted shift evidence:
#   fp_rate_by_rule   FP / all classifications of the rule (triage_log.jsonl)
#   rules_with_fp     fp_rate > 0; rules_with_noise: every classification NOISE
#   rules_that_missed technique of a finding carried by no rule that fired in
#                     catalog_run.json; missed_because: missing_rule when no
#                     catalog rule carries the technique, threshold when the
#                     carrying rule aggregates (count condition), else
#                     field_mapping
#   rules_to_suppress every all-NOISE rule and every rule with FP, citing the
#                     first triage_log.jsonl line that supports it
#   new_rules_proposed one sketch per missing_rule gap
# Exit 1 when an entry names a rule absent from catalog_run.json or a
# missed_because outside the allowed set.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=tune

for f in alerts/triage_log.jsonl alerts/incidents.json runtime/catalog_run.json runtime/shift_start.json \
    investigations/incident_A.json investigations/incident_B.json investigations/incident_C_cli.json; do
    [[ -s $WS/$f ]] || fail $T "missing input: $WS/$f"
done

# Technique tags of every catalog rule, read with yq.
RULE_TAGS="{}"
for r in "$CATALOG_DIR"/rules/sigma/*.yml; do
    id=$(basename "$r" .yml)
    src=$r
    [[ -f $CATALOG_DIR/rules/tuned/$id.yml ]] && src="$CATALOG_DIR/rules/tuned/$id.yml"
    tags=$(yq -o=json '[.tags[] | select(test("^attack.t[0-9]{4}"))]' "$src" | jq -c 'map(sub("^attack.t"; "T") | ascii_upcase)')
    cond=$(yq -r '.detection.condition' "$src" | tr '\n' ' ')
    RULE_TAGS=$(jq -c --arg id "$id" --argjson t "$tags" --arg c "$cond" '. + {($id): {tech: $t, condition: $c}}' <<< "$RULE_TAGS")
done

jq -n --slurpfile log "$WS/alerts/triage_log.jsonl" \
    --slurpfile cat "$WS/runtime/catalog_run.json" --slurpfile inc "$WS/alerts/incidents.json" \
    --slurpfile st "$WS/runtime/shift_start.json" --argjson rules "$RULE_TAGS" \
    --slurpfile fa "$WS/investigations/incident_A.json" --slurpfile fb "$WS/investigations/incident_B.json" \
    --slurpfile fc "$WS/investigations/incident_C_cli.json" '
    ($log | to_entries | map(.value + {line: (.key + 1)})) as $L |
    ($cat[0].alerts_by_rule | keys) as $firedrules |
    ([$firedrules[] | $rules[.].tech[]?] | unique) as $firedtech |
    ($L | group_by(.rule_id) | map({key: .[0].rule_id, value: {
        n: length, fp: map(select(.classification == "FP")) | length,
        noise: map(select(.classification == "NOISE")) | length,
        first_fp: (map(select(.classification == "FP")) | .[0]),
        first_noise: (map(select(.classification == "NOISE")) | .[0])}}) | from_entries) as $R |
    {shift_id: $st[0].shift_id,
     fp_rate_by_rule: ($R | map_values((.fp / .n * 1000 | round) / 1000)),
     rules_with_fp: [$R | to_entries[] | select(.value.fp > 0) | .key],
     rules_with_noise: [$R | to_entries[] | select(.value.noise == .value.n) | .key],
     rules_that_missed: [($fa[0], $fb[0], $fc[0]) as $f | $f.attack_techniques[]
        | select(. as $t | $firedtech | index($t) | not) as $t
        | ([$rules | to_entries[] | select(.value.tech | index($t)) | .key]) as $carriers
        | {expected_behavior: ("\($t) evidenced in \($f.finding_id) on \($inc[0].incidents[] | select(.incident_id == $f.incident_id) | .host_list | join(",")) raised no alert")[:160],
           incident_id: $f.incident_id,
           missed_because: (if ($carriers | length) == 0 then "missing_rule"
                            elif any($carriers[]; $rules[.].condition | test("count\\(")) then "threshold"
                            else "field_mapping" end),
           proposed_fix: (if ($carriers | length) == 0 then "add a rule for \($t) built from the finding event_refs (see new_rules_proposed)"
                          else "re-test \($carriers | join(",")) against \($f.incident_id) event_refs; adjust the selection/threshold so the evidenced behaviour matches" end)[:240],
           estimated_fp_risk: (if ($carriers | length) == 0 then "medium" else "low" end)}]
        | unique_by(.incident_id, .expected_behavior),
     rules_to_suppress: ([$R | to_entries[] | select(.value.noise == .value.n)
            | {rule_id: .key, reason: ("all \(.value.n) alert(s) of the shift were NOISE: behaviour inside the host baseline; raise threshold or scope to deviating hosts")[:160],
               supporting_observation: "triage_log.jsonl line \(.value.first_noise.line) (\(.value.first_noise.alert_id))"}]
        + [$R | to_entries[] | select(.value.fp > 0)
            | {rule_id: .key, reason: ("\(.value.fp)/\(.value.n) FP from approved change \(.value.first_fp.change_ticket_match): suppress for the ticket hosts during its window only")[:160],
               supporting_observation: "triage_log.jsonl line \(.value.first_fp.line) (\(.value.first_fp.alert_id))"}]),
     new_rules_proposed: []}
    | .new_rules_proposed = ([.rules_that_missed[] | select(.missed_because == "missing_rule")
        | (.expected_behavior | split(" ")[0]) as $t
        | {working_name: "shift_gap_\($t | ascii_downcase | gsub("\\."; "_"))",
           logsource_category: (if ($t | test("^T1071|^T1041|^T1048|^T1571")) then "network_connection"
                                elif ($t | test("^T1110|^T1078")) then "authentication"
                                elif ($t | test("^T1543")) then "service_creation" else "process_creation" end),
           detection_sketch: ("selection: technique \($t) behaviour seen in \(.incident_id); condition: selection (derive fields from the finding event_refs)")[:240],
           attack_technique: $t, estimated_fp_risk: .estimated_fp_risk}] | unique_by(.attack_technique))' |
    write_json "$WS/response/tuning_recommendations.json"

R="$WS/response/tuning_recommendations.json"
BAD_RULE=$(jq -r --slurpfile c "$WS/runtime/catalog_run.json" '[.rules_with_fp[], .rules_with_noise[], .rules_to_suppress[].rule_id,
    (.fp_rate_by_rule | keys[])] | unique | map(select(. as $r | $c[0].alerts_by_rule | has($r) | not)) | join(",")' "$R")
[[ -z $BAD_RULE ]] || fail $T "entries reference rules absent from catalog_run.json: $BAD_RULE"
jq -e 'all(.rules_that_missed[]; .missed_because | IN("threshold", "field_mapping", "correlation_gap", "missing_rule"))' "$R" > /dev/null ||
    fail $T "missed_because outside the allowed set"
jq -e --slurpfile i "$WS/alerts/incidents.json" 'all(.rules_that_missed[]; .incident_id as $x | [$i[0].incidents[].incident_id] | index($x))' "$R" > /dev/null ||
    fail $T "rules_that_missed cites an unknown incident"

jq -r -s '"[tune] triage_log: \(length) alerts (TP=\(map(select(.classification == "TP")) | length) FP=\(map(select(.classification == "FP")) | length) NOISE=\(map(select(.classification == "NOISE")) | length))"' "$WS/alerts/triage_log.jsonl"
jq -r '"[tune] rules_with_fp: \(.rules_with_fp | length) (fp_rate > 0) \(.rules_with_fp | join(" "))",
    "[tune] rules_with_noise: \(.rules_with_noise | length) (100% noise) \(.rules_with_noise | join(" "))",
    "[tune] detection gaps: \(.rules_that_missed | length) (techniques in findings not matched by catalog)",
    "[tune] rules_to_suppress: \(.rules_to_suppress | length)",
    "[tune] new_rules_proposed: \(.new_rules_proposed | length)"' "$R"
echo "[$T] tuning_recommendations.json written"
