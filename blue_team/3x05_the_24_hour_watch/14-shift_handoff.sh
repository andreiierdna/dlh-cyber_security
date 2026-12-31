#!/bin/bash
# 14-shift_handoff.sh - check the locked workspace, write
# handoff/shift_handoff.md (6 sections, <= 900 words) and MANIFEST.json
# (sha256 + size of every workspace file).
#
# Hash order: the Artifact Index lists every artifact except the handoff
# itself and MANIFEST.json (a file cannot carry its own hash); MANIFEST.json
# is computed last and covers every file, the handoff included.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=handoff

N=0
for f in "${LAYOUT[@]}"; do
    [[ $f == MANIFEST.json || $f == handoff/shift_handoff.md ]] && continue
    [[ -s $WS/$f ]] || fail $T "layout file missing or empty: $f"
    N=$((N + 1))
done
echo "[$T] checking workspace layout... $N artifacts OK (+ handoff and MANIFEST written now)"

START=$(jq -r '.started_at' "$WS/runtime/shift_start.json")
SHIFT_ID=$(jq -r '.shift_id' "$WS/runtime/shift_start.json")
ENDED=$(now_utc)
DURATION=$(jq -n --arg s "$START" --arg e "$ENDED" \
    '(($e | fromdateiso8601) - ($s | fromdateiso8601)) / 3600 * 10 | round / 10')
echo "[$T] shift_id: $SHIFT_ID"
echo "[$T] duration: $DURATION hours"

# Hashes of every artifact except the handoff and the manifest.
INDEX=$(cd "$WS" && find . -type f ! -path ./MANIFEST.json ! -path ./handoff/shift_handoff.md -printf '%P\n' | sort |
    while IFS= read -r p; do printf '| %s | %s |\n' "$p" "$(sha256sum "$p" | cut -d' ' -f1)"; done)

HANDOFF="$WS/handoff/shift_handoff.md"
TMP=$(mktemp "$HANDOFF.XXXXXX")
jq -n -r --arg sid "$SHIFT_ID" --arg s "$START" --arg e "$ENDED" --argjson d "$DURATION" --arg index "$INDEX" \
    --slurpfile ss "$WS/runtime/shift_start.json" --slurpfile st "$WS/enriched/source_stats.json" \
    --slurpfile cr "$WS/runtime/catalog_run.json" --slurpfile br "$WS/alerts/shift_briefing.json" \
    --slurpfile inc "$WS/alerts/incidents.json" --slurpfile camp "$WS/campaign/campaign_assessment.json" \
    --slurpfile tl "$WS/alerts/triage_log.jsonl" --slurpfile tune "$WS/response/tuning_recommendations.json" \
    --slurpfile fa "$WS/investigations/incident_A.json" --slurpfile fb "$WS/investigations/incident_B.json" \
    --slurpfile fc "$WS/investigations/incident_C_cli.json" --slurpfile pr "$WS/runtime/pipeline_run.json" '
    def first_sentence: split(". ")[0] | rtrimstr(".") + ".";
    {A: $fa[0], B: $fb[0], C: $fc[0]} as $F |
    "## Shift Identifier\n",
    "- shift_id: \($sid)", "- analyst host: \($ss[0].analyst_host)", "- started: \($s)", "- ended: \($e)",
    "- duration: \($d) hours\n",
    "## Situation\n",
    ("The \($br[0].cluster_id) advisory (\($br[0].ioc_count) IOCs: \($br[0].ioc_by_type | to_entries | map("\(.value) \(.key)") | join(", "))) set the heightened posture for this shift. "
     + "The pack covered \($st[0].window.first_event) to \($st[0].window.last_event): \($pr[0].events_out) events processed, dirty data \(if ($pr[0].dirty_data_detected | length) > 0 then $pr[0].dirty_data_detected | join(", ") else "none detected" end). "
     + "The catalog raised \($cr[0].alerts_total) alerts from \($cr[0].catalog_rules_fired) rules; triage closed \([$tl[] | select(.classification == "FP")] | length) as FP and \([$tl[] | select(.classification == "NOISE")] | length) as NOISE and kept \([$tl[] | select(.classification == "TP")] | length) as TP. "
     + "Those TP alerts formed \($inc[0].incident_count) incidents.\n"),
    "## Incidents\n",
    ($inc[0].incidents[:3] | to_entries[] | .value as $i | (["A", "B", "C"][.key]) as $l | $F[$l] as $f |
     "\($i.incident_id): verdict \(if $f.confidence == "high" then "TP" else "ambiguous (TP pending: \($f.confidence) confidence)" end); hosts \($i.host_list | join(", ")); primary technique \($f.attack_techniques[0] // "none"); \($i.alert_ids | length) alert(s), \($i.first_seen) to \($i.last_seen). Report: reports/incident_\($l).md.\n"),
    "## Campaign Assessment\n",
    ("campaign_linked=\($camp[0].campaign_linked), cluster \($camp[0].cluster_id), confidence \($camp[0].confidence); linked pairs: \(if ($camp[0].linked_pairs | length) > 0 then $camp[0].linked_pairs | join(", ") else "none" end). "
     + "The Wazuh export view reads: \($camp[0].export_view_verdict | split(";")[0]). Source: campaign/campaign_assessment.json.\n"),
    "## Open Items for Next Shift\n",
    ([($F | to_entries[] | select(.value.confidence != "high") | "- \(.value.incident_id): \(.value.ambiguity_notes | first_sentence)"),
      (if ($tune[0].rules_that_missed | length) > 0 then "- \($tune[0].rules_that_missed | length) detection gap(s) await catalog changes: resolve with response/tuning_recommendations.json in the next 3x02 sprint." else empty end),
      ($br[0].prior_shift_open_items[] | "- Prior shift item still open: \(split(" — ")[0] | gsub("\\*"; "")) needs correlation with this pack; resolve from enriched/enriched_events.jsonl and the asset owner.")]
     | .[:8] | join("\n")) + "\n",
    "## Artifact Index\n",
    "| PATH | SHA256 |", "|---|---|", $index,
    "| handoff/shift_handoff.md | (this file: hash in MANIFEST.json) |",
    "| MANIFEST.json | (manifest of every file above) |"' > "$TMP"
mv -f "$TMP" "$HANDOFF"

WORDS=$(wc -w < "$HANDOFF")
SECTIONS=0
for s in "Shift Identifier" "Situation" "Incidents" "Campaign Assessment" "Open Items for Next Shift" "Artifact Index"; do
    grep -qx "## $s" "$HANDOFF" || fail $T "shift_handoff.md lacks section: $s"
    SECTIONS=$((SECTIONS + 1))
done
[[ $WORDS -le 900 ]] || fail $T "shift_handoff.md has $WORDS words (cap 900)"
echo "[$T] shift_handoff.md: $WORDS words, $SECTIONS sections OK"
mapfile -t IDS < <(grep -oE 'INC-[0-9]{8}-[A-Z]+' "$HANDOFF" | sort -u)
for id in "${IDS[@]}"; do
    jq -e --arg id "$id" 'any(.incidents[]; .incident_id == $id)' "$WS/alerts/incidents.json" > /dev/null ||
        fail $T "handoff cites $id, absent from incidents.json"
done
echo "[$T] incident IDs in handoff: $(printf '%s\n' "${IDS[@]}" | sed -E 's/.*-//' | tr '\n' ' ')(all in incidents.json: OK)"

FILES=$(cd "$WS" && find . -type f ! -path ./MANIFEST.json -printf '%P\n' | sort |
    while IFS= read -r p; do
        jq -n -c --arg p "$p" --arg h "$(sha256sum "$p" | cut -d' ' -f1)" --argjson s "$(stat -c %s "$p")" \
            '{path: $p, sha256: $h, size: $s}'
    done | jq -s -c .)
jq -n --arg sid "$SHIFT_ID" --arg s "$START" --arg e "$ENDED" --argjson d "$DURATION" --argjson files "$FILES" \
    --slurpfile ss "$WS/runtime/shift_start.json" --slurpfile inc "$WS/alerts/incidents.json" \
    --slurpfile camp "$WS/campaign/campaign_assessment.json" '{
    shift_id: $sid, analyst_host: $ss[0].analyst_host, started_at: $s, ended_at: $e, duration_hours: $d,
    files: $files,
    artifact_counts: (reduce ("runtime", "enriched", "alerts", "investigations", "campaign", "reports", "response", "handoff") as $k
        ({}; .[$k] = ([$files[] | select(.path | startswith($k + "/"))] | length))),
    incident_ids: [$inc[0].incidents[].incident_id],
    campaign_linked: $camp[0].campaign_linked, cluster_id: $camp[0].cluster_id}' | write_json "$WS/MANIFEST.json"
jq -r '"[handoff] MANIFEST.json: \(.files | length) files, \((.files | map(.size) | add) / 1024 | floor) KB total",
    "[handoff] campaign_linked=\(.campaign_linked) cluster=\(.cluster_id)"' "$WS/MANIFEST.json"
echo "[$T] handoff package complete"
