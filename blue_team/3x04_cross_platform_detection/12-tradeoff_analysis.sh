#!/bin/bash
# 12-tradeoff_analysis.sh - counted trade-off table from the paired findings.
#
# Usage: ./12-tradeoff_analysis.sh
# Reads  findings/*.json (finding schema; one cli and one wazuh_export finding
#        per scenario_id)
# Writes comparison/tradeoff_table.json, comparison/tradeoff_table.md
#
# Per scenario: delta = wazuh_export - cli for time_to_first_answer_seconds and
# action count. The faster interface wins the time dimension (fewer actions
# breaks a tie; equal on both is a tie). Every advantage gets exactly one cause
# from the locked list, chosen by rules over what the findings record:
#   export wins time       native_field_surface when the export resolved all
#                          context in the documents while the CLI needed a
#                          context join, else filter_bar_efficiency (the hit
#                          set arrives pre-filtered)
#   cli wins time/actions  context_join_ergonomics when the export needed a
#                          fallback lookup or the CLI joined context the export
#                          lacks, else text_speed_iteration
#   higher confidence      pipeline_expressiveness (cli) / native_field_surface
#                          (export): one interface answered what the other could not
#   export fallback        context_join_ergonomics for cli
#   export field gap       pipeline_expressiveness for cli when confidences are
#                          equal (a field null in the documents, set by the pipeline)
#   export discrepancy     reproducibility for cli (a trace narrative contradicted
#                          the documents; the CLI recomputes from the evidence)
#   zone/label native      native_field_surface for export when the documents
#                          carry a context field the CLI had to join
set -euo pipefail
export LC_ALL=C

FINDINGS=findings
OUT_JSON=comparison/tradeoff_table.json
OUT_MD=comparison/tradeoff_table.md

die() { echo "error: $*" >&2; exit 1; }
shopt -s nullglob
files=("$FINDINGS"/*.json)
shopt -u nullglob
[[ ${#files[@]} -gt 0 ]] || die "no finding in $FINDINGS/ (run tasks 2-9 first)"
mkdir -p comparison

python3 -W error - "$OUT_JSON" "$OUT_MD" "${files[@]}" << 'PY'
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone

out_json, out_md, *paths = sys.argv[1:]
CAUSES = ("native_field_surface", "text_speed_iteration", "context_join_ergonomics",
          "timeline_visualization", "reproducibility", "filter_bar_efficiency", "pipeline_expressiveness")
ORDER = ("anchor", "scenario_a", "scenario_b", "scenario_c")
RANK = {"low": 0, "medium": 1, "high": 2}
CONTEXT = re.compile(r"^(zones\.|inter_zone_rules|indicators\.|asset\.)")

findings = {}
for path in paths:
    with open(path, encoding="utf-8") as fh:
        f = json.load(fh)
    findings[(f["scenario_id"], f["interface"])] = dict(f, _file=os.path.basename(path))


def actions_matching(f, pattern):
    return [a for a in f["actions"] if re.search(pattern, a)]


def cli_joins(f):
    """Context the CLI had to join: inventory / zone / IOC lookups and context fields."""
    return actions_matching(f, r"asset_inventory\.json|network_zones\.json|ioc_context\.json") + \
        [x for x in f["fields_touched"] if CONTEXT.match(x)]


def metrics(f):
    return {"finding": f["_file"], "time_to_first_answer_seconds": f["time_to_first_answer_seconds"],
            "action_count": len(f["actions"]), "fields_touched_count": len(f["fields_touched"]),
            "event_refs_count": len(f["event_refs"]), "confidence": f["confidence"]}


advantages, scenarios = [], []


def advantage(sid, iface, dimension, cause, evidence):
    assert cause in CAUSES, cause
    advantages.append({"id": "TA-%02d" % (len(advantages) + 1), "scenario_id": sid, "interface": iface,
                       "dimension": dimension, "cause": cause, "evidence": evidence})


for sid in ORDER:
    cli, exp = findings.get((sid, "cli")), findings.get((sid, "wazuh_export"))
    if not cli or not exp:
        continue
    c, e = metrics(cli), metrics(exp)
    dt = e["time_to_first_answer_seconds"] - c["time_to_first_answer_seconds"]
    da = e["action_count"] - c["action_count"]
    fallbacks = actions_matching(exp, r"^Fallback")
    discrepancies = actions_matching(exp, r"^Discrepancy")
    gaps = actions_matching(exp, r"\bis null\b|not in the document|: none \(")
    joins = cli_joins(cli)
    if dt < 0 or (dt == 0 and da < 0):
        faster = "wazuh_export"
    elif dt > 0 or (dt == 0 and da > 0):
        faster = "cli"
    else:
        faster = "tie"

    # Time / action dimension.
    if faster == "wazuh_export":
        native = joins and not fallbacks and not gaps
        advantage(sid, "wazuh_export", "time" if dt else "actions",
                  "native_field_surface" if native else "filter_bar_efficiency",
                  "first answer %ds vs %ds; %s" % (e["time_to_first_answer_seconds"], c["time_to_first_answer_seconds"],
                                                  "context resolved in the documents" if native else
                                                  "the export hit set arrives pre-filtered while the CLI scans enriched_events.json"))
    elif faster == "cli":
        cause = "context_join_ergonomics" if (fallbacks or joins) else "text_speed_iteration"
        advantage(sid, "cli", "time" if dt else "actions", cause,
                  "%s; actions %d vs %d%s" % ("first answer %ds vs %ds" % (c["time_to_first_answer_seconds"], e["time_to_first_answer_seconds"])
                                             if dt else "same first-answer time", c["action_count"], e["action_count"],
                                             "; CLI joins: " + ", ".join(joins[:3]) if joins else ""))

    # Answer quality.
    if RANK[c["confidence"]] != RANK[e["confidence"]]:
        better = "cli" if RANK[c["confidence"]] > RANK[e["confidence"]] else "wazuh_export"
        advantage(sid, better, "answer_quality",
                  "pipeline_expressiveness" if better == "cli" else "native_field_surface",
                  "confidence cli %s vs export %s: %s" % (c["confidence"], e["confidence"],
                                                          (gaps or ["the other interface lacked the evidence"])[0]))
    # A field the export documents leave empty that the normalized schema carries.
    elif gaps:
        advantage(sid, "cli", "field_coverage", "pipeline_expressiveness",
                  "export gap: %s" % gaps[0])
    # Context the export could not surface.
    if fallbacks:
        advantage(sid, "cli", "context", "context_join_ergonomics",
                  "export fallback: %s" % fallbacks[0])
    elif joins and not gaps and any("zone" in x for x in joins):
        advantage(sid, "wazuh_export", "context", "native_field_surface",
                  "zone carried in the document; the CLI resolved it by CIDR join (%s)" % ", ".join(joins[:2]))
    if discrepancies:
        advantage(sid, "cli", "reproducibility", "reproducibility",
                  "; ".join(discrepancies))

    scenarios.append({"scenario_id": sid, "cli": c, "wazuh_export": e,
                      "delta_time_to_first_answer_seconds": dt, "delta_action_count": da,
                      "faster_interface": faster,
                      "export_fallbacks": len(fallbacks), "export_discrepancies": len(discrepancies),
                      "export_field_gaps": len(gaps)})

if not scenarios:
    raise SystemExit("error: no scenario has both a cli and a wazuh_export finding")

by_iface = {i: [a for a in advantages if a["interface"] == i] for i in ("cli", "wazuh_export")}
doc = {
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "findings_loaded": len(findings),
    "delta_convention": "wazuh_export - cli (negative = export faster / fewer actions)",
    "causes": list(CAUSES),
    "scenarios": scenarios,
    "advantages": advantages,
    "summary": {"scenarios_analyzed": len(scenarios),
                "cli_advantages": len(by_iface["cli"]),
                "export_advantages": len(by_iface["wazuh_export"]),
                "by_cause": {k: sum(a["cause"] == k for a in advantages) for k in CAUSES
                             if any(a["cause"] == k for a in advantages)}},
}


def atomic(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


atomic(out_json, json.dumps(doc, indent=2) + "\n")

md = ["# Interface Trade-off Table", "",
      "Generated by 12-tradeoff_analysis.sh from %d findings. Delta = wazuh_export - cli." % len(findings), "",
      "| Scenario | CLI first answer (s) | Export first answer (s) | Delta (s) | CLI actions | Export actions | Delta | Faster |",
      "|---|---|---|---|---|---|---|---|"]
for s in scenarios:
    md.append("| %s | %d | %d | %+d | %d | %d | %+d | %s |" % (
        s["scenario_id"], s["cli"]["time_to_first_answer_seconds"], s["wazuh_export"]["time_to_first_answer_seconds"],
        s["delta_time_to_first_answer_seconds"], s["cli"]["action_count"], s["wazuh_export"]["action_count"],
        s["delta_action_count"], s["faster_interface"]))
md += ["", "| Id | Scenario | Interface | Dimension | Cause | Evidence |", "|---|---|---|---|---|---|"]
for a in advantages:
    md.append("| %s | %s | %s | %s | %s | %s |" % (a["id"], a["scenario_id"], a["interface"], a["dimension"],
                                                   a["cause"], a["evidence"].replace("|", "/")))
atomic(out_md, "\n".join(md) + "\n")

print("scenarios analyzed   : %d (%s)" % (len(scenarios), " + ".join(s["scenario_id"] for s in scenarios)))
for iface, label in (("wazuh_export", "export advantages    "), ("cli", "cli advantages       ")):
    items = by_iface[iface]
    print("%s: %d" % (label, len(items)))
    for a in items:
        print("  %s %-10s %-15s %s" % (a["id"], a["scenario_id"], a["dimension"], a["cause"]))
print("%s written" % out_json)
print("%s written" % out_md)
PY
