#!/bin/bash
# 13-workflow_comparison.sh - aggregate workflow metrics per interface across
# every finding: the numerical substrate of the playbook and the vendor brief.
#
# Usage: ./13-workflow_comparison.sh
# Reads  findings/*.json (finding schema)
# Writes comparison/workflow_comparison.json
#
# Per interface: total, average and median of time_to_first_answer_seconds,
# action_count, fields_touched_count and event_refs_count, plus the confidence
# distribution. Per scenario: wazuh_export - cli for each metric. No judgment:
# every number is computed from the findings.
set -euo pipefail
export LC_ALL=C

FINDINGS=findings
OUT=comparison/workflow_comparison.json

die() { echo "error: $*" >&2; exit 1; }
shopt -s nullglob
files=("$FINDINGS"/*.json)
shopt -u nullglob
[[ ${#files[@]} -gt 0 ]] || die "no finding in $FINDINGS/ (run tasks 2-9 first)"
mkdir -p comparison

python3 -W error - "$OUT" "${files[@]}" << 'PY'
import json
import os
import statistics
import sys
import tempfile
from datetime import datetime, timezone

out, *paths = sys.argv[1:]
INTERFACES = ("cli", "wazuh_export")
ORDER = ("anchor", "scenario_a", "scenario_b", "scenario_c")
METRICS = {
    "time_to_first_answer_seconds": lambda f: f["time_to_first_answer_seconds"],
    "action_count": lambda f: len(f["actions"]),
    "fields_touched_count": lambda f: len(f["fields_touched"]),
    "event_refs_count": lambda f: len(f["event_refs"]),
}

findings = []
for path in paths:
    with open(path, encoding="utf-8") as fh:
        findings.append(json.load(fh))
by_key = {(f["scenario_id"], f["interface"]): f for f in findings}


def num(x):
    return int(x) if float(x).is_integer() else round(x, 2)


per_interface = {}
for iface in INTERFACES:
    group = sorted((f for f in findings if f["interface"] == iface), key=lambda f: ORDER.index(f["scenario_id"]))
    entry = {"findings": len(group), "scenarios": [f["scenario_id"] for f in group]}
    for name, get in METRICS.items():
        values = [get(f) for f in group]
        entry[name] = {"total": sum(values), "average": num(statistics.mean(values)) if values else 0,
                       "median": num(statistics.median(values)) if values else 0,
                       "min": min(values, default=0), "max": max(values, default=0)}
    per_interface[iface] = entry

per_scenario = {}
for sid in ORDER:
    cli, exp = by_key.get((sid, "cli")), by_key.get((sid, "wazuh_export"))
    if not cli or not exp:
        continue
    row = {}
    for name, get in METRICS.items():
        row[name] = {"cli": get(cli), "wazuh_export": get(exp), "delta": get(exp) - get(cli)}
    d = row["time_to_first_answer_seconds"]["delta"]
    row["faster_interface"] = "wazuh_export" if d < 0 else "cli" if d > 0 else "tie"
    row["confidence"] = {"cli": cli["confidence"], "wazuh_export": exp["confidence"]}
    per_scenario[sid] = row

confidence = {iface: {level: sum(f["interface"] == iface and f["confidence"] == level for f in findings)
                      for level in ("high", "medium", "low")} for iface in INTERFACES}

doc = {"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "findings_loaded": len(findings),
       "delta_convention": "wazuh_export - cli",
       "per_interface": per_interface,
       "per_scenario": per_scenario,
       "confidence_distribution": confidence}
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(out), suffix=".tmp")
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out)

counts = " + ".join("%d %s" % (per_interface[i]["findings"], i) for i in INTERFACES)
print("findings loaded       : %d (%s)" % (len(findings), counts))
print("per interface totals:")
for iface in INTERFACES:
    p = per_interface[iface]
    t = p["time_to_first_answer_seconds"]
    print("  %-13s: %ds total, avg %ss, median %ss, %d actions, %d fields, %d event refs" % (
        iface, t["total"], t["average"], t["median"], p["action_count"]["total"],
        p["fields_touched_count"]["total"], p["event_refs_count"]["total"]))
print("per interface confidence:")
for iface in INTERFACES:
    c = confidence[iface]
    print("  %-13s: high=%d medium=%d low=%d" % (iface, c["high"], c["medium"], c["low"]))
print("per scenario deltas (wazuh_export - cli):")
for sid, row in per_scenario.items():
    t, a = row["time_to_first_answer_seconds"], row["action_count"]
    verdict = {"wazuh_export": "wazuh_export faster", "cli": "cli faster", "tie": "tie"}[row["faster_interface"]]
    print("  %-12s: %+ds (%s), %+d actions" % (sid, t["delta"], verdict, a["delta"]))
print("%s written" % out)
PY
