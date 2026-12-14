#!/bin/bash
# 14-rule_prioritization.sh - rank rules by the MedDefense risk they cover.
#
# Reads  $ASSETS_DIR/risk_register.json, rule_quality.json, attack_coverage.json
# Writes rule_prioritization.json (current directory)
#
# risk_score     = sum over risk register scenarios whose mitre_techniques
#                  intersect the rule's ATT&CK techniques of likelihood x impact
#                  (low=1 medium=2 high=3 critical=4). A rule technique and a
#                  scenario technique intersect when equal or when one is the
#                  parent of the other (T1110 ~ T1110.001).
# priority_score = risk_score x f1, or risk_score x 0.1 when f1 = 0.
# Rules with risk_score 0 are ORPHAN: they cover no MedDefense risk scenario.
set -euo pipefail
export LC_ALL=C

export ASSETS_DIR="${ASSETS_DIR:-$HOME/3x02_assets}"
OUTPUT="${1:-rule_prioritization.json}"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in "$ASSETS_DIR/risk_register.json" rule_quality.json attack_coverage.json; do
    [[ -f $f ]] || { echo "error: $f not found" >&2; exit 1; }
done

python3 -W error - "$ASSETS_DIR/risk_register.json" "$OUTPUT" << 'PY'
import json
import os
import sys
import tempfile

register_path, out_path = sys.argv[1:3]
SCALE = {"low": 1, "medium": 2, "high": 3, "critical": 4}
F1_FLOOR = 0.1

with open(register_path, encoding="utf-8") as fh:
    scenarios = json.load(fh)["scenarios"]
with open("rule_quality.json", encoding="utf-8") as fh:
    quality = json.load(fh)["rules"]
with open("attack_coverage.json", encoding="utf-8") as fh:
    techniques = {r["rule"]: [t["technique"] for t in r["techniques"]] for r in json.load(fh)["rules"]}


def related(a, b):
    return a == b or a.split(".")[0] == b or b.split(".")[0] == a


entries = []
for rule in quality:
    techs = techniques.get(rule["rule_file"], [])
    covering, risk = [], 0
    for sc in scenarios:
        hit = sorted({t for t in techs for s in sc["mitre_techniques"] if related(t, s.upper())})
        if hit:
            score = SCALE[sc["likelihood"].lower()] * SCALE[sc["impact"].lower()]
            risk += score
            covering.append({"scenario_id": sc["scenario_id"], "title": sc["title"],
                             "likelihood": sc["likelihood"], "impact": sc["impact"],
                             "likelihood_x_impact": score, "matched_techniques": hit})
    f1 = rule["f1"]
    priority = round(risk * f1 if f1 > 0 else risk * F1_FLOOR, 3)
    entries.append({
        "rule_id": rule["rule_id"], "rule_file": rule["rule_file"], "rule_number": rule["rule_number"],
        "rule_name": rule["rule_name"], "rule_title": rule["rule_title"], "tuned": rule["tuned"],
        "level": rule["level"], "techniques": techs, "risk_score": risk, "f1": f1,
        "priority_score": priority, "f1_floor_applied": f1 == 0 and risk > 0,
        "covering_scenarios": covering, "orphan": risk == 0,
    })
entries.sort(key=lambda e: (-e["priority_score"], -e["risk_score"], e["rule_file"]))
for rank, e in enumerate(entries, 1):
    e["rank"] = rank

doc = {
    "generated_by": "14-rule_prioritization.sh",
    "scale": SCALE,
    "formula": {"risk_score": "sum(likelihood x impact) of intersecting scenarios",
                "priority_score": "risk_score x f1, floor risk_score x %g when f1 = 0" % F1_FLOOR},
    "rules": entries,
    "orphans": [e["rule_file"] for e in entries if e["orphan"]],
}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

print("top 10 rules by priority_score")
for e in [e for e in entries if not e["orphan"]][:10]:
    print("%2d  %5.1f  %s %s%s" % (e["rank"], e["priority_score"], e["rule_number"], e["rule_name"],
                                   " (tuned)" if e["tuned"] else ""))
print("orphan rules (no risk scenario covers) : %d" % len(doc["orphans"]))
for rule in doc["orphans"]:
    print("  ORPHAN %s" % rule)
print("%s written" % os.path.basename(out_path))
PY
