#!/bin/bash
# 14-rank_anomalies.sh - rank every anomaly and correlated finding into one
# analyst queue by an explainable integer priority score.
#
# Reads  $BASELINE_PKG/anomalies_auth.json, anomalies_process.json,
#        anomalies_network.json, correlated_anomalies.json, baseline_summary.json
# Writes $BASELINE_PKG/ranked_anomalies.json
#
# priority_score = base severity x asset criticality multiplier
#                + correlation bonus + off-hours bonus + high-risk category bonus
#   base severity        low=1 medium=3 high=5 critical=8
#   criticality mult.    LOW=1 MEDIUM=2 HIGH=3 CRITICAL=4 (unknown asset=1)
#   correlation bonus    +2 per source beyond the first; a single anomaly gets
#                        the bonus of the widest correlated finding it belongs to
#   off-hours bonus      +1 when the item starts outside thresholds.business_hours
#   high-risk bonus      +2 for high_risk_process, privilege_escalation_surge,
#                        external_destination_new (any member, for findings)
# Ties: higher base severity, then earlier timestamp, then id.
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
TOP_N=5

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in anomalies_auth.json anomalies_process.json anomalies_network.json correlated_anomalies.json \
    baseline_summary.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: missing $BASELINE_PKG/$f (run tasks 9-13 first)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$TOP_N" << 'PY'
import json
import os
import sys
import tempfile

pkg, TOP_N = sys.argv[1], int(sys.argv[2])
SEVERITY_VALUE = {"low": 1, "medium": 3, "high": 5, "critical": 8}
CRITICALITY_MULT = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
HIGH_RISK_TYPES = {"high_risk_process", "privilege_escalation_surge", "external_destination_new"}
SOURCES = (("auth", "anomalies_auth.json"), ("process", "anomalies_process.json"),
           ("network", "anomalies_network.json"))


def load(name):
    with open(os.path.join(pkg, name), encoding="utf-8") as fh:
        return json.load(fh)


summary = load("baseline_summary.json")
bh_start, bh_end = summary["thresholds"]["business_hours"]["value"]
correlated = load("correlated_anomalies.json")["findings"]

widest = {}
for f in correlated:
    for m in f["member_refs"]:
        best = widest.get(m["anomaly_id"])
        if best is None or len(f["sources_involved"]) > best[0]:
            widest[m["anomaly_id"]] = (len(f["sources_involved"]), f["correlation_id"])


def breakdown(severity, criticality, sources, via, timestamp, types):
    base = SEVERITY_VALUE[severity]
    mult = CRITICALITY_MULT.get(criticality or "", 1)
    corr = 2 * max(sources - 1, 0)
    hour = int(timestamp[11:13])
    off = 0 if bh_start <= hour < bh_end else 1
    risk = 2 if HIGH_RISK_TYPES & set(types) else 0
    score = base * mult + corr + off + risk
    return score, {
        "base_severity": {"severity": severity, "value": base},
        "asset_criticality_multiplier": {"criticality": criticality, "value": mult},
        "correlation_bonus": {"sources": sources, "via": via, "value": corr},
        "offhours_bonus": {"hour_utc": hour, "value": off},
        "high_risk_category_bonus": {"matched": sorted(HIGH_RISK_TYPES & set(types)), "value": risk},
        "formula": "%d x %d + %d + %d + %d = %d" % (base, mult, corr, off, risk, score),
    }


items = []
for category, name in SOURCES:
    for a in load(name)["anomalies"]:
        sources, via = widest.get(a["anomaly_id"], (1, None))
        score, parts = breakdown(a["severity"], a.get("asset_criticality"), sources, via,
                                 a["timestamp"], [a["anomaly_type"]])
        items.append({"priority_score": score, "item_kind": "anomaly", "source": category,
                      "id": a["anomaly_id"], "host": a["host"], "anomaly_type": a["anomaly_type"],
                      "timestamp": a["timestamp"], "score_breakdown": parts, "record": a})
for f in correlated:
    score, parts = breakdown(f["max_severity"], f.get("asset_criticality"), len(f["sources_involved"]),
                             f["correlation_id"], f["window_start"], f["anomaly_types"])
    items.append({"priority_score": score, "item_kind": "correlated_finding", "source": "correlation",
                  "id": f["correlation_id"], "host": f["host"],
                  "anomaly_type": "correlated(%s)" % "+".join(f["anomaly_types"]),
                  "timestamp": f["window_start"], "score_breakdown": parts, "record": f})

items.sort(key=lambda it: (-it["priority_score"], -it["score_breakdown"]["base_severity"]["value"],
                           it["timestamp"], it["id"]))
for rank, item in enumerate(items, 1):
    item["rank"] = rank
ranked = [dict([("rank", it["rank"])] + [(k, v) for k, v in it.items() if k != "rank"]) for it in items]

doc = {
    "generated_by": "14-rank_anomalies.sh",
    "scoring": {"base_severity": SEVERITY_VALUE, "asset_criticality_multiplier": CRITICALITY_MULT,
                "correlation_bonus": "+2 per source beyond the first", "offhours_bonus": "+1 outside %02d:00-%02d:00 UTC"
                % (bh_start, bh_end), "high_risk_category_bonus": {"types": sorted(HIGH_RISK_TYPES), "value": 2},
                "formula": "base x multiplier + correlation + offhours + high_risk"},
    "total": len(ranked),
    "ranked": ranked,
}
fd, tmp = tempfile.mkstemp(prefix="ranked_anomalies.json.", dir=os.path.abspath(pkg))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, os.path.join(pkg, "ranked_anomalies.json"))

print("ranked anomalies total : %d" % len(ranked))
print("top %d:" % TOP_N)
for it in ranked[:TOP_N]:
    print("%2d  score %3d  %-14s  %s" % (it["rank"], it["priority_score"], it["host"], it["anomaly_type"]))
print("ranked_anomalies.json written")
PY
