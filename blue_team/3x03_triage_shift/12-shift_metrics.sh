#!/bin/bash
# 12-shift_metrics.sh - SOC KPIs of the shift.
#
# Reads  tickets/batch*_*.json, enriched_queue.json, queue_assessment.json,
#        triage_methodology.md (SLA section; METHODOLOGY overrides the path)
# Writes shift_metrics.json
#
# Alert verdicts are the latest ticket per alert (batch 7 supersedes earlier
# batches); batch 6 incident tickets are counted separately.
#   fp_rate           false_positive verdicts / alert tickets
#   escalation_ratio  escalate_tier2 verdicts / alert tickets
#   mttd_seconds      median(alert generated_at - event timestamp), true positives
#   mttr_seconds      median(ticket created_at - alert generated_at), all verdicts
#   sla_compliance    % of alert tickets whose analyst_time_seconds fits the
#                     budget of the alert's priority band in the methodology
# shift_start = queue generated_at, shift_end = last ticket created_at.
set -euo pipefail
export LC_ALL=C

METHODOLOGY="${METHODOLOGY:-triage_methodology.md}"
OUTPUT="${1:-shift_metrics.json}"
for f in enriched_queue.json queue_assessment.json "$METHODOLOGY"; do
    [[ -f $f ]] || { echo "error: $f not found" >&2; exit 1; }
done
compgen -G "tickets/batch*_*.json" > /dev/null || { echo "error: no tickets/batch*_*.json found" >&2; exit 1; }

python3 -W error - "$METHODOLOGY" "$OUTPUT" << 'PY'
import glob
import json
import os
import re
import statistics
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone

methodology, out_path = sys.argv[1:3]
FMT = "%Y-%m-%dT%H:%M:%SZ"
UNITS = {"minute": 60, "minutes": 60, "hour": 3600, "hours": 3600}
CLASSES = ("true_positive", "false_positive", "benign", "escalated")


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def batch_no(path):
    return int(re.search(r"batch(\d+)_", path).group(1))


def hms(seconds):
    if seconds is None:
        return "n/a"
    seconds = int(round(seconds))
    return "%02d:%02d:%02d" % (seconds // 3600, seconds % 3600 // 60, seconds % 60)


with open(methodology, encoding="utf-8") as fh:
    text = fh.read()
section = re.search(r"^## SLA\s*$(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
if not section:
    sys.exit("error: no '## SLA' section in %s" % methodology)
SLA = {}
for band, amount, unit in re.findall(r"\b(critical|high|medium|low)\b\D*?(\d+)\s*(minutes?|hours?)", section.group(1)):
    SLA.setdefault(band, int(amount) * UNITS[unit])
missing = [b for b in ("critical", "high", "medium", "low") if b not in SLA]
if missing:
    sys.exit("error: SLA section lacks a budget for %s" % ", ".join(missing))

queue = {e["alert_id"]: e for e in load("enriched_queue.json")}
assessment = load("queue_assessment.json")
tickets = []
for path in sorted(glob.glob("tickets/batch*_*.json"), key=batch_no):
    tickets += [dict(t, _batch=batch_no(path)) for t in load(path)]
latest, incidents = {}, []
for t in sorted(tickets, key=lambda t: t["_batch"]):
    if t["_batch"] == 6:
        incidents.append(t)
    else:
        latest[t["alert_id"]] = t
verdicts = list(latest.values())
total = len(verdicts)
by_class = Counter({c: 0 for c in CLASSES})
by_class.update(t["classification"] for t in verdicts)
escalations = sum(1 for t in verdicts if t["recommended_action"] == "escalate_tier2")

mttd = [(ts(queue[t["alert_id"]]["generated_at"]) - ts(queue[t["alert_id"]]["event_summary"]["timestamp"])).total_seconds()
        for t in verdicts if t["classification"] == "true_positive"]
mttr = [(ts(t["created_at"]) - ts(queue[t["alert_id"]]["generated_at"])).total_seconds() for t in verdicts]
within = [t for t in verdicts if t["analyst_time_seconds"] <= SLA[queue[t["alert_id"]]["priority_band"]]]

per_rule = defaultdict(Counter)
titles = {}
for t in verdicts:
    per_rule[t["rule_id"]][t["classification"]] += 1
    titles[t["rule_id"]] = t["rule_file"]
created = [t["created_at"] for t in tickets]
doc = {
    "generated_by": "12-shift_metrics.sh",
    "shift_start": assessment["queue_generated_at"],
    "shift_end": max(created) if created else assessment["queue_generated_at"],
    "queue_size": assessment["queue_size"],
    "tickets_total": total,
    "tickets_all_batches": len(tickets),
    "tickets_by_classification": dict(by_class),
    "incidents_total": len(incidents),
    "incidents_escalated": sum(1 for t in incidents if t["recommended_action"] == "escalate_tier2"),
    "fp_rate": round(by_class["false_positive"] / total, 3) if total else 0.0,
    "escalation_ratio": round(escalations / total, 3) if total else 0.0,
    "mttd_seconds": statistics.median(mttd) if mttd else None,
    "mttr_seconds": statistics.median(mttr) if mttr else None,
    "sla_budgets_seconds": SLA,
    "sla_compliance": round(100.0 * len(within) / total, 1) if total else 0.0,
    "per_rule_metrics": {r: {"rule_file": titles[r], "tp": c["true_positive"], "fp": c["false_positive"],
                             "benign": c["benign"],
                             "fp_rate": round(c["false_positive"] / sum(c.values()), 3)}
                         for r, c in sorted(per_rule.items(), key=lambda kv: titles[kv[0]])},
    "definitions": {"verdict": "latest ticket per alert; batch 7 overrides supersede",
                    "mttd": "median(generated_at - event timestamp) over true positives",
                    "mttr": "median(created_at - generated_at) over all verdicts",
                    "clock": "ticket created_at follows the simulated shift clock of the batch scripts"},
}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

print("=== SHIFT METRICS %s ===" % doc["shift_start"][:10])
print("tickets total         : %d" % total)
for c in CLASSES:
    print("  %-19s : %2d" % (c, by_class[c]))
print("incidents             : %d (%d escalated)" % (len(incidents), doc["incidents_escalated"]))
print("fp_rate               : %.3f" % doc["fp_rate"])
print("escalation_ratio      : %.3f" % doc["escalation_ratio"])
print("mttd                  : %s" % hms(doc["mttd_seconds"]))
print("mttr                  : %s" % hms(doc["mttr_seconds"]))
print("sla compliance        : %.1f %%" % doc["sla_compliance"])
print("%s written" % os.path.basename(out_path))
PY
