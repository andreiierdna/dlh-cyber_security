#!/bin/bash
# 9-triage_priority_conflicts.sh - batch 7: priority conflicts and fall-through.
#
# Reads  enriched_queue.json, tickets of batches 1-6 (current directory)
# Writes tickets/batch7_overrides.json
#
# Override patterns, first match per alert (override_reason in brackets):
#   [critical_data_asset] priority_band low/medium, asset CRITICAL, data
#       classification PHI/PCI/CONFIDENTIAL -> true_positive, escalate_tier2,
#       priority raised to critical
#   [test_asset_not_production] priority_band critical, asset LOW, role test
#       -> false_positive, monitor
#   [regulated_zone_unknown_reputation] every IOC hit unknown, asset in a
#       regulated zone (PHI/PCI data or MEDICAL_IOT) -> recommended_action monitor
#   [correlated_incident_true_positive] latest ticket false_positive or benign
#       but the alert's batch 6 incident is true_positive -> true_positive with
#       the incident's action (methodology: grouped alerts are judged with
#       their incident, not alone)
# Alerts with no ticket from batches 1-5 and no override are carried forward
# as true_positive / monitor for human review. Override tickets supersede the
# alert's earlier ticket; downstream tasks use the latest ticket per alert.
set -euo pipefail
export LC_ALL=C

BATCH=7
OUTPUT="tickets/batch7_overrides.json"
[[ -f enriched_queue.json ]] || { echo "error: enriched_queue.json not found (run 2-context_assembly.sh)" >&2; exit 1; }
mkdir -p tickets

python3 -W error - "$BATCH" "$OUTPUT" << 'PY'
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

BATCH, OUTPUT = int(sys.argv[1]), sys.argv[2]
FMT = "%Y-%m-%dT%H:%M:%SZ"
BATCH_FILES = ["batch1_clearcut_tp.json", "batch2_clearcut_fp.json", "batch3_benign.json", "batch4_auth.json",
               "batch5_proc_net.json", "batch6_incidents.json", "batch7_overrides.json"]
EFFORT = {1: 300, 2: 240, 3: 180, 4: 900, 5: 600, 6: 900, 7: 300}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


QUEUE = load("enriched_queue.json")


def earlier_tickets():
    out = []
    for n, name in enumerate(BATCH_FILES[:BATCH - 1], 1):
        path = os.path.join("tickets", name)
        if os.path.isfile(path):
            out += [dict(t, _batch=n) for t in load(path)]
    return out


def handled_ids():
    return {t["alert_id"] for t in earlier_tickets() if t.get("_batch") != 6}


def clock_start():
    stamps = [t["created_at"] for t in earlier_tickets()]
    base = max(stamps) if stamps else (QUEUE[0]["generated_at"] if QUEUE else "1970-01-01T00:00:00Z")
    return datetime.strptime(base, FMT).replace(tzinfo=timezone.utc)


def techniques(entry):
    return sorted({t[7:].upper() for t in entry["rule_tags"] if t.startswith("attack.t")})


def evidence(entry):
    return [entry["event_ref"]["record_id"]] + list(entry.get("merged_event_refs", []))


def compact_iocs(entry):
    return [{"indicator": h["indicator"], "matched_field": h["matched_field"], "reputation": h["reputation"],
             "categories": h.get("categories", []), "ioc_flag": h["ioc_flag"]} for h in entry["ioc_hits"]]


def make_ticket(entry, seq, start, classification, action, justification, **extra):
    effort = EFFORT[BATCH]
    ticket = {
        "ticket_id": "TKT-B%d-%s" % (BATCH, hashlib.sha1(entry["alert_id"].encode()).hexdigest()[:12]),
        "alert_id": entry["alert_id"],
        "alert_ref": entry["alert_ref"],
        "batch": BATCH,
        "classification": classification,
        "justification": justification,
        "evidence_refs": evidence(entry),
        "ioc_hits": compact_iocs(entry),
        "attack_techniques": techniques(entry),
        "recommended_action": action,
        "analyst_time_seconds": effort,
        "created_at": (start + timedelta(seconds=effort * seq)).strftime(FMT),
        "rule_id": entry["rule_id"],
        "rule_file": entry["rule_file"],
        "rule_title": entry["rule_title"],
        "rule_category": entry["rule_category"],
        "hostname": entry["event_summary"]["hostname"],
        "priority_band": entry["priority_band"],
        "priority_score": entry["priority_score"],
        "grouped": entry["grouped"],
        "correlation_group": entry["correlation_group"],
    }
    ticket.update(extra)
    return ticket


def write_batch(tickets):
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(OUTPUT) + ".", dir=os.path.dirname(os.path.abspath(OUTPUT)))
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(tickets, out, indent=2, ensure_ascii=False)
        out.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUTPUT)


def rule_label(entry):
    name = os.path.basename(entry["rule_file"])[:-4]
    return "%s %s" % (name[:3], name[4:])


# --- batch 7 ----------------------------------------------------------------
REGULATED_DATA = {"PHI", "PCI", "CONFIDENTIAL"}
latest, incident_of = {}, {}
for t in sorted(earlier_tickets(), key=lambda t: t["_batch"]):
    if t["_batch"] == 6:
        for alert_id in t["contributing_alerts"]:
            incident_of[alert_id] = t
    else:
        latest[t["alert_id"]] = t

start = clock_start()
tickets, carried = [], 0
print("batch 7 priority conflicts")
for entry in QUEUE:
    asset = entry["asset"] or {}
    crit = (asset.get("criticality") or "UNKNOWN").upper()
    data = (asset.get("data_classification") or "").upper()
    role = (asset.get("role") or "").lower()
    band = entry["priority_band"]
    prev = latest.get(entry["alert_id"])
    incident = incident_of.get(entry["alert_id"])
    hits = entry["ioc_hits"]
    override = None
    if band in ("low", "medium") and crit == "CRITICAL" and data in REGULATED_DATA:
        override = ("critical_data_asset", "true_positive", "escalate_tier2",
                    "priority_band=%s conflicts with asset.criticality=CRITICAL and asset.data_classification=%s on %s; "
                    "priority raised to critical" % (band, data, entry["event_summary"]["hostname"]))
    elif band == "critical" and crit == "LOW" and "test" in role:
        override = ("test_asset_not_production", "false_positive", "monitor",
                    "priority_band=critical but asset.criticality=LOW and asset.role=%s" % asset.get("role"))
    elif hits and all(h["reputation"] == "unknown" for h in hits) and asset.get("regulated"):
        override = ("regulated_zone_unknown_reputation", prev["classification"] if prev else "true_positive", "monitor",
                    "all ioc_hits reputation=unknown on regulated zone %s" % asset.get("network_zone"))
    elif prev and prev["classification"] in ("false_positive", "benign") and incident \
            and incident["classification"] == "true_positive":
        override = ("correlated_incident_true_positive", "true_positive", incident["recommended_action"],
                    "%s classified %s by %s, but its incident %s is true_positive (%s)" % (
                        entry["alert_ref"], prev["classification"], prev["ticket_id"], incident["ticket_id"],
                        ", ".join(incident["rule_categories"])))
    if override:
        reason, cls, action, why = override
        extra = {"override_reason": reason, "supersedes": prev["ticket_id"] if prev else None}
        if reason == "critical_data_asset":
            extra["priority_override"] = {"from": band, "to": "critical"}
        tickets.append(make_ticket(entry, len(tickets) + 1, start, cls, action,
                                   "Override %s: %s." % (reason, why), **extra))
        print("  %s  %-8s -> %-15s %s" % (entry["alert_ref"], band, cls if reason != "regulated_zone_unknown_reputation"
                                         else "monitor", reason))
    elif not prev:
        carried += 1
        tickets.append(make_ticket(entry, len(tickets) + 1, start, "true_positive", "monitor",
                                   "Fell through batches 1-6 without a verdict (rule_category=%s, priority_band=%s); "
                                   "requires human review." % (entry["rule_category"], band),
                                   override_reason=None, carried_forward=True))
write_batch(tickets)
print("unclassified carried forward : %d" % carried)
print("tickets written              : %d" % len(tickets))
print(OUTPUT)
PY
