#!/bin/bash
# 8-triage_correlation.sh - batch 6: multi-alert correlation into incidents.
#
# Reads  enriched_queue.json, tickets of batches 1-5 (current directory)
# Writes tickets/batch6_incidents.json
#
# Groups are the correlation_group keys of 2-context_assembly.sh: alerts on
# the same hostname whose event_summary timestamps chain within 600 s. Each
# group of two or more alerts becomes one incident ticket:
#   confidence      high_confidence (>= 3 alerts), medium_confidence (2)
#   classification  true_positive if any member's latest ticket is
#                   true_positive, else fresh from the highest priority member
#                   (band medium or above -> true_positive, low -> benign)
#   action          escalate_tier2 when high_confidence on a CRITICAL/HIGH
#                   asset, when a member is already escalated, or when the
#                   group spans two rule categories on a PHI/PCI asset
#                   (methodology escalation criterion); monitor otherwise
# Member tickets keep grouped: true from the context assembly.
set -euo pipefail
export LC_ALL=C

BATCH=6
OUTPUT="tickets/batch6_incidents.json"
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


# --- batch 6 ----------------------------------------------------------------
RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
latest = {}
for t in sorted(earlier_tickets(), key=lambda t: t["_batch"]):
    if t["_batch"] != 6:
        latest[t["alert_id"]] = t

groups = {}
for entry in QUEUE:
    if entry["grouped"]:
        groups.setdefault(entry["correlation_group"], []).append(entry)

start = clock_start()
tickets = []
print("batch 6 correlated incidents")
for key in sorted(groups, key=lambda k: (min(e["event_summary"]["timestamp"] for e in groups[k]), k)):
    members = sorted(groups[key], key=lambda e: (e["event_summary"]["timestamp"], e["alert_ref"]))
    top = max(members, key=lambda e: (e["priority_score"], RANK[e["priority_band"]], e["alert_ref"]))
    prior = [latest[e["alert_id"]] for e in members if e["alert_id"] in latest]
    asset = top["asset"] or {}
    crit = (asset.get("criticality") or "UNKNOWN").upper()
    data = (asset.get("data_classification") or "").upper()
    categories = sorted({e["rule_category"] for e in members})
    confidence = "high_confidence" if len(members) >= 3 else "medium_confidence"
    if any(t["classification"] == "true_positive" for t in prior):
        cls = "true_positive"
        basis = "member ticket(s) %s already true_positive" % ", ".join(
            t["ticket_id"] for t in prior if t["classification"] == "true_positive")
    else:
        cls = "true_positive" if RANK[top["priority_band"]] >= RANK["medium"] else "benign"
        basis = "fresh evaluation of highest priority member %s (priority_band=%s)" % (top["alert_ref"], top["priority_band"])
    reasons = []
    if confidence == "high_confidence" and crit in ("CRITICAL", "HIGH"):
        reasons.append("high_confidence on a %s asset" % crit)
    if any(t["recommended_action"] == "escalate_tier2" for t in prior):
        reasons.append("a member ticket is already escalate_tier2")
    if len(categories) >= 2 and data in ("PHI", "PCI"):
        reasons.append("rule categories %s on a %s asset" % ("+".join(categories), data))
    action = "escalate_tier2" if cls == "true_positive" and reasons else "monitor"
    ticket = make_ticket(top, len(tickets) + 1, start, cls, action,
                         "Incident of %d alerts on %s within 600 s (%s); %s; action: %s." % (
                             len(members), top["event_summary"]["hostname"], confidence, basis,
                             "; ".join(reasons) if action == "escalate_tier2" else "no escalation criterion met"))
    ticket.update({
        "ticket_id": key,
        "incident_key": key,
        "primary_alert_ref": top["alert_ref"],
        "contributing_alerts": [e["alert_id"] for e in members],
        "contributing_alert_refs": [e["alert_ref"] for e in members],
        "contributing_rules": sorted({e["rule_file"] for e in members}),
        "rule_categories": categories,
        "confidence": confidence,
        "incident_window": {"start": members[0]["event_summary"]["timestamp"],
                            "end": members[-1]["event_summary"]["timestamp"]},
        "evidence_refs": sorted({r for e in members for r in evidence(e)}),
        "ioc_hits": sorted({json.dumps(h, sort_keys=True) for e in members for h in compact_iocs(e)}),
        "attack_techniques": sorted({t for e in members for t in techniques(e)}),
        "grouped": True,
    })
    ticket["ioc_hits"] = [json.loads(h) for h in ticket["ioc_hits"]]
    tickets.append(ticket)
    print("  %-44s alerts=%d  %-17s %s" % (key, len(members), confidence,
                                           "escalate" if action == "escalate_tier2" else "monitor"))
write_batch(tickets)
print("incidents assembled      : %d" % len(tickets))
print("alerts regrouped         : %d" % sum(len(t["contributing_alerts"]) for t in tickets))
print(OUTPUT)
PY
