#!/bin/bash
# 3-triage_clearcut_tp.sh - batch 1: clear-cut true positives.
#
# Reads  enriched_queue.json (current directory)
# Writes tickets/batch1_clearcut_tp.json
#
# Selects alerts matching ALL of: priority_band critical, at least one IOC hit
# with reputation malicious, and a baseline violation of the rule's category
# (baseline_deviation.violated). Each becomes a true_positive / escalate_tier2
# ticket naming the IOC categories and the violated baseline fields.
#
# Ticket clock: tickets are timed on a simulated shift clock that starts at the
# queue's generated_at (or the last created_at of earlier batches) and advances
# by the batch's analyst effort per ticket, so reruns are byte-identical.
set -euo pipefail
export LC_ALL=C

BATCH=1
OUTPUT="tickets/batch1_clearcut_tp.json"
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


# --- batch 1 ----------------------------------------------------------------
done = handled_ids()
start = clock_start()
tickets = []
print("batch 1 clear-cut true positives")
for entry in QUEUE:
    if entry["alert_id"] in done or entry["priority_band"] != "critical":
        continue
    malicious = [h for h in entry["ioc_hits"] if h["reputation"] == "malicious"]
    violated = [c for c in entry["baseline_deviation"]["checks"] if c["violated"]]
    if not malicious or not violated:
        continue
    justification = (
        "priority_band=critical; ioc %s=%s is malicious (categories: %s); baseline violated: %s." % (
            malicious[0]["matched_field"], malicious[0]["indicator"], ", ".join(malicious[0].get("categories", [])),
            "; ".join("%s does not contain %s" % (c["field"], c["value"]) for c in violated)))
    tickets.append(make_ticket(entry, len(tickets) + 1, start, "true_positive", "escalate_tier2", justification,
                               baseline_fields_violated=[c["field"] for c in violated]))
    print("  %s  %-32s %-15s malicious  ESCALATE" % (entry["alert_ref"], rule_label(entry)[:32],
                                                    entry["event_summary"]["hostname"]))
write_batch(tickets)
print("batch size               : %d" % len(tickets))
print("tickets written          : %d" % len(tickets))
print(OUTPUT)
PY
