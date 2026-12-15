#!/bin/bash
# 5-triage_benign.sh - batch 3: operationally benign alerts.
#
# Reads  enriched_queue.json, tickets of earlier batches (current directory)
# Writes tickets/batch3_benign.json
#
# An alert not handled by batches 1-2 is benign / close when it matches a
# benign pattern declared in triage_methodology.md:
#   single_fail_then_success   one login_failure, then a login_success for the
#                              same user and host within 60 s (correlated_events)
#   dhcp_renewal               dhclient "bound to ... renewal" event
#   ntp_drift_under_threshold  ntpd event with |offset| < 500 ms
#   perimeter_smb_block        dst_port 445 blocked by the firewall, source in
#                              an external zone
#   low_priority_isolated      priority_band low and the alert is not part of a
#                              correlated group
# A low-band alert that IS grouped is deferred to batches 4-6: a low score next
# to other alerts on the same host is correlation evidence, not noise.
set -euo pipefail
export LC_ALL=C

BATCH=3
OUTPUT="tickets/batch3_benign.json"
[[ -f enriched_queue.json ]] || { echo "error: enriched_queue.json not found (run 2-context_assembly.sh)" >&2; exit 1; }
mkdir -p tickets

python3 -W error - "$BATCH" "$OUTPUT" << 'PY'
import re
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


# --- batch 3 ----------------------------------------------------------------
EXTERNAL_ZONES = {"INTERNET", "unknown"}
NTP_OFFSET = re.compile(r"offset\s+([-+]?\d+(?:\.\d+)?)\s*(ms|s)?", re.IGNORECASE)


def pattern(entry):
    rec = entry["event_record"] or {}
    raw = rec.get("raw_message") or ""
    if rec.get("event_category") == "authentication" and rec.get("event_outcome") == "failure":
        ts = datetime.strptime(rec["timestamp"], FMT)
        near = [e for e in rec.get("correlated_events", [])
                if e.get("user") == rec.get("user") and e.get("hostname") == rec.get("hostname")
                and e.get("event_category") == "authentication"]
        fails = [e for e in near if e.get("event_outcome") == "failure"
                 and abs((datetime.strptime(e["timestamp"], FMT) - ts).total_seconds()) <= 60]
        wins = [e for e in near if e.get("event_outcome") == "success"
                and 0 <= (datetime.strptime(e["timestamp"], FMT) - ts).total_seconds() <= 60]
        if not fails and wins:
            return "single_fail_then_success", "one login_failure for user=%s then login_success %s within 60 s" % (
                rec.get("user"), wins[0]["record_id"])
    if rec.get("event_action") == "dhclient" or ("bound to" in raw and "renewal" in raw):
        return "dhcp_renewal", "event_action=%s raw_message shows a DHCP lease renewal" % rec.get("event_action")
    if rec.get("event_action") == "ntpd":
        m = NTP_OFFSET.search(raw)
        if m:
            ms = abs(float(m.group(1))) * (1000 if (m.group(2) or "ms").lower() == "s" else 1)
            if ms < 500:
                return "ntp_drift_under_threshold", "ntpd offset=%.1f ms is under 500 ms" % ms
    if rec.get("dst_port") == 445 and (str(rec.get("action", "")).upper() == "BLOCK" or
                                       rec.get("event_action") == "firewall_block") \
            and rec.get("src_zone") in EXTERNAL_ZONES:
        return "perimeter_smb_block", "dst_port=445 action=%s from src_zone=%s never crossed the firewall" % (
            rec.get("action"), rec.get("src_zone"))
    if entry["priority_band"] == "low" and not entry["grouped"]:
        return "low_priority_isolated", "priority_band=low (score %s) and no other alert on %s within the correlation window" % (
            entry["priority_score"], entry["event_summary"].get("hostname"))
    return None


done = handled_ids()
start = clock_start()
tickets, deferred = [], []
print("batch 3 benign")
for entry in QUEUE:
    if entry["alert_id"] in done:
        continue
    match = pattern(entry)
    if not match:
        if entry["priority_band"] == "low":
            deferred.append(entry)
        continue
    name, why = match
    tickets.append(make_ticket(entry, len(tickets) + 1, start, "benign", "close",
                               "Benign pattern %s: %s." % (name, why), benign_pattern=name))
    print("  %s  %-6s %s" % (entry["alert_ref"], entry["priority_band"], name))
for entry in deferred:
    print("  %s  %-6s deferred: grouped with %d alert(s) in %s" % (
        entry["alert_ref"], entry["priority_band"], entry["correlation_group_size"] - 1, entry["correlation_group"]))
write_batch(tickets)
print("batch size               : %d" % len(tickets))
print("tickets written          : %d" % len(tickets))
print(OUTPUT)
PY
