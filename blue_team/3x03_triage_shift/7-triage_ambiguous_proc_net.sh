#!/bin/bash
# 7-triage_ambiguous_proc_net.sh - batch 5: ambiguous process and network alerts.
#
# Reads  enriched_queue.json, tickets of earlier batches (current directory)
#        $BASELINE_PKG/baselines/baseline_summary.json (other hosts' baselines)
# Writes tickets/batch5_proc_net.json
#
# For every process or network alert not handled by batches 1-4, extracts
# process_name / parent_process_name / command_line or dst_ip / dst_host /
# dst_port from the event record, then (first match wins):
#   any IOC hit malicious                               -> true_positive, escalate_tier2
#   IOC suspicious, asset CRITICAL/HIGH                 -> true_positive, monitor
#   IOC suspicious, asset MEDIUM/LOW, process or dst_ip
#     in the baseline of another host                   -> false_positive, tune_rule
#                                                          (suspicious_but_baseline_known_elsewhere)
#   IOC hits all clean, no baseline deviation           -> false_positive, tune_rule (clean_ioc_no_deviation)
#   otherwise                                           -> true_positive, monitor
set -euo pipefail
export LC_ALL=C

BATCH=5
OUTPUT="tickets/batch5_proc_net.json"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
SUMMARY="$BASELINE_PKG/baselines/baseline_summary.json"
[[ -f $SUMMARY ]] || SUMMARY="$BASELINE_PKG/baseline_summary.json"
[[ -f enriched_queue.json ]] || { echo "error: enriched_queue.json not found (run 2-context_assembly.sh)" >&2; exit 1; }
mkdir -p tickets
[[ -f $SUMMARY ]] || { echo "error: baseline_summary.json not found" >&2; exit 1; }

python3 -W error - "$BATCH" "$OUTPUT" "$SUMMARY" << 'PY'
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


# --- batch 5 ----------------------------------------------------------------
summary = load(sys.argv[3])
PROCS = {h: {p["process"] for p in procs} for h, procs in summary["process"]["per_host"].items()}
DESTS = {h: set(d) for h, d in summary["network"]["per_host_destinations"].items()}
IP_HOST = {h["ip"]: h["hostname"] for h in summary["host_inventory"] if h.get("ip")}


def known_elsewhere(host, process, dst):
    others = []
    for h, procs in PROCS.items():
        if h != host and process and process in procs:
            others.append(h)
    for h, dests in DESTS.items():
        if h != host and dst and dst in dests:
            others.append(h)
    return sorted(set(others))


done = handled_ids()
start = clock_start()
tickets = []
print("batch 5 ambiguous process and network")
for entry in QUEUE:
    if entry["alert_id"] in done or entry["rule_category"] not in ("process", "network"):
        continue
    summ, rec = entry["event_summary"], entry["event_record"] or {}
    host = (summ.get("hostname") or "").lower()
    process = summ.get("process_name") or rec.get("process_name")
    parent, command = rec.get("parent_process_name"), rec.get("command_line")
    dst = summ.get("dst_ip") or rec.get("dst_ip")
    port = rec.get("dst_port")
    crit = ((entry["asset"] or {}).get("criticality") or "UNKNOWN").upper()
    hits = entry["ioc_hits"]
    malicious = [h for h in hits if h["reputation"] == "malicious"]
    suspicious = [h for h in hits if h["reputation"] == "suspicious"]
    violated = [c for c in entry["baseline_deviation"]["checks"] if c["violated"]]
    if entry["rule_category"] == "process":
        observed = "process_name=%s parent_process_name=%s command_line=%r" % (process, parent, command)
    else:
        observed = "dst_ip=%s dst_host=%s dst_port=%s" % (dst, IP_HOST.get(dst, "external"), port)
    checked = "%s; asset.criticality=%s; IOC reputations=%s; baseline violations=%s" % (
        observed, crit, ",".join(h["reputation"] for h in hits) or "none",
        "; ".join("%s lacks %s" % (c["field"], c["value"]) for c in violated) or "none")
    extra = {"observed": {"process_name": process, "parent_process_name": parent, "command_line": command,
                          "dst_ip": dst, "dst_host": IP_HOST.get(dst), "dst_port": port}}
    elsewhere = known_elsewhere(host, process, dst)
    if malicious:
        cls, action, short = "true_positive", "escalate_tier2", "escalate"
        h = malicious[0]
        why = "IOC %s=%s is malicious (%s; feeds %s): %s." % (h["matched_field"], h["indicator"],
                                                             ", ".join(h.get("categories", [])),
                                                             ", ".join(h.get("source_feeds", [])) or "n/a", checked)
    elif suspicious and crit in ("CRITICAL", "HIGH"):
        cls, action, short = "true_positive", "monitor", "monitor"
        why = "Suspicious IOC on a %s asset: %s." % (crit, checked)
    elif suspicious and crit in ("MEDIUM", "LOW") and elsewhere:
        cls, action, short = "false_positive", "tune_rule", "tune_rule"
        why = "Suspicious IOC but baseline of %s already contains it: %s." % (", ".join(elsewhere), checked)
        extra["fp_reason"] = "suspicious_but_baseline_known_elsewhere"
    elif hits and all(h["reputation"] == "clean" for h in hits) and not violated:
        cls, action, short = "false_positive", "tune_rule", "tune_rule"
        why = "Clean IOC and no baseline deviation: %s." % checked
        extra["fp_reason"] = "clean_ioc_no_deviation"
    else:
        cls, action, short = "true_positive", "monitor", "monitor"
        why = "No conclusive branch; monitored. Checked %s." % checked
    tickets.append(make_ticket(entry, len(tickets) + 1, start, cls, action, why, **extra))
    print("  %s  %-32s %-15s %s" % (entry["alert_ref"], rule_label(entry)[:32], cls, short))
write_batch(tickets)
print("batch size               : %d" % len(tickets))
print("tickets written          : %d" % len(tickets))
print(OUTPUT)
PY
