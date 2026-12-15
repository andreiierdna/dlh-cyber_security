#!/bin/bash
# 6-triage_ambiguous_auth.sh - batch 4: ambiguous authentication alerts.
#
# Reads  enriched_queue.json, tickets of earlier batches (current directory)
#        $HANDOFF_DIR/data/enriched_events.json (user history, last 20 events)
#        $BASELINE_PKG/baselines/baseline_summary.json (windows, failure peak)
# Writes tickets/batch4_auth.json
#
# For every auth or correlation alert not handled by batches 1-3:
#   history   the user's authentication events in the baseline window
#             (login hours, source IPs, hosts); baseline_summary.json keeps only
#             per-user counts, so the per-user detail comes from the event store
#   recent    the last 20 authentication events of the user before the alert
#   failures  login failures of the user from the alert's src_ip in the hour
#             before the alert
# Decision tree (first match wins):
#   unknown src_ip, asset CRITICAL/HIGH, user never on host -> true_positive, escalate_tier2
#   unknown src_ip, asset MEDIUM/LOW, no non-clean IOC     -> false_positive, tune_rule (unknown_ip_low_asset)
#   known src_ip, max_failures_1h_window <= failures <= 2x -> false_positive, tune_rule (baseline_edge_burst)
#   otherwise                                              -> true_positive, monitor
set -euo pipefail
export LC_ALL=C

BATCH=4
OUTPUT="tickets/batch4_auth.json"
RECENT=20
HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
SUMMARY="$BASELINE_PKG/baselines/baseline_summary.json"
[[ -f $SUMMARY ]] || SUMMARY="$BASELINE_PKG/baseline_summary.json"
[[ -f enriched_queue.json ]] || { echo "error: enriched_queue.json not found (run 2-context_assembly.sh)" >&2; exit 1; }
mkdir -p tickets
[[ -f $HANDOFF_DIR/data/enriched_events.json ]] || { echo "error: enriched_events.json not found" >&2; exit 1; }
[[ -f $SUMMARY ]] || { echo "error: baseline_summary.json not found" >&2; exit 1; }

python3 -W error - "$BATCH" "$OUTPUT" "$HANDOFF_DIR/data/enriched_events.json" "$SUMMARY" "$RECENT" << 'PY'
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


# --- batch 4 ----------------------------------------------------------------
events_path, summary_path, RECENT = sys.argv[3], sys.argv[4], int(sys.argv[5])
summary = load(summary_path)
B_START, B_END = summary["baseline_window"]["start"], summary["baseline_window"]["end"]
MAX_FAIL = summary["auth"]["max_failures_1h_window"]["value"]

done = handled_ids()
targets = [e for e in QUEUE if e["alert_id"] not in done and e["rule_category"] in ("auth", "correlation")]
users = {(e["event_summary"].get("user") or "").lower() for e in targets} - {""}
needles = [('"user":"%s"' % u).encode() for u in users]
history = {u: {"logins": 0, "hours": set(), "src_ips": set(), "hosts": set()} for u in users}
auth_events = {u: [] for u in users}
if targets:
    with open(events_path, "rb") as fh:
        for raw in fh:
            if not any(n in raw for n in needles):
                continue
            rec = json.loads(raw)
            user = (rec.get("user") or "").lower()
            if user not in users or rec.get("event_category") != "authentication":
                continue
            auth_events[user].append({k: rec.get(k) for k in ("record_id", "timestamp", "hostname", "src_ip",
                                                              "event_action", "event_outcome")})
            if B_START <= rec["timestamp"] < B_END and rec.get("event_outcome") == "success":
                h = history[user]
                h["logins"] += 1
                h["hours"].add(int(rec["timestamp"][11:13]))
                if rec.get("src_ip"):
                    h["src_ips"].add(rec["src_ip"])
                if rec.get("hostname"):
                    h["hosts"].add(rec["hostname"].lower())

start = clock_start()
tickets = []
print("batch 4 ambiguous authentication")
for entry in targets:
    summ = entry["event_summary"]
    user = (summ.get("user") or "").lower()
    host = (summ.get("hostname") or "").lower()
    src = summ.get("src_ip")
    ts = summ["timestamp"]
    hist = history.get(user, {"logins": 0, "hours": set(), "src_ips": set(), "hosts": set()})
    recent = sorted((e for e in auth_events.get(user, []) if e["timestamp"] <= ts),
                    key=lambda e: (e["timestamp"], e["record_id"]))[-RECENT:]
    hour_ago = (datetime.strptime(ts, FMT) - timedelta(hours=1)).strftime(FMT)
    failures = sum(1 for e in auth_events.get(user, []) if e["event_outcome"] == "failure"
                   and e["src_ip"] == src and hour_ago <= e["timestamp"] <= ts)
    crit = ((entry["asset"] or {}).get("criticality") or "UNKNOWN").upper()
    known_ip = bool(src) and src in hist["src_ips"]
    host_seen = host in hist["hosts"]
    flagged = [h for h in entry["ioc_hits"] if h["ioc_flag"]]
    checked = ("src_ip=%s (in user's %d baseline source IPs: %s); asset.criticality=%s; user on %s in baseline: %s; "
               "failures from src_ip in last hour=%d vs max_failures_1h_window=%d; non-clean IOC hits=%d" % (
                   src, len(hist["src_ips"]), known_ip, crit, host, host_seen, failures, MAX_FAIL, len(flagged)))
    extra = {}
    if src and not known_ip and crit in ("CRITICAL", "HIGH") and not host_seen:
        cls, action, short = "true_positive", "escalate_tier2", "escalate"
        why = "Unknown source on a %s asset for an account never seen on this host: %s." % (crit, checked)
    elif src and not known_ip and crit in ("MEDIUM", "LOW") and not flagged:
        cls, action, short = "false_positive", "tune_rule", "tune_rule"
        why = "Unknown source IP on a %s asset with no IOC hit: %s." % (crit, checked)
        extra["fp_reason"] = "unknown_ip_low_asset"
    elif known_ip and MAX_FAIL <= failures <= 2 * MAX_FAIL:
        cls, action, short = "false_positive", "tune_rule", "tune_rule"
        why = "Failure burst at the baseline edge from a known source: %s." % checked
        extra["fp_reason"] = "baseline_edge_burst"
    else:
        cls, action, short = "true_positive", "monitor", "monitor"
        why = "Ambiguous: no decision-tree branch is conclusive, monitored pending more context. Checked %s." % checked
    ticket = make_ticket(entry, len(tickets) + 1, start, cls, action, why, **extra)
    ticket["evidence_refs"] = evidence(entry) + [e["record_id"] for e in recent if e["record_id"] not in evidence(entry)]
    ticket["user_history"] = {"baseline_logins": hist["logins"], "login_hours": sorted(hist["hours"]),
                              "src_ip_count": len(hist["src_ips"]), "hosts": sorted(hist["hosts"]),
                              "src_ip_known": known_ip, "host_seen": host_seen, "failures_last_hour": failures,
                              "max_failures_1h_window": MAX_FAIL}
    tickets.append(ticket)
    print("  %s  %-32s %-15s %s" % (entry["alert_ref"], rule_label(entry)[:32], cls, short))
write_batch(tickets)
print("batch size               : %d" % len(tickets))
print("tickets written          : %d" % len(tickets))
print(OUTPUT)
PY
