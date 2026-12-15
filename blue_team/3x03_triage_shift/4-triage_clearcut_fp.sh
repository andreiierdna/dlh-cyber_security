#!/bin/bash
# 4-triage_clearcut_fp.sh - batch 2: clear-cut false positives.
#
# Reads  enriched_queue.json, tickets of earlier batches (current directory)
#        $HANDOFF_DIR/context/asset_inventory.json (service_accounts)
#        $HANDOFF_DIR/context/network_zones.json (management zone CIDRs)
# Writes tickets/batch2_clearcut_fp.json
#
# An alert not handled by batch 1 is a false_positive / tune_rule when ANY
# signature matches (fp_reason in brackets):
#   [service_account_activity] user starts with the service account prefix
#       (longest common prefix of asset_inventory.json service_accounts, svc_)
#       and the rule category is auth or process
#   [management_subnet] src_ip inside a MANAGEMENT_ZONE CIDR of
#       network_zones.json (the inventory declares no management_subnets key)
#       and the rule category is network
#   [baseline_match] the event's process_name is in
#       baseline_host_profile.process.expected for the target host
#   [clean_ioc_no_deviation] at least one IOC hit, all clean, and no
#       baseline_deviation violation
set -euo pipefail
export LC_ALL=C

BATCH=2
OUTPUT="tickets/batch2_clearcut_fp.json"
MANAGEMENT_ZONE=ADMIN
HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
[[ -f enriched_queue.json ]] || { echo "error: enriched_queue.json not found (run 2-context_assembly.sh)" >&2; exit 1; }
mkdir -p tickets

python3 -W error - "$BATCH" "$OUTPUT" "$HANDOFF_DIR" "$MANAGEMENT_ZONE" << 'PY'
import ipaddress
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


# --- batch 2 ----------------------------------------------------------------
handoff, management_zone = sys.argv[3], sys.argv[4]
inventory = load(os.path.join(handoff, "context", "asset_inventory.json"))
zones = load(os.path.join(handoff, "context", "network_zones.json"))["zones"]
accounts = sorted(a["account"].lower() for a in inventory.get("service_accounts", []) if a.get("account"))
PREFIX = os.path.commonprefix(accounts) if len(accounts) > 1 else ""
MGMT = [ipaddress.ip_network(c, strict=False) for z in zones if z["zone_id"] == management_zone for c in z["cidrs"]]


def in_management(ip):
    try:
        return bool(ip) and any(ipaddress.ip_address(ip) in net for net in MGMT)
    except ValueError:
        return False


def signature(entry):
    summ, rec = entry["event_summary"], entry["event_record"] or {}
    user = (summ.get("user") or "").lower()
    category = entry["rule_category"]
    if PREFIX and user.startswith(PREFIX) and category in ("auth", "process"):
        return "service_account_activity", "user=%s matches the service account prefix %s from asset_inventory.json" % (
            summ["user"], PREFIX)
    src = summ.get("src_ip") or rec.get("src_ip")
    if category == "network" and in_management(src):
        return "management_subnet", "src_ip=%s is inside the %s management subnets %s" % (
            src, management_zone, ", ".join(map(str, MGMT)))
    process = summ.get("process_name") or rec.get("process_name")
    if process and process in entry["baseline_host_profile"]["process"]["expected"]:
        return "baseline_match", "process_name=%s is in baseline_host_profile.process.expected for %s" % (
            process, summ.get("hostname"))
    hits = entry["ioc_hits"]
    if hits and all(h["reputation"] == "clean" for h in hits) and not entry["baseline_deviation"]["violated"]:
        return "clean_ioc_no_deviation", "ioc %s reputation=clean and baseline_deviation.violated=false" % (
            ", ".join(h["indicator"] for h in hits))
    return None


done = handled_ids()
start = clock_start()
tickets = []
print("batch 2 clear-cut false positives")
for entry in QUEUE:
    if entry["alert_id"] in done:
        continue
    match = signature(entry)
    if not match:
        continue
    reason, why = match
    tickets.append(make_ticket(entry, len(tickets) + 1, start, "false_positive", "tune_rule",
                               "False positive signature %s: %s." % (reason, why), fp_reason=reason))
    print("  %s  %-32s CLOSE  %s" % (entry["alert_ref"], rule_label(entry)[:32], reason))
write_batch(tickets)
print("batch size               : %d" % len(tickets))
print("tickets written          : %d" % len(tickets))
print(OUTPUT)
PY
