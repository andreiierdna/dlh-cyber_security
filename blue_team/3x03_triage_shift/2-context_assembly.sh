#!/bin/bash
# 2-context_assembly.sh - join every queued alert with all triage context once.
#
# Reads  $CATALOG_DIR/alerts/alert_queue.json, $CATALOG_DIR/rules/{sigma,tuned}/
#        $HANDOFF_DIR/context/asset_inventory.json, network_zones.json
#        $HANDOFF_DIR/data/enriched_events.json
#        $BASELINE_PKG/baselines/baseline_summary.json
#        $ASSETS_DIR/ioc_context.json
# Writes enriched_queue.json (current directory); creates tickets/
#
# Per alert, in addition to every original field:
#   priority_band          critical >= 20, high 10-19.x, medium 5-9.x, low < 5
#   rule_category          auth | process | network | file | correlation, from
#                          the rule logsource; rule_tags from the rule file
#   asset                  inventory record + network_zone, regulated (zone holds
#                          PHI/PCI or is MEDICAL_IOT), null if the host is unknown
#   baseline_host_profile  auth / process / network / file slices of
#                          baseline_summary.json for the host
#   baseline_deviation     checks of the alert against those slices
#   event_record           enriched event of event_ref, with correlated_events:
#                          events on the same host or of the same user within
#                          +/- CORRELATED_SECONDS (at most CORRELATED_MAX)
#   ioc_hits               ioc_context.json entries for every IP in the alert or
#                          event; ioc_flag = reputation != clean
#   correlation_group      incident key shared by alerts on the same host whose
#                          timestamps chain within GROUP_SECONDS; grouped = the
#                          group has two or more alerts
set -euo pipefail
export LC_ALL=C

CATALOG_DIR="${CATALOG_DIR:-$HOME/3x02_package/detection_catalog}"
HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x03_assets}"
CORRELATED_SECONDS=600
CORRELATED_MAX=50
GROUP_SECONDS=600

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
SUMMARY="$BASELINE_PKG/baselines/baseline_summary.json"
[[ -f $SUMMARY ]] || SUMMARY="$BASELINE_PKG/baseline_summary.json"
for f in "$CATALOG_DIR/alerts/alert_queue.json" "$HANDOFF_DIR/context/asset_inventory.json" \
    "$HANDOFF_DIR/context/network_zones.json" "$HANDOFF_DIR/data/enriched_events.json" "$SUMMARY" \
    "$ASSETS_DIR/ioc_context.json"; do
    [[ -f $f ]] || { echo "error: not found: $f" >&2; exit 1; }
done
mkdir -p tickets

python3 -W error - "$CATALOG_DIR" "$HANDOFF_DIR" "$SUMMARY" "$ASSETS_DIR/ioc_context.json" \
    "$CORRELATED_SECONDS" "$CORRELATED_MAX" "$GROUP_SECONDS" << 'PY'
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import yaml

catalog, handoff, summary_path, ioc_path = sys.argv[1:5]
CORR_SECONDS, CORR_MAX, GROUP_SECONDS = (int(v) for v in sys.argv[5:8])
FMT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
ID_RE = re.compile(rb'"record_id":"([0-9a-f]+)"')
COMPACT = ("record_id", "timestamp", "hostname", "user", "src_ip", "dst_ip", "dst_port", "event_category",
           "event_action", "event_outcome", "process_name", "source_type")


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def parse(ts):
    return datetime.strptime(ts, FMT).replace(tzinfo=timezone.utc)


def band(score):
    return "critical" if score >= 20 else "high" if score >= 10 else "medium" if score >= 5 else "low"


queue = load(os.path.join(catalog, "alerts", "alert_queue.json"))
inventory = load(os.path.join(handoff, "context", "asset_inventory.json"))
zones = load(os.path.join(handoff, "context", "network_zones.json"))["zones"]
summary = load(summary_path)
iocs = load(ioc_path).get("indicators", {})
assets = {a["hostname"].lower(): a for a in inventory.get("assets", []) if a.get("hostname")}
REGULATED = {z["zone_id"] for z in zones if set(z.get("data_types", [])) & {"PHI", "PCI"}} | {"MEDICAL_IOT"}


def rule_doc(rule_file):
    sub = "tuned" if rule_file.startswith("tuned/") else "sigma"
    path = os.path.join(catalog, "rules", sub, os.path.basename(rule_file))
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def rule_category(doc):
    ls = {k: str(v).lower() for k, v in doc.get("logsource", {}).items()}
    if ls.get("product") == "meddefense" or ls.get("service") == "correlation_primitives":
        return "correlation"
    if ls.get("category") in ("network_connection", "firewall"):
        return "network"
    if ls.get("category") == "file_access":
        return "file"
    if ls.get("service") in ("security", "auth"):
        return "auth"
    return "process"


def host_profile(host):
    auth, proc, net, files = summary["auth"], summary["process"], summary["network"], summary["file"]
    return {
        "hostname": host,
        "in_baseline": host in {h["hostname"] for h in summary["host_inventory"]},
        "auth": {"counts": auth["per_host"].get(host), "logon_source_zones": auth["per_host_logon_source_zones"].get(host, {}),
                 "max_failures_1h": auth["per_host_max_failures_1h"].get(host),
                 "max_failures_1h_window": auth["max_failures_1h_window"]["value"]},
        "process": {"expected": sorted(p["process"] for p in proc["per_host"].get(host, [])),
                    "parent_child_pairs": sorted("%s->%s" % (p["parent"], p["child"])
                                                 for p in proc["parent_child_pairs"].get(host, []))},
        "network": {"destinations": sorted(net["per_host_destinations"].get(host, {})),
                    "ports": sorted(net["per_host_ports"].get(host, {}), key=lambda p: int(p)),
                    "hourly_outbound": net["per_host_hourly_outbound"].get(host)},
        "file": {"paths": files["per_host_paths"].get(host, [])},
    }


def deviation(category, profile, summ, record):
    checks = []

    def check(field, value, baseline, violated):
        checks.append({"field": field, "value": value, "baseline_size": len(baseline) if baseline is not None else 0,
                       "violated": violated})
    categories = ["auth", "process", "network", "file"] if category == "correlation" else [category]
    if "network" in categories and summ.get("dst_ip"):
        dests = profile["network"]["destinations"]
        check("network.destinations", summ["dst_ip"], dests, summ["dst_ip"] not in dests)
        port = (record or {}).get("dst_port")
        if port is not None:
            check("network.ports", port, profile["network"]["ports"], str(port) not in profile["network"]["ports"])
    if "process" in categories and summ.get("process_name"):
        expected = profile["process"]["expected"]
        check("process.expected", summ["process_name"], expected, summ["process_name"] not in expected)
        parent = (record or {}).get("parent_process_name")
        if parent:
            pair = "%s->%s" % (parent, summ["process_name"])
            pairs = profile["process"]["parent_child_pairs"]
            check("process.parent_child_pairs", pair, pairs, pair not in pairs)
    if "auth" in categories:
        zone = (record or {}).get("src_zone")
        if zone:
            seen = profile["auth"]["logon_source_zones"]
            check("auth.logon_source_zones", zone, seen, zone not in seen)
        if summ.get("user"):
            known = summary["auth"]["known_accounts"]
            check("auth.known_accounts", summ["user"], known, summ["user"] not in known)
    if "file" in categories and (record or {}).get("file_path"):
        paths = profile["file"]["paths"]
        check("file.paths", record["file_path"], paths, record["file_path"] not in paths)
    return {"violated": any(c["violated"] for c in checks), "checks": checks}


# --- event records + correlated events (one pass over the event store) ------
wanted = {a["event_ref"]["record_id"]: a for a in queue}
windows = []
for a in queue:
    ts = parse(a["event_summary"]["timestamp"])
    windows.append((ts - timedelta(seconds=CORR_SECONDS), ts + timedelta(seconds=CORR_SECONDS), a))
lo = min((w[0] for w in windows), default=None)
hi = max((w[1] for w in windows), default=None)
records, nearby = {}, defaultdict(list)
with open(os.path.join(handoff, "data", "enriched_events.json"), "rb") as fh:
    for raw in fh:
        m = ID_RE.search(raw, 0, 64)
        rid = m.group(1).decode() if m else None
        t = TS_RE.search(raw, 0, 160)
        in_range = t and lo and lo.strftime(FMT) <= t.group(1).decode() <= hi.strftime(FMT)
        if rid not in wanted and not in_range:
            continue
        rec = json.loads(raw)
        if rid in wanted:
            records[rid] = rec
        ts = parse(rec["timestamp"])
        host, user = (rec.get("hostname") or "").lower(), rec.get("user")
        for start, end, a in windows:
            if start <= ts <= end and rec["record_id"] != a["event_ref"]["record_id"]:
                summ = a["event_summary"]
                if (host and host == summ.get("hostname")) or (user and user == summ.get("user")):
                    nearby[a["alert_id"]].append({k: rec.get(k) for k in COMPACT})


def ioc_lookup(values):
    hits, seen = [], set()
    for field, value in values:
        if not value or value in seen or value not in iocs:
            continue
        seen.add(value)
        entry = iocs[value]
        hits.append(dict({"indicator": value, "matched_field": field}, **entry,
                         ioc_flag=entry.get("reputation") != "clean"))
    return hits


# --- correlation groups: same host, timestamps chained within GROUP_SECONDS ---
by_host = defaultdict(list)
for a in queue:
    by_host[a["event_summary"].get("hostname") or "unattributed"].append(a)
group_of = {}
for host, alerts in by_host.items():
    alerts = sorted(alerts, key=lambda a: (a["event_summary"]["timestamp"], a["alert_id"]))
    current, last = [], None
    for a in alerts + [None]:
        ts = parse(a["event_summary"]["timestamp"]) if a else None
        if current and (a is None or (ts - last).total_seconds() > GROUP_SECONDS):
            key = "incident_%s_%s" % (host, current[0]["event_summary"]["timestamp"])
            for member in current:
                group_of[member["alert_id"]] = (key, len(current))
            current = []
        if a:
            current.append(a)
            last = ts

entries, stats = [], Counter()
rule_cache = {}
for a in queue:
    summ = a["event_summary"]
    host = (summ.get("hostname") or "").lower()
    if a["rule_file"] not in rule_cache:
        rule_cache[a["rule_file"]] = rule_doc(a["rule_file"])
    doc = rule_cache[a["rule_file"]]
    category = rule_category(doc)
    asset = assets.get(host)
    record = records.get(a["event_ref"]["record_id"])
    profile = host_profile(host)
    if record is not None:
        record = dict(record)
        record["correlated_events"] = sorted(nearby.get(a["alert_id"], []),
                                             key=lambda e: (e["timestamp"], e["record_id"]))[:CORR_MAX]
    ips = [("event_summary.src_ip", summ.get("src_ip")), ("event_summary.dst_ip", summ.get("dst_ip"))]
    if record:
        ips += [("event_record.src_ip", record.get("src_ip")), ("event_record.dst_ip", record.get("dst_ip"))]
    hits = ioc_lookup(ips)
    group, size = group_of[a["alert_id"]]
    entry = dict(a)
    entry.update({
        "alert_ref": "alert_%05d" % a["queue_rank"],
        "priority_band": band(a["priority_score"]),
        "rule_category": category,
        "rule_tags": [str(t) for t in doc.get("tags", [])],
        "asset": dict(asset, network_zone=asset.get("zone"), regulated=asset.get("zone") in REGULATED) if asset else None,
        "baseline_host_profile": dict(profile, relevant_category=category),
        "baseline_deviation": deviation(category, profile, summ, record),
        "event_record": record,
        "ioc_hits": hits,
        "correlation_group": group,
        "correlation_group_size": size,
        "grouped": size >= 2,
    })
    entries.append(entry)
    stats["assets"] += asset is not None
    stats["missing_assets"] += asset is None
    stats["baselines"] += profile["in_baseline"]
    stats["missing_events"] += record is None
    if hits:
        stats["with_ioc"] += 1
        worst = min(hits, key=lambda h: ["malicious", "suspicious", "unknown", "clean"].index(h["reputation"]))
        stats["rep_" + worst["reputation"]] += 1

fd, tmp = tempfile.mkstemp(prefix="enriched_queue.json.", dir=os.path.abspath("."))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(entries, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, "enriched_queue.json")

print("alerts processed          : %d" % len(entries))
print("assets joined             : %d" % stats["assets"])
print("missing asset records     : %2d" % stats["missing_assets"])
print("missing event records     : %2d" % stats["missing_events"])
print("alerts with IOC hits      : %d" % stats["with_ioc"])
for rep in ("malicious", "suspicious", "unknown", "clean"):
    print("  %-23s : %2d" % (rep, stats["rep_" + rep]))
print("baseline profiles joined  : %d" % stats["baselines"])
print("correlation groups        : %d (%d alerts grouped)" % (len({g for g, _ in group_of.values()}),
                                                             sum(1 for e in entries if e["grouped"])))
print("enriched_queue.json written (%d KB)" % (os.path.getsize("enriched_queue.json") // 1024))
if stats["missing_events"]:
    sys.exit("error: %d alert(s) reference an event_ref absent from enriched_events.json" % stats["missing_events"])
PY
