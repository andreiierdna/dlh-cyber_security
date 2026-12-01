#!/bin/bash
# 12-anomalies_network.sh - network anomalies in the evaluation window,
# relative to the per-host network baseline.
#
# Usage: ./12-anomalies_network.sh [output_file]
#   output_file  default: $BASELINE_PKG/anomalies_network.json
# Reads  $BASELINE_PKG/baseline_summary.json, labeled_events.json
#        $HANDOFF_DIR/context/asset_inventory.json (asset criticality)
#        $HANDOFF_DIR/context/network_zones.json (inter-zone BLOCK policy)
# Environment: EVAL_START / EVAL_END override the evaluation window.
#
# Detectors (per-host checks use records the host initiated, as in the
# baseline):
#   unknown_destination_for_host  dst_ip the host never contacted in the baseline
#   unknown_port_for_host         dst_port the host never used in the baseline
#   unexpected_zone_flow          (src_zone, dst_zone) pair absent from the baseline
#   volume_burst                  outbound records of a host in one clock hour >
#                                 baseline hourly mean x volume_burst_multiplier
#   external_destination_new      external-zone dst_ip absent from known_external_ips
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
OUTPUT="${1:-$BASELINE_PKG/anomalies_network.json}"

# Severity rubric: base severity per anomaly type, escalated one level when
# the asset is CRITICAL; any anomaly whose zone pair violates a BLOCK rule of
# network_zones.json inter_zone_rules takes that rule's severity if higher.
SEVERITY_RUBRIC='{"unknown_destination_for_host": "low", "unknown_port_for_host": "medium",
 "unexpected_zone_flow": "high", "volume_burst": "medium", "external_destination_new": "medium"}'

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in baseline_summary.json labeled_events.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: missing $BASELINE_PKG/$f" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$HANDOFF_DIR/context" "$OUTPUT" "$SEVERITY_RUBRIC" << 'PY'
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict

pkg, context_dir, out_path = sys.argv[1:4]
RUBRIC = json.loads(sys.argv[4])
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
LEVELS = ["low", "medium", "high", "critical"]
NETWORK_CATEGORIES = {"network", "network_alert", "network_flow"}
REF_CAP = 25

with open(os.path.join(pkg, "baseline_summary.json"), encoding="utf-8") as fh:
    SUMMARY = json.load(fh)
TH = {k: v["value"] for k, v in SUMMARY["thresholds"].items()}
NET = SUMMARY["network"]
EXTERNAL = set(NET["external_zones"])
CRITICALITY = {h["hostname"]: h["criticality"] for h in SUMMARY["host_inventory"]}
POLICY = {}
inventory_path = os.path.join(context_dir, "asset_inventory.json")
if os.path.isfile(inventory_path):
    with open(inventory_path, encoding="utf-8") as fh:
        for asset in json.load(fh).get("assets", []):
            CRITICALITY.setdefault(asset["hostname"].lower(), asset.get("criticality"))
zones_path = os.path.join(context_dir, "network_zones.json")
if os.path.isfile(zones_path):
    with open(zones_path, encoding="utf-8") as fh:
        for rule in json.load(fh).get("inter_zone_rules", []):
            if str(rule.get("action", "")).upper() in ("BLOCK", "DENY"):
                POLICY[(rule.get("from"), rule.get("to"))] = rule
START = os.environ.get("EVAL_START") or SUMMARY["evaluation_window"]["start"]
END = os.environ.get("EVAL_END") or SUMMARY["evaluation_window"]["end"]


def iter_window(start, end):
    with open(os.path.join(pkg, "labeled_events.json"), "rb") as fh:
        for raw in fh:
            m = TS_RE.search(raw, 0, 160)
            if m and not (start <= m.group(1).decode() < end):
                continue
            if not raw.strip():
                continue
            rec = json.loads(raw)
            if isinstance(rec.get("timestamp"), str) and start <= rec["timestamp"] < end:
                yield rec


def most_common(values):
    counts = Counter(v for v in values if v is not None)
    return sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))[0][0] if counts else None


def anomaly(kind, host, key, events, baseline_value, observed_value, details=None):
    events = sorted(events, key=lambda e: (e["ts"], e["id"]))
    src_zone = most_common(e["src_zone"] for e in events)
    dst_zone = most_common(e["dst_zone"] for e in events)
    steps = 1 if CRITICALITY.get(host) == "CRITICAL" else 0
    level = min(len(LEVELS) - 1, LEVELS.index(RUBRIC[kind]) + steps)
    details = dict(details or {})
    rule = POLICY.get((src_zone, dst_zone))
    if rule:
        details["policy_violation"] = {"from": rule.get("from"), "to": rule.get("to"),
                                       "action": rule.get("action"), "severity": rule.get("severity"),
                                       "notes": rule.get("notes")}
        rule_level = str(rule.get("severity", "")).lower()
        if rule_level in LEVELS:
            level = max(level, LEVELS.index(rule_level))
    return {
        "anomaly_id": "NET-" + hashlib.sha1(("%s|%s|%s" % (kind, host, key)).encode()).hexdigest()[:10],
        "timestamp": events[0]["ts"],
        "last_timestamp": events[-1]["ts"],
        "host": host,
        "src_ip": most_common(e["src_ip"] for e in events),
        "dst_ip": most_common(e["dst_ip"] for e in events),
        "dst_port": most_common(e["dst_port"] for e in events),
        "src_zone": src_zone,
        "dst_zone": dst_zone,
        "anomaly_type": kind,
        "baseline_value": baseline_value,
        "observed_value": observed_value,
        "severity": LEVELS[level],
        "asset_criticality": CRITICALITY.get(host),
        "event_count": len(events),
        "event_refs": [e["id"] for e in events[:REF_CAP]],
        "details": details,
    }


dests = {h: set(d) for h, d in NET["per_host_destinations"].items()}
ports = {h: set(p) for h, p in NET["per_host_ports"].items()}
flows = {(f["src_zone"], f["dst_zone"]) for f in NET["zone_flows"]}
known_external = set(NET["known_external_ips"])
hourly = NET["per_host_hourly_outbound"]

events = []
for rec in iter_window(START, END):
    if rec.get("event_category") in NETWORK_CATEGORIES:
        events.append({"ts": rec["timestamp"], "id": rec["record_id"], "host": rec.get("entity_host"),
                       "direction": rec.get("entity_direction"), "src_ip": rec.get("src_ip"),
                       "dst_ip": rec.get("dst_ip"), "dst_port": rec.get("dst_port"),
                       "src_zone": rec.get("src_zone"), "dst_zone": rec.get("dst_zone"),
                       "label": rec.get("canonical_label"), "action": rec.get("action"),
                       "signature": rec.get("signature"), "bytes_out": rec.get("bytes_out")})
outbound = [e for e in events if e["host"] and e["direction"] == "outbound"]


def sample(evs):
    return {"labels": dict(Counter(e["label"] for e in evs)),
            "signatures": sorted({e["signature"] for e in evs if e["signature"]})[:5],
            "bytes_out": sum(e["bytes_out"] or 0 for e in evs)}


anomalies = []
groups = defaultdict(list)
for e in outbound:
    if e["dst_ip"] and e["dst_ip"] not in dests.get(e["host"], ()):
        groups[(e["host"], e["dst_ip"])].append(e)
for (host, ip), evs in sorted(groups.items()):
    anomalies.append(anomaly("unknown_destination_for_host", host, ip, evs,
                             "%d known destinations" % len(dests.get(host, ())), ip,
                             details=dict(sample(evs), penalty=TH["unknown_destination_penalty"])))

groups = defaultdict(list)
for e in outbound:
    if e["dst_port"] is not None and str(e["dst_port"]) not in ports.get(e["host"], ()):
        groups[(e["host"], e["dst_port"])].append(e)
for (host, port), evs in sorted(groups.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
    anomalies.append(anomaly("unknown_port_for_host", host, port, evs,
                             "%d known ports" % len(ports.get(host, ())), port,
                             details=dict(sample(evs), penalty=TH["unknown_port_penalty"])))

groups = defaultdict(list)
for e in events:
    if e["src_zone"] and e["dst_zone"] and (e["src_zone"], e["dst_zone"]) not in flows:
        groups[(e["host"] or "unattributed", e["src_zone"], e["dst_zone"])].append(e)
for (host, src_zone, dst_zone), evs in sorted(groups.items()):
    anomalies.append(anomaly("unexpected_zone_flow", host, "%s>%s" % (src_zone, dst_zone), evs,
                             "pair absent from %d baseline zone flows" % len(flows),
                             "%s -> %s" % (src_zone, dst_zone), details=sample(evs)))

groups = defaultdict(list)
for e in outbound:
    groups[(e["host"], e["ts"][:13])].append(e)
for (host, hour), evs in sorted(groups.items()):
    base = hourly.get(host)
    if base and len(evs) > base["mean"] * TH["volume_burst_multiplier"]:
        anomalies.append(anomaly("volume_burst", host, hour, evs,
                                 round(base["mean"] * TH["volume_burst_multiplier"], 3), len(evs),
                                 details=dict(sample(evs), hour=hour + ":00Z", baseline_mean=base["mean"])))

groups = defaultdict(list)
for e in events:
    if e["dst_ip"] and e["dst_zone"] in EXTERNAL and e["dst_ip"] not in known_external:
        groups[(e["host"] or "unattributed", e["dst_ip"])].append(e)
for (host, ip), evs in sorted(groups.items()):
    anomalies.append(anomaly("external_destination_new", host, ip, evs,
                             "absent from %d known_external_ips" % len(known_external), ip,
                             details=sample(evs)))

anomalies.sort(key=lambda a: (-LEVELS.index(a["severity"]), a["timestamp"], a["anomaly_id"]))
ORDER = ["unknown_destination_for_host", "unknown_port_for_host", "unexpected_zone_flow", "volume_burst",
         "external_destination_new"]
counts = Counter(a["anomaly_type"] for a in anomalies)
doc = {
    "generated_by": "12-anomalies_network.sh",
    "category": "network",
    "evaluation_window": {"start": START, "end": END, "end_exclusive": True},
    "baseline_version": SUMMARY["version"],
    "thresholds_used": {k: TH[k] for k in ("volume_burst_multiplier", "unknown_destination_penalty",
                                           "unknown_port_penalty")},
    "severity_rubric": RUBRIC,
    "counts": {k: counts[k] for k in ORDER},
    "total": len(anomalies),
    "anomalies": anomalies,
}
os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

print("evaluation window : %s -> %s" % (START, END))
for kind in ORDER:
    print("%-29s: %d" % (kind, counts[kind]))
print("total anomalies              : %d" % len(anomalies))
print("%s written" % os.path.basename(out_path))
PY
