#!/bin/bash
# 13-correlate_anomalies.sh - group single-source anomalies that share a host
# and a time window into higher-confidence findings.
#
# Reads  $BASELINE_PKG/anomalies_auth.json, anomalies_process.json,
#        anomalies_network.json, baseline_summary.json
# Writes $BASELINE_PKG/correlated_anomalies.json
# Environment:
#   CORRELATION_WINDOW  seconds (default: thresholds.correlation_window_seconds, 300)
#
# single_host findings: two or more anomalies on the same host whose first
#   timestamps fall within CORRELATION_WINDOW of the group's first anomaly.
# multi_host findings: anomalies on two or more hosts linked by a shared IP
#   (src_ip, dst_ip, or the host's own inventory IP) within the same window,
#   e.g. a workstation's SMB anomaly towards a server that also shows anomalies.
# score = (distinct sources + distinct anomaly types) x criticality weight of
#   the most critical host (thresholds.criticality_weights; unknown assets = 1).
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in anomalies_auth.json anomalies_process.json anomalies_network.json baseline_summary.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: missing $BASELINE_PKG/$f (run tasks 9-12 first)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$HANDOFF_DIR/context/asset_inventory.json" << 'PY'
import hashlib
import json
import os
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

pkg, inventory_path = sys.argv[1:3]
FMT = "%Y-%m-%dT%H:%M:%SZ"
LEVELS = ["low", "medium", "high", "critical"]
SOURCES = (("auth", "anomalies_auth.json"), ("process", "anomalies_process.json"),
           ("network", "anomalies_network.json"))

with open(os.path.join(pkg, "baseline_summary.json"), encoding="utf-8") as fh:
    SUMMARY = json.load(fh)
TH = {k: v["value"] for k, v in SUMMARY["thresholds"].items()}
WINDOW = int(os.environ.get("CORRELATION_WINDOW") or TH["correlation_window_seconds"])
WEIGHTS = TH["criticality_weights"]
HOST_IP = {h["hostname"]: h["ip"] for h in SUMMARY["host_inventory"] if h.get("ip")}
CRITICALITY = {h["hostname"]: h["criticality"] for h in SUMMARY["host_inventory"]}
if os.path.isfile(inventory_path):
    with open(inventory_path, encoding="utf-8") as fh:
        for asset in json.load(fh).get("assets", []):
            name = asset["hostname"].lower()
            HOST_IP.setdefault(name, asset.get("ip"))
            CRITICALITY.setdefault(name, asset.get("criticality"))

items = []
windows = set()
for category, name in SOURCES:
    with open(os.path.join(pkg, name), encoding="utf-8") as fh:
        doc = json.load(fh)
    windows.add((doc["evaluation_window"]["start"], doc["evaluation_window"]["end"]))
    for a in doc["anomalies"]:
        if not a.get("host") or a["host"] == "unattributed":
            host = None
        else:
            host = a["host"]
        ips = {a.get("src_ip"), a.get("dst_ip"), HOST_IP.get(host)} - {None}
        items.append({"source": category, "file": name, "id": a["anomaly_id"], "host": host,
                      "ts": a["timestamp"], "dt": datetime.strptime(a["timestamp"], FMT).replace(tzinfo=timezone.utc),
                      "type": a["anomaly_type"], "severity": a["severity"], "ips": ips})
items.sort(key=lambda it: (it["dt"], it["id"]))


def weight(host):
    return WEIGHTS.get(CRITICALITY.get(host) or "", 1)


def windowed(group):
    """Split time-sorted items into groups of >= 2 within WINDOW of the group start."""
    out, i = [], 0
    limit = timedelta(seconds=WINDOW)
    while i < len(group):
        j = i + 1
        while j < len(group) and group[j]["dt"] - group[i]["dt"] <= limit:
            j += 1
        if j - i >= 2:
            out.append(group[i:j])
        i = j
    return out


def finding(scope, members, indicator=None):
    hosts = sorted({m["host"] for m in members}, key=lambda h: (-weight(h), h))
    sources = sorted({m["source"] for m in members})
    types = sorted({m["type"] for m in members})
    multiplier = max(weight(h) for h in hosts)
    ids = sorted(m["id"] for m in members)
    doc = {
        "correlation_id": "COR-" + hashlib.sha1(("%s|%s" % (scope, "|".join(ids))).encode()).hexdigest()[:10],
        "scope": scope,
        "host": hosts[0],
        "hosts": hosts,
        "window_start": members[0]["ts"],
        "window_end": max(m["ts"] for m in members),
        "sources_involved": sources,
        "anomaly_types": types,
        "max_severity": max((m["severity"] for m in members), key=LEVELS.index),
        "asset_criticality": CRITICALITY.get(hosts[0]),
        "member_refs": [{"source": m["source"], "file": m["file"], "anomaly_id": m["id"],
                         "anomaly_type": m["type"], "host": m["host"], "timestamp": m["ts"],
                         "severity": m["severity"]} for m in members],
        "score": (len(sources) + len(types)) * multiplier,
        "score_formula": "(%d sources + %d anomaly types) x criticality weight %d"
                         % (len(sources), len(types), multiplier),
    }
    if indicator:
        doc["shared_indicator"] = indicator
    return doc


findings, seen = [], set()
by_host = defaultdict(list)
for it in items:
    if it["host"]:
        by_host[it["host"]].append(it)
for host in sorted(by_host):
    for group in windowed(by_host[host]):
        findings.append(finding("single_host", group))
        seen.add(frozenset(m["id"] for m in group))

by_ip = defaultdict(list)
for it in items:
    if it["host"]:
        for ip in it["ips"]:
            by_ip[ip].append(it)
multi = 0
for ip in sorted(by_ip):
    for group in windowed(by_ip[ip]):
        key = frozenset(m["id"] for m in group)
        if len({m["host"] for m in group}) >= 2 and key not in seen:
            seen.add(key)
            findings.append(finding("multi_host", group, indicator=ip))
            multi += 1

findings.sort(key=lambda f: (-f["score"], -LEVELS.index(f["max_severity"]), f["window_start"], f["correlation_id"]))
doc = {
    "generated_by": "13-correlate_anomalies.sh",
    "correlation_window_seconds": WINDOW,
    "evaluation_windows": [{"start": s, "end": e} for s, e in sorted(windows)],
    "single_source_anomalies": len(items),
    "findings_total": len(findings),
    "multi_host_findings": multi,
    "findings": findings,
}
fd, tmp = tempfile.mkstemp(prefix="correlated_anomalies.json.", dir=os.path.abspath(pkg))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, os.path.join(pkg, "correlated_anomalies.json"))

print("single-source anomalies  : %d" % len(items))
print("correlated findings      : %d" % len(findings))
print("multi-host findings      : %d" % multi)
print("max score                : %d" % max((f["score"] for f in findings), default=0))
print("correlated_anomalies.json written")
PY
