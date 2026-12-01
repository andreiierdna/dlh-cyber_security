#!/bin/bash
# 9-baseline_summary.sh - merge every baseline into the single input contract
# of the anomaly scripts, with derived thresholds.
#
# Reads  $BASELINE_PKG/baseline_auth.json, baseline_process.json,
#        baseline_network.json, baseline_file.json, temporal_profile.json
#        $HANDOFF_DIR/context/asset_inventory.json (host criticality)
# Writes $BASELINE_PKG/baseline_summary.json
#
# generated_at is the dataset's last event time (the "as of" of the data), so
# reruns are byte-identical; set SOURCE_DATE_EPOCH to stamp a different time.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in baseline_auth.json baseline_process.json baseline_network.json baseline_file.json \
    temporal_profile.json event_taxonomy.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: missing $BASELINE_PKG/$f (run tasks 3-8 first)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$HANDOFF_DIR/context/asset_inventory.json" << 'PY'
import json
import math
import os
import statistics
import sys
import tempfile
from datetime import datetime, timedelta, timezone

pkg, inventory_path = sys.argv[1:3]
FMT = "%Y-%m-%dT%H:%M:%SZ"
VERSION = "1.0"
CRITICALITY_WEIGHTS = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def load(name):
    with open(os.path.join(pkg, name), encoding="utf-8") as fh:
        return json.load(fh)


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def threshold(value, comment):
    return {"value": value, "comment": comment}


def penalty(rate):
    """Surprise of a new item: -log2(daily novelty rate), clamped to 1..10."""
    return 10 if rate <= 0 else max(1, min(10, int(round(-math.log2(rate)))))


auth, process, network = load("baseline_auth.json"), load("baseline_process.json"), load("baseline_network.json")
files, temporal, taxonomy = load("baseline_file.json"), load("temporal_profile.json"), load("event_taxonomy.json")
inventory = {}
if os.path.isfile(inventory_path):
    with open(inventory_path, encoding="utf-8") as fh:
        inventory = {a["hostname"].lower(): a for a in json.load(fh).get("assets", []) if a.get("hostname")}

b_start, b_end = parse_ts(auth["window"]["start"]), parse_ts(auth["window"]["end"])
e_start, e_end = b_end, b_end + timedelta(hours=24)

# --- derived thresholds ---------------------------------------------------
peaks = sorted(auth["per_host_max_failures_1h"].values())
median_peak = statistics.median(peaks) if peaks else 1
failure_mult = max(2, math.ceil(max(peaks) / median_peak)) if peaks else 2

priv_hosts = {h: c["privilege_escalation"] for h, c in auth["per_host"].items() if c["privilege_escalation"]}
window_hours = auth["window"]["days"] * 24
priv_hourly = sum(priv_hosts.values()) / (len(priv_hosts) * window_hours) if priv_hosts else 0
surge_min = max(1, math.ceil(priv_hourly))

ratios = [v["max"] / v["mean"] for v in network["per_host_hourly_outbound"].values() if v["mean"] > 0]
volume_mult = max(2, math.ceil(max(ratios))) if ratios else 2

proc_rate = process["novelty"]["daily_new_rate"]
dest_rate = network["novelty"]["destination"]["daily_new_rate"]
port_rate = network["novelty"]["port"]["daily_new_rate"]

thresholds = {
    "business_hours": threshold(
        [auth["business_hours"]["start_hour"], auth["business_hours"]["end_hour"]],
        "UTC [start, end) hours used by the auth baseline; off hours are the complement"),
    "max_failures_1h_window": threshold(
        auth["max_failures_1h_window"]["value"],
        "largest number of login failures from one src_ip inside any sliding 1-hour baseline window"),
    "failure_rate_multiplier": threshold(
        failure_mult,
        "ceil(highest / median per-host 1-hour failure peak) = ceil(%s / %s), minimum 2: how far the noisiest "
        "host already exceeds a typical one in the clean window" % (max(peaks) if peaks else 0, median_peak)),
    "host_failure_default_peak": threshold(
        median_peak,
        "median per-host 1-hour failure peak; the reference for hosts with no baseline failures"),
    "privilege_escalation_surge_min": threshold(
        surge_min,
        "ceil(mean hourly privilege_escalation events per active host) = ceil(%.3f): a host with zero baseline "
        "escalations must exceed one typical hour of an active host" % priv_hourly),
    "unknown_process_penalty": threshold(
        penalty(proc_rate),
        "round(-log2(daily new host/process pair rate %.6f)), clamped 1-10: rarer novelty in the baseline "
        "makes a new process more surprising" % proc_rate),
    "unknown_destination_penalty": threshold(
        penalty(dest_rate),
        "round(-log2(daily new host/dst_ip pair rate %.6f)), clamped 1-10" % dest_rate),
    "unknown_port_penalty": threshold(
        penalty(port_rate),
        "round(-log2(daily new host/dst_port pair rate %.6f)), clamped 1-10" % port_rate),
    "volume_burst_multiplier": threshold(
        volume_mult,
        "ceil(max over hosts of baseline max-hour / mean-hour outbound count), minimum 2: no baseline hour "
        "of any host exceeds mean x multiplier"),
    "rare_process_max_baseline_runs": threshold(
        process["rare_definition"]["max_total_runs"],
        "a process is rare when it ran fewer times than this in the whole baseline (task definition)"),
    "rare_process_spike_min_eval_runs": threshold(
        10, "rare process becomes a spike when it runs more than this on one host in the evaluation window "
            "(task definition)"),
    "correlation_window_seconds": threshold(
        300, "anomalies on the same host closer than this are correlated (task default, CORRELATION_WINDOW "
             "overrides in 13-correlate_anomalies.sh)"),
    "criticality_weights": threshold(
        CRITICALITY_WEIGHTS, "ordinal rank of the asset inventory criticality levels"),
    "self_check_max_anomalies": threshold(
        5, "baseline self-check passes when anomalies found in the baseline window stay below this (task default)"),
    "min_signal_to_noise": threshold(
        3.0, "live / max(self-check, 1) anomaly ratio required for a passing validation (task default)"),
}

hosts = (set(auth["per_host"]) | set(process["per_host"]) | set(network["hosts"]) |
         set(files["per_host_paths"])) - {"unattributed"}
host_inventory = []
for host in sorted(hosts):
    asset = inventory.get(host, {})
    host_inventory.append({"hostname": host, "in_asset_inventory": bool(asset),
                           "criticality": asset.get("criticality"), "role": asset.get("role"),
                           "zone": asset.get("zone"), "ip": asset.get("ip")})

if os.environ.get("SOURCE_DATE_EPOCH"):
    generated_at = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), timezone.utc).strftime(FMT)
else:
    generated_at = taxonomy["dataset"]["last_event"]

summary = {
    "version": VERSION,
    "generated_at": generated_at,
    "generated_at_basis": "SOURCE_DATE_EPOCH" if os.environ.get("SOURCE_DATE_EPOCH")
                          else "dataset last_event (deterministic for idempotent reruns)",
    "baseline_window": {"start": b_start.strftime(FMT), "end": b_end.strftime(FMT),
                        "duration_days": auth["window"]["days"], "end_exclusive": True},
    "evaluation_window": {"start": e_start.strftime(FMT), "end": e_end.strftime(FMT),
                          "duration_hours": 24, "end_exclusive": True},
    "host_inventory": host_inventory,
    "auth": auth,
    "process": process,
    "network": network,
    "file": files,
    "temporal": temporal,
    "thresholds": thresholds,
}
fd, tmp = tempfile.mkstemp(prefix="baseline_summary.json.", dir=os.path.abspath(pkg))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(summary, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, os.path.join(pkg, "baseline_summary.json"))

print("version           : %s" % VERSION)
print("baseline window   : %s -> %s  (%d days)"
      % (summary["baseline_window"]["start"], summary["baseline_window"]["end"], auth["window"]["days"]))
print("evaluation window : %s -> %s  (24h)"
      % (summary["evaluation_window"]["start"], summary["evaluation_window"]["end"]))
print("hosts             : %d" % len(host_inventory))
print("sections included : auth, process, network, file, temporal, thresholds")
print("baseline_summary.json written")
PY
