#!/bin/bash
# 11-anomalies_process.sh - process execution anomalies in the evaluation
# window, relative to the per-host process baseline.
#
# Usage: ./11-anomalies_process.sh [output_file]
#   output_file  default: $BASELINE_PKG/anomalies_process.json
# Reads  $BASELINE_PKG/baseline_summary.json, labeled_events.json
#        $HANDOFF_DIR/context/asset_inventory.json (asset criticality)
# Environment: EVAL_START / EVAL_END override the evaluation window.
#
# Detectors (one entry per host/process or host/pair):
#   unknown_process_for_host  process never executed on that host in the baseline
#   unknown_parent_child      parent -> child pair never seen on that host
#   rare_process_spike        process with < rare_process_max_baseline_runs
#                             baseline runs, > rare_process_spike_min_eval_runs
#                             runs on one host in the evaluation window
#   high_risk_process         HIGH_RISK_PROCESSES entry running on a host where
#                             it did not run in the baseline
# Executions follow 5-baseline_process.sh: process_start/child_process_spawn
# labels plus Linux records with a command_line.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
OUTPUT="${1:-$BASELINE_PKG/anomalies_process.json}"

# Severity rubric: base severity per anomaly type, escalated one level when
# the asset is CRITICAL.
SEVERITY_RUBRIC='{"unknown_process_for_host": "low", "unknown_parent_child": "medium",
 "rare_process_spike": "medium", "high_risk_process": "high"}'
# Interpreters, network tools and LOLBins with a reputation for misuse.
HIGH_RISK_PROCESSES=(
    powershell.exe pwsh.exe cmd.exe wscript.exe cscript.exe mshta.exe rundll32.exe regsvr32.exe
    certutil.exe bitsadmin.exe wmic.exe psexec.exe procdump.exe
    nc ncat netcat socat nmap wget curl python python3 perl bash sh
)

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in baseline_summary.json labeled_events.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: missing $BASELINE_PKG/$f" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$HANDOFF_DIR/context/asset_inventory.json" "$OUTPUT" "$SEVERITY_RUBRIC" \
    "${HIGH_RISK_PROCESSES[@]}" << 'PY'
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict

pkg, inventory_path, out_path = sys.argv[1:4]
RUBRIC = json.loads(sys.argv[4])
WATCHLIST = {p.lower() for p in sys.argv[5:]}
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
LEVELS = ["low", "medium", "high", "critical"]
EXEC_LABELS = {"process_start", "child_process_spawn"}
REF_CAP = 25

with open(os.path.join(pkg, "baseline_summary.json"), encoding="utf-8") as fh:
    SUMMARY = json.load(fh)
TH = {k: v["value"] for k, v in SUMMARY["thresholds"].items()}
PROC = SUMMARY["process"]
CRITICALITY = {h["hostname"]: h["criticality"] for h in SUMMARY["host_inventory"]}
if os.path.isfile(inventory_path):
    with open(inventory_path, encoding="utf-8") as fh:
        for asset in json.load(fh).get("assets", []):
            CRITICALITY.setdefault(asset["hostname"].lower(), asset.get("criticality"))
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


def exec_name(rec):
    if rec.get("canonical_label") in EXEC_LABELS:
        return rec.get("process_name")
    command = rec.get("command_line")
    if rec.get("source_type") == "linux_text" and isinstance(command, str):
        tokens = command.split()
        while tokens and (tokens[0] == "sudo" or tokens[0].startswith("-") or "=" in tokens[0]):
            tokens.pop(0)
        if tokens:
            return re.split(r"[\\/]", tokens[0])[-1] or None
    return None


def severity(kind, host):
    steps = 1 if CRITICALITY.get(host) == "CRITICAL" else 0
    return LEVELS[min(len(LEVELS) - 1, LEVELS.index(RUBRIC[kind]) + steps)]


def most_common(values):
    counts = Counter(v for v in values if v)
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0] if counts else None


def anomaly(kind, host, key, events, baseline_value, observed_value, details=None):
    events = sorted(events, key=lambda e: (e["ts"], e["id"]))
    return {
        "anomaly_id": "PROC-" + hashlib.sha1(("%s|%s|%s" % (kind, host, key)).encode()).hexdigest()[:10],
        "timestamp": events[0]["ts"],
        "last_timestamp": events[-1]["ts"],
        "host": host,
        "user": most_common(e["user"] for e in events),
        "process_name": most_common(e["name"] for e in events),
        "parent_process_name": most_common(e["parent"] for e in events),
        "anomaly_type": kind,
        "baseline_value": baseline_value,
        "observed_value": observed_value,
        "severity": severity(kind, host),
        "asset_criticality": CRITICALITY.get(host),
        "event_count": len(events),
        "event_refs": [e["id"] for e in events[:REF_CAP]],
        "details": details or {},
    }


known = {h: {p["process"].lower() for p in procs} for h, procs in PROC["per_host"].items()}
known_pairs = {h: {(p["parent"].lower(), p["child"].lower()) for p in pairs}
               for h, pairs in PROC["parent_child_pairs"].items()}
global_runs = {k.lower(): v for k, v in PROC["global_runs"].items()}

events = []
for rec in iter_window(START, END):
    name = exec_name(rec)
    if name:
        events.append({"ts": rec["timestamp"], "id": rec["record_id"], "name": name,
                       "host": rec.get("entity_host") or "unattributed", "user": rec.get("user"),
                       "parent": rec.get("parent_process_name"),
                       "command": (rec.get("command_line") or "")[:300]})

anomalies = []
by_proc = defaultdict(list)
for e in events:
    by_proc[(e["host"], e["name"].lower())].append(e)
for (host, name), evs in sorted(by_proc.items()):
    new_on_host = name not in known.get(host, set())
    commands = sorted({e["command"] for e in evs if e["command"]})[:5]
    if new_on_host:
        anomalies.append(anomaly("unknown_process_for_host", host, name, evs,
                                 "%d known processes on host" % len(known.get(host, ())), len(evs),
                                 details={"penalty": TH["unknown_process_penalty"], "sample_commands": commands}))
        if name in WATCHLIST:
            anomalies.append(anomaly("high_risk_process", host, name, evs, "not run on host in baseline",
                                     len(evs), details={"watchlist_match": name, "sample_commands": commands}))
    if global_runs.get(name, 0) < TH["rare_process_max_baseline_runs"] and \
            len(evs) > TH["rare_process_spike_min_eval_runs"]:
        anomalies.append(anomaly("rare_process_spike", host, name, evs, global_runs.get(name, 0), len(evs),
                                 details={"sample_commands": commands}))

by_pair = defaultdict(list)
for e in events:
    if e["parent"]:
        by_pair[(e["host"], e["parent"].lower(), e["name"].lower())].append(e)
for (host, parent, child), evs in sorted(by_pair.items()):
    if (parent, child) not in known_pairs.get(host, set()):
        anomalies.append(anomaly("unknown_parent_child", host, "%s->%s" % (parent, child), evs,
                                 "%d known pairs on host" % len(known_pairs.get(host, ())),
                                 "%s -> %s" % (evs[0]["parent"], evs[0]["name"]),
                                 details={"sample_commands": sorted({e["command"] for e in evs if e["command"]})[:5]}))

anomalies.sort(key=lambda a: (-LEVELS.index(a["severity"]), a["timestamp"], a["anomaly_id"]))
ORDER = ["unknown_process_for_host", "unknown_parent_child", "rare_process_spike", "high_risk_process"]
counts = Counter(a["anomaly_type"] for a in anomalies)
doc = {
    "generated_by": "11-anomalies_process.sh",
    "category": "process",
    "evaluation_window": {"start": START, "end": END, "end_exclusive": True},
    "baseline_version": SUMMARY["version"],
    "thresholds_used": {k: TH[k] for k in ("unknown_process_penalty", "rare_process_max_baseline_runs",
                                           "rare_process_spike_min_eval_runs")},
    "severity_rubric": RUBRIC,
    "high_risk_watchlist": sorted(WATCHLIST),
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
    print("%-25s: %d" % (kind, counts[kind]))
print("total anomalies          : %d" % len(anomalies))
print("%s written" % os.path.basename(out_path))
PY
