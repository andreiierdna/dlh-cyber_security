#!/bin/bash
# 5-baseline_process.sh - per-host process execution baseline.
#
# Reads  $BASELINE_PKG/labeled_events.json, event_taxonomy.json (dataset range)
# Writes $BASELINE_PKG/baseline_process.json
#
# Executions: canonical_label process_start or child_process_spawn, plus Linux
# records carrying a command_line (sudo, cron, student telemetry), whose
# process is the first word of the command (sudo and VAR=value skipped).
# Also records daily novelty (share of host/process pairs first seen on each
# day after day 1), used by 9-baseline_summary.sh to derive the
# unknown_process_penalty threshold.
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
RARE_MAX_RUNS=5
GLOBAL_TOP=50

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in labeled_events.json event_taxonomy.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: run 3-event_taxonomy.sh first ($f missing)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$RARE_MAX_RUNS" "$GLOBAL_TOP" << 'PY'
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

pkg = sys.argv[1]
RARE_MAX_RUNS, GLOBAL_TOP = int(sys.argv[2]), int(sys.argv[3])
FMT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
EXEC_LABELS = {"process_start", "child_process_spawn"}


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime(FMT)


def load_windows():
    with open(os.path.join(pkg, "event_taxonomy.json"), encoding="utf-8") as fh:
        dataset = json.load(fh)["dataset"]
    days = int(os.environ.get("BASELINE_DAYS") or 7)
    start = parse_ts(dataset["first_event"]).replace(hour=0, minute=0, second=0)
    return iso(start), iso(start + timedelta(days=days)), days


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
    """Process name of an execution record, or None if it is not one."""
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


def write_json(name, doc):
    fd, tmp = tempfile.mkstemp(prefix=name + ".", dir=os.path.abspath(pkg))
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2, ensure_ascii=False)
        out.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(pkg, name))


start, end, days = load_windows()
start_dt = parse_ts(start)
procs = defaultdict(dict)                 # host -> name -> stats
pairs = defaultdict(Counter)              # host -> (parent, child) -> count
global_runs = Counter()
hosts_of = defaultdict(set)
daily = defaultdict(set)                  # day index -> {(host, name)}

for rec in iter_window(start, end):
    name = exec_name(rec)
    if not name:
        continue
    host = rec.get("entity_host") or "unattributed"
    ts = rec["timestamp"]
    stats = procs[host].get(name)
    if stats is None:
        stats = procs[host][name] = {"count": 0, "first_seen": ts, "last_seen": ts, "users": set()}
    stats["count"] += 1
    stats["first_seen"] = min(stats["first_seen"], ts)
    stats["last_seen"] = max(stats["last_seen"], ts)
    if rec.get("user"):
        stats["users"].add(rec["user"])
    global_runs[name] += 1
    hosts_of[name].add(host)
    daily[(parse_ts(ts) - start_dt).days].add((host, name))
    parent = rec.get("parent_process_name")
    if parent:
        pairs[host][(parent, name)] += 1

seen, new_pairs, observed = set(), 0, 0
for day in sorted(daily):
    if day > 0:
        new_pairs += len(daily[day] - seen)
        observed += len(daily[day])
    seen |= daily[day]

rare = [{"process": n, "total_runs": global_runs[n], "hosts": sorted(hosts_of[n]),
         "reason": "single host" if len(hosts_of[n]) == 1 and global_runs[n] >= RARE_MAX_RUNS
         else "fewer than %d runs" % RARE_MAX_RUNS}
        for n in sorted(global_runs) if len(hosts_of[n]) == 1 or global_runs[n] < RARE_MAX_RUNS]
pair_total = sum(len(p) for p in pairs.values())
top = sorted(global_runs.items(), key=lambda kv: (-kv[1], kv[0]))

doc = {
    "window": {"start": start, "end": end, "days": days, "end_exclusive": True},
    "execution_definition": "process_start/child_process_spawn labels, plus Linux records with a command_line",
    "per_host": {h: [{"process": n, "count": s["count"], "first_seen": s["first_seen"],
                      "last_seen": s["last_seen"], "users": sorted(s["users"])}
                     for n, s in sorted(procs[h].items(), key=lambda kv: (-kv[1]["count"], kv[0]))]
                 for h in sorted(procs)},
    "global_top": [{"process": n, "executions": c, "hosts": len(hosts_of[n])} for n, c in top[:GLOBAL_TOP]],
    "global_runs": dict(top),
    "rare_processes": rare,
    "rare_definition": {"max_total_runs": RARE_MAX_RUNS, "or_single_host": True},
    "parent_child_pairs": {h: [{"parent": p, "child": c, "count": n}
                               for (p, c), n in sorted(pairs[h].items(), key=lambda kv: (-kv[1], kv[0]))]
                           for h in sorted(pairs)},
    "novelty": {"days_measured": max(len(daily) - 1, 0), "new_host_process_pairs": new_pairs,
                "observed_host_process_pairs": observed,
                "daily_new_rate": round(new_pairs / observed, 6) if observed else 0.0},
}
write_json("baseline_process.json", doc)

print("baseline window : %s -> %s" % (start, end))
print("processes indexed by host: %d hosts" % len(procs))
print("global top process    : %s (%d executions)" % (top[0] if top else ("none", 0)))
print("rare processes        : %d" % len(rare))
print("parent->child pairs   : %d" % pair_total)
print("baseline_process.json written")
PY
