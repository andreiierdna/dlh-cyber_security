#!/bin/bash
# 6-correlate_alerts.sh - group the TP alerts of the triage log into candidate
# incidents (alerts/incidents.json) with fixed, re-runnable rules:
#   1 temporal     same host (lowercase) within 15 minutes of each other
#   2 shared_user  same non-null user, any host
#   3 ioc_match    at least one shared matches_ioc value
#   4 residual     any TP alert left alone is its own candidate
# Rules are applied in order; a candidate's grouping_rule is the first rule
# that joined two of its alerts. IDs INC-<today UTC>-A, -B, ... follow the
# order candidates surface (first_seen ascending). Fewer than 3 incidents is
# a failed shift step: incidents.json is still written, the exit status is 1.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=group

need_json $T "$WS/runtime/shift_start.json"
need_json $T "$WS/alerts/alert_queue.json"
[[ -f $WS/alerts/triage_log.jsonl ]] || fail $T "missing: $WS/alerts/triage_log.jsonl"
echo "[$T] TP alerts: $(jq -s 'map(select(.classification == "TP")) | length' "$WS/alerts/triage_log.jsonl")"
echo "[$T] grouping by temporal proximity, shared user, IOC match"

python3 -W error - "$WS" "$(date -u +%Y%m%d)" "$(now_utc)" << 'PY'
import json
import os
import string
import sys
import tempfile
from datetime import datetime

ws, day, now = sys.argv[1:4]
FMT = "%Y-%m-%dT%H:%M:%SZ"
WINDOW = 15 * 60
CATEGORY = (("T1110", "credential_abuse"), ("T1078", "credential_abuse"), ("T1003", "credential_abuse"),
            ("T1543", "persistence"), ("T1053", "persistence"), ("T1547", "persistence"),
            ("T1071", "c2"), ("T1571", "c2"), ("T1041", "c2"), ("T1048", "staging"),
            ("T1074", "staging"), ("T1530", "staging"), ("T1005", "staging"),
            ("T1021", "lateral_movement"), ("T1550", "lateral_movement"), ("T1570", "lateral_movement"))

with open(os.path.join(ws, "runtime", "shift_start.json"), encoding="utf-8") as fh:
    shift_id = json.load(fh)["shift_id"]
with open(os.path.join(ws, "alerts", "alert_queue.json"), encoding="utf-8") as fh:
    queue = {a["alert_id"]: a for a in json.load(fh)}
tp = []
with open(os.path.join(ws, "alerts", "triage_log.jsonl"), encoding="utf-8") as fh:
    for line in fh:
        rec = json.loads(line)
        if rec["classification"] == "TP":
            alert = queue[rec["alert_id"]]
            rec["ts"] = alert["event_summary"]["timestamp"]
            rec["epoch"] = datetime.strptime(rec["ts"], FMT).timestamp()
            rec["techniques"] = alert.get("attack_techniques", [])
            tp.append(rec)
tp.sort(key=lambda r: (r["ts"], r["alert_id"]))

parent = list(range(len(tp)))
rule_of = {}


def find(i):
    while parent[i] != i:
        parent[i] = parent[parent[i]]
        i = parent[i]
    return i


def union(i, j, rule):
    a, b = find(i), find(j)
    if a == b:
        return
    keep = min(a, b)
    first = min((rule_of.get(a), rule_of.get(b), rule),
                key=lambda r: ("temporal", "shared_user", "ioc_match", None).index(r))
    parent[max(a, b)] = keep
    rule_of[keep] = first


by_host = {}
for i, r in enumerate(tp):
    by_host.setdefault(r["host"], []).append(i)
for idx in by_host.values():
    for a, b in zip(idx, idx[1:]):
        if tp[b]["epoch"] - tp[a]["epoch"] <= WINDOW:
            union(a, b, "temporal")
seen = {}
for i, r in enumerate(tp):
    if r["user"]:
        if r["user"] in seen:
            union(seen[r["user"]], i, "shared_user")
        seen.setdefault(r["user"], i)
seen = {}
for i, r in enumerate(tp):
    for ioc in r["matches_ioc"]:
        if ioc in seen:
            union(seen[ioc], i, "ioc_match")
        seen.setdefault(ioc, i)

groups = {}
for i in range(len(tp)):
    groups.setdefault(find(i), []).append(tp[i])
ordered = sorted(groups.items(), key=lambda kv: (kv[1][0]["ts"], kv[1][0]["alert_id"]))


def letter(n):
    s = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        s = string.ascii_uppercase[r] + s
    return s


incidents, residual = [], 0
for n, (root, members) in enumerate(ordered):
    rule = rule_of.get(root) or "residual"
    residual += rule == "residual"
    votes = {}
    for m in members:
        for t in m["techniques"]:
            cat = next((c for p, c in CATEGORY if t.startswith(p)), None)
            if cat:
                votes[cat] = votes.get(cat, 0) + 1
    category = sorted(votes.items(), key=lambda kv: (-kv[1], kv[0]))[0][0] if votes else "unknown"
    iocs = sorted({i for m in members for i in m["matches_ioc"]})
    confidence = "high" if iocs and len(members) > 1 else "medium" if iocs or len(members) > 1 else "low"
    incidents.append({
        "incident_id": "INC-%s-%s" % (day, letter(n)),
        "host_list": sorted({m["host"] for m in members if m["host"]}),
        "user_list": sorted({m["user"] for m in members if m["user"]}),
        "ioc_list": iocs,
        "alert_ids": [m["alert_id"] for m in members],
        "first_seen": members[0]["ts"],
        "last_seen": max(m["ts"] for m in members),
        "grouping_rule": rule,
        "tentative_category": category,
        "confidence": confidence,
    })
doc = {"shift_id": shift_id, "generated_at": now, "incidents": incidents,
       "incident_count": len(incidents), "unmatched_tp_count": residual}
path = os.path.join(ws, "alerts", "incidents.json")
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
os.replace(tmp, path)
for inc in incidents:
    print("[group] %s: %d alerts  host=%s  rule=%s  category=%s  confidence=%s" % (
        inc["incident_id"], len(inc["alert_ids"]), ",".join(inc["host_list"]) or "-",
        inc["grouping_rule"], inc["tentative_category"], inc["confidence"]))
PY

COUNT=$(jq '.incident_count' "$WS/alerts/incidents.json")
echo "[$T] incident_count=$COUNT"
echo "[$T] incidents.json written"
[[ $COUNT -ge 3 ]] || fail $T "incident_count=$COUNT is below 3: re-examine triage (Task 5) before investigating"
