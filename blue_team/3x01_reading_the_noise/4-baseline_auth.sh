#!/bin/bash
# 4-baseline_auth.sh - authentication baseline over the clean window.
#
# Reads  $BASELINE_PKG/labeled_events.json, event_taxonomy.json (dataset range)
# Writes $BASELINE_PKG/baseline_auth.json
#
# Baseline window: first UTC day of the dataset + BASELINE_DAYS (default 7).
# Business hours: 06:00-17:59 UTC; off hours: 18:00-05:59 UTC.
# Auth labels: login_success, login_failure, logout, account_lockout,
# privilege_escalation. Hosts are entity_host from the taxonomy stage.
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
BUSINESS_START_HOUR=6
BUSINESS_END_HOUR=18

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in labeled_events.json event_taxonomy.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: run 3-event_taxonomy.sh first ($f missing)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$BUSINESS_START_HOUR" "$BUSINESS_END_HOUR" << 'PY'
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

pkg = sys.argv[1]
BH_START, BH_END = int(sys.argv[2]), int(sys.argv[3])
FMT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
AUTH_LABELS = ("login_success", "login_failure", "logout", "account_lockout", "privilege_escalation")


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime(FMT)


def load_windows():
    with open(os.path.join(pkg, "event_taxonomy.json"), encoding="utf-8") as fh:
        dataset = json.load(fh)["dataset"]
    days = int(os.environ.get("BASELINE_DAYS") or 7)
    start = parse_ts(dataset["first_event"]).replace(hour=0, minute=0, second=0)
    end = start + timedelta(days=days)
    return iso(start), iso(end), days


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


def sliding_max(stamps):
    """Largest number of events inside any 1-hour window, and its start."""
    stamps.sort()
    best, best_start, j = 0, None, 0
    for i, ts in enumerate(stamps):
        while ts - stamps[j] >= timedelta(hours=1):
            j += 1
        if i - j + 1 > best:
            best, best_start = i - j + 1, stamps[j]
    return best, best_start


def write_json(name, doc):
    path = os.path.join(pkg, name)
    fd, tmp = tempfile.mkstemp(prefix=name + ".", dir=os.path.abspath(pkg))
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2, ensure_ascii=False)
        out.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


start, end, days = load_windows()
per_host = defaultdict(Counter)
per_user = defaultdict(Counter)
known = set()
by_period = Counter()
fail_by_ip = defaultdict(list)
fail_by_host = defaultdict(list)
logon_zones = defaultdict(Counter)

for rec in iter_window(start, end):
    label = rec.get("canonical_label")
    if label not in AUTH_LABELS:
        continue
    host = rec.get("entity_host") or "unattributed"
    per_host[host][label] += 1
    user = rec.get("user")
    business = BH_START <= int(rec["timestamp"][11:13]) < BH_END
    if user:
        known.add(user)
        per_user[user][label] += 1
        if label == "login_success":
            per_user[user]["business_hours_logins" if business else "offhours_logins"] += 1
    if rec.get("target_user"):
        known.add(rec["target_user"])
    if label in ("login_success", "login_failure"):
        by_period[(business, label)] += 1
    if label == "login_failure":
        ts = parse_ts(rec["timestamp"])
        fail_by_host[host].append(ts)
        if rec.get("src_ip"):
            fail_by_ip[rec["src_ip"]].append(ts)
    if label == "login_success" and rec.get("src_zone"):
        logon_zones[host][rec["src_zone"]] += 1

ip_peaks = {ip: sliding_max(stamps) for ip, stamps in fail_by_ip.items()}
host_peaks = {host: sliding_max(stamps)[0] for host, stamps in fail_by_host.items()}
top_ip = max(ip_peaks.items(), key=lambda kv: (kv[1][0], kv[0]), default=(None, (0, None)))
hours = days * (BH_END - BH_START)
off_hours = days * 24 - hours


def rate(business, label, n_hours):
    return round(by_period[(business, label)] / n_hours, 3) if n_hours else 0.0


doc = {
    "window": {"start": start, "end": end, "days": days, "end_exclusive": True},
    "business_hours": {"start_hour": BH_START, "end_hour": BH_END, "timezone": "UTC"},
    "per_host": {h: {label: per_host[h][label] for label in AUTH_LABELS} for h in sorted(per_host)},
    "per_user": [dict({"user": u}, **{k: per_user[u][k] for k in
                  AUTH_LABELS + ("business_hours_logins", "offhours_logins")}) for u in sorted(per_user)],
    "known_accounts": sorted(known),
    "business_hours_avg": {"success_per_hour": rate(True, "login_success", hours),
                           "failure_per_hour": rate(True, "login_failure", hours)},
    "offhours_avg": {"success_per_hour": rate(False, "login_success", off_hours),
                     "failure_per_hour": rate(False, "login_failure", off_hours)},
    "max_failures_1h_window": {"value": top_ip[1][0], "src_ip": top_ip[0],
                               "window_start": iso(top_ip[1][1]) if top_ip[1][1] else None},
    "src_ip_failure_peaks_1h": {ip: ip_peaks[ip][0] for ip in sorted(ip_peaks, key=lambda k: (-ip_peaks[k][0], k))[:25]},
    "per_host_max_failures_1h": {h: host_peaks[h] for h in sorted(host_peaks)},
    "per_host_logon_source_zones": {h: dict(sorted(logon_zones[h].items())) for h in sorted(logon_zones)},
}
write_json("baseline_auth.json", doc)

print("baseline window : %s -> %s" % (start, end))
print("hosts           : %d" % len(per_host))
print("known accounts  : %d" % len(known))
print("business hours  : %s success/h  |  %s failure/h"
      % (doc["business_hours_avg"]["success_per_hour"], doc["business_hours_avg"]["failure_per_hour"]))
print("off hours       : %s success/h  |  %s failure/h"
      % (doc["offhours_avg"]["success_per_hour"], doc["offhours_avg"]["failure_per_hour"]))
print("max 1h src_ip failures : %d" % doc["max_failures_1h_window"]["value"])
print("baseline_auth.json written")
PY
