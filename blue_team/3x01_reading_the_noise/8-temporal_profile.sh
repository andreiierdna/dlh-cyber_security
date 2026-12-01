#!/bin/bash
# 8-temporal_profile.sh - hourly and daily activity profiles per source_type
# and canonical_label over the baseline window.
#
# Reads  $BASELINE_PKG/labeled_events.json, event_taxonomy.json
# Writes $BASELINE_PKG/temporal_profile.json
#
# hour_of_day_histogram[h]: events in hour h / baseline days (mean per day)
# day_of_week_histogram[d]: events on weekday d (0=Monday) / number of d days
# business_offhours_ratio: events 06:00-17:59 / events 18:00-05:59 (UTC);
# null when there are no off-hours events.
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
BUSINESS_START_HOUR=6
BUSINESS_END_HOUR=18
ASCII_TOP_LABELS=3

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in labeled_events.json event_taxonomy.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: run 3-event_taxonomy.sh first ($f missing)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$BUSINESS_START_HOUR" "$BUSINESS_END_HOUR" "$ASCII_TOP_LABELS" << 'PY'
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

pkg = sys.argv[1]
BH_START, BH_END, TOP_N = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
FMT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
SHADES = " .:-=+*#%@"

with open(os.path.join(pkg, "event_taxonomy.json"), encoding="utf-8") as fh:
    TAXONOMY = json.load(fh)


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime(FMT)


def load_windows():
    days = int(os.environ.get("BASELINE_DAYS") or 7)
    start = parse_ts(TAXONOMY["dataset"]["first_event"]).replace(hour=0, minute=0, second=0)
    return start, start + timedelta(days=days), days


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


def write_json(name, doc):
    fd, tmp = tempfile.mkstemp(prefix=name + ".", dir=os.path.abspath(pkg))
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2, ensure_ascii=False)
        out.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(pkg, name))


start_dt, end_dt, n_days = load_windows()
start, end = iso(start_dt), iso(end_dt)
weekday_occurrences = Counter((start_dt + timedelta(days=i)).weekday() for i in range(n_days))
hours = defaultdict(lambda: defaultdict(Counter))   # source -> label -> hour -> n
weekdays = defaultdict(lambda: defaultdict(Counter))
label_hours = defaultdict(Counter)
for rec in iter_window(start, end):
    source, label = rec.get("source_type") or "unknown", rec.get("canonical_label") or "unlabeled"
    ts = parse_ts(rec["timestamp"])
    hours[source][label][ts.hour] += 1
    weekdays[source][label][ts.weekday()] += 1
    label_hours[label][ts.hour] += 1


def profile(hour_counts, weekday_counts):
    hist = [round(hour_counts[h] / n_days, 3) for h in range(24)]
    dow = {DAYS[d]: round(weekday_counts[d] / weekday_occurrences[d], 3) if weekday_occurrences[d] else 0.0
           for d in range(7)}
    business = sum(hour_counts[h] for h in range(BH_START, BH_END))
    off = sum(hour_counts.values()) - business
    return {
        "total_events": sum(hour_counts.values()),
        "hour_of_day_histogram": hist,
        "day_of_week_histogram": dow,
        "peak_hour": max(range(24), key=lambda h: (hour_counts[h], -h)),
        "quiet_hour": min(range(24), key=lambda h: (hour_counts[h], h)),
        "business_offhours_ratio": round(business / off, 3) if off else None,
    }


doc = {
    "window": {"start": start, "end": end, "days": n_days, "end_exclusive": True},
    "business_hours": {"start_hour": BH_START, "end_hour": BH_END, "timezone": "UTC"},
    "histogram_units": {"hour_of_day_histogram": "mean events per day in that UTC hour",
                        "day_of_week_histogram": "mean events per occurrence of that weekday"},
    "profiles": {s: {label: profile(hours[s][label], weekdays[s][label]) for label in sorted(hours[s])}
                 for s in sorted(hours)},
}
write_json("temporal_profile.json", doc)

print("source_type         labels profiled")
for source in sorted(hours, key=lambda s: -sum(sum(c.values()) for c in hours[s].values())):
    print("  %-20s %5d" % (source, len(hours[source])))
print("top %d labels temporal shape (per hour, baseline avg):" % TOP_N)
top = sorted(label_hours, key=lambda lb: (-sum(label_hours[lb].values()), lb))[:TOP_N]
for label in top:
    means = [label_hours[label][h] / n_days for h in range(24)]
    peak = max(means) or 1.0
    bar = "".join(SHADES[min(len(SHADES) - 1, int(round(m / peak * (len(SHADES) - 1))))] for m in means)
    print("  %-26s |%s|  peak %02dh %.1f/h" % (label, bar, means.index(max(means)), max(means)))
print("  %-26s  %s" % ("", "0     6     12    18   23"))
print("temporal_profile.json written")
PY
