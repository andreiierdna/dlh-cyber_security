#!/bin/bash
# 2-query_toolkit.sh - query the enriched dataset without a SIEM.
#
# Usage: 2-query_toolkit.sh <verb> [options]
#   filter   [filters]                         matching records as NDJSON
#   top      --field F [--limit N] [filters]   top N values of F (default 10)
#   distinct --field F [filters]               distinct values of F, one per line
#   count    [filters]                         number of matching records
#   window   [--field F] [--bucket hour|day] [filters]
#                                              records per time bucket; with
#                                              --field, only records where F is set
#   help                                       usage
# Filters (any combination, all must match):
#   --source TYPE  --host NAME  --category CAT
#   --from ISO (inclusive)  --to ISO (exclusive); dates like 2026-03-25 work too
# Fields accept dotted paths into objects, e.g. --field asset.criticality.
#
# Reads $HANDOFF_DIR/data/enriched_events.json (override with QUERY_INPUT).
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
INPUT="${QUERY_INPUT:-$HANDOFF_DIR/data/enriched_events.json}"

usage() {
    cat << 'EOF'
query_toolkit.sh <verb> [options]
  filter   emit matching records as ndjson
  top      top N values of a field
  distinct distinct values of a field
  count    number of matching records
  window   bucketed counts by time window
  help     this message
EOF
}

verb="${1:-help}"
case $verb in
    help | -h | --help) usage; exit 0 ;;
    filter | top | distinct | count | window) shift ;;
    *) usage >&2; echo "error: unknown verb: $verb" >&2; exit 2 ;;
esac

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
[[ -f $INPUT ]] || { echo "error: not found: $INPUT" >&2; exit 1; }

python3 -W error - "$INPUT" "$verb" "$@" << 'PY'
import argparse
import json
import re
import sys
from collections import Counter

src, verb = sys.argv[1], sys.argv[2]
parser = argparse.ArgumentParser(prog="query_toolkit.sh " + verb)
parser.add_argument("--source")
parser.add_argument("--host")
parser.add_argument("--category")
parser.add_argument("--from", dest="start")
parser.add_argument("--to", dest="end")
parser.add_argument("--field")
parser.add_argument("--limit", type=int, default=10)
parser.add_argument("--bucket", choices=("hour", "day"), default="hour")
args = parser.parse_args(sys.argv[3:])
if verb in ("top", "distinct") and not args.field:
    parser.error("--field is required for " + verb)

TS_RE = re.compile(rb'"timestamp":"([^"]+)"')


def get(rec, path):
    value = rec
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def render(value):
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def matches():
    host = args.host.lower() if args.host else None
    with open(src, "rb") as fh:
        for raw in fh:
            if args.start or args.end:
                m = TS_RE.search(raw, 0, 160)
                if m:
                    ts = m.group(1).decode()
                    if (args.start and ts < args.start) or (args.end and ts >= args.end):
                        continue
            if not raw.strip():
                continue
            rec = json.loads(raw)
            ts = rec.get("timestamp") or ""
            if args.start and ts < args.start or args.end and ts >= args.end:
                continue
            if args.source and rec.get("source_type") != args.source:
                continue
            if args.category and rec.get("event_category") != args.category:
                continue
            if host and str(rec.get("hostname") or "").lower() != host:
                continue
            yield raw, rec


def table(counter, limit=None):
    rows = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    if limit is not None:
        rows = rows[:limit]
    width = max([len(k) for k, _ in rows] + [5])
    for key, count in rows:
        print("%-*s  %d" % (width, key, count))


try:
    if verb == "filter":
        out = sys.stdout.buffer
        for raw, _ in matches():
            out.write(raw.rstrip(b"\r\n") + b"\n")
    elif verb == "count":
        print(sum(1 for _ in matches()))
    elif verb == "top":
        counter = Counter(render(v) for v in (get(r, args.field) for _, r in matches()) if v is not None)
        table(counter, args.limit)
    elif verb == "distinct":
        values = {render(v) for v in (get(r, args.field) for _, r in matches()) if v is not None}
        for value in sorted(values):
            print(value)
    elif verb == "window":
        size = 13 if args.bucket == "hour" else 10
        counter = Counter()
        for _, rec in matches():
            if args.field and get(rec, args.field) is None:
                continue
            ts = rec.get("timestamp") or ""
            counter[ts[:size] + (":00" if args.bucket == "hour" else "")] += 1
        for bucket in sorted(counter):
            print("%s  %d" % (bucket, counter[bucket]))
except BrokenPipeError:
    sys.stderr.close()
PY
