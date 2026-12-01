#!/bin/bash
# 6-baseline_network.sh - network baseline: destinations, ports, services
# per host and cross-zone flows.
#
# Reads  $BASELINE_PKG/labeled_events.json, event_taxonomy.json
# Writes $BASELINE_PKG/baseline_network.json
#
# Network records: event_category network, network_alert or network_flow.
# The host is entity_host; per-host destinations, ports, services and hourly
# volume only count records where the host initiated the connection
# (entity_direction outbound). External zones come from the taxonomy
# (zones covering 0.0.0.0/0, plus "unknown").
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in labeled_events.json event_taxonomy.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: run 3-event_taxonomy.sh first ($f missing)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" << 'PY'
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

pkg = sys.argv[1]
FMT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
NETWORK_CATEGORIES = {"network", "network_alert", "network_flow"}

with open(os.path.join(pkg, "event_taxonomy.json"), encoding="utf-8") as fh:
    TAXONOMY = json.load(fh)
EXTERNAL = set(TAXONOMY["external_zones"])


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime(FMT)


def load_windows():
    days = int(os.environ.get("BASELINE_DAYS") or 7)
    start = parse_ts(TAXONOMY["dataset"]["first_event"]).replace(hour=0, minute=0, second=0)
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


def write_json(name, doc):
    fd, tmp = tempfile.mkstemp(prefix=name + ".", dir=os.path.abspath(pkg))
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2, ensure_ascii=False)
        out.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(pkg, name))


def ordered(counter):
    return {str(k): v for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))}


start, end, days = load_windows()
start_dt = parse_ts(start)
dests = defaultdict(Counter)
ports = defaultdict(Counter)
services = defaultdict(set)
zone_flows = Counter()
external_ips = Counter()
hourly = defaultdict(Counter)
daily_dest = defaultdict(set)
daily_port = defaultdict(set)
hosts = set()
records = 0

for rec in iter_window(start, end):
    if rec.get("event_category") not in NETWORK_CATEGORIES:
        continue
    records += 1
    host = rec.get("entity_host")
    src_zone, dst_zone = rec.get("src_zone"), rec.get("dst_zone")
    dst_ip, dst_port = rec.get("dst_ip"), rec.get("dst_port")
    if src_zone and dst_zone:
        zone_flows[(src_zone, dst_zone)] += 1
    if dst_ip and dst_zone in EXTERNAL:
        external_ips[dst_ip] += 1
    if not host:
        continue
    hosts.add(host)
    if rec.get("entity_direction") != "outbound":
        continue
    day = (parse_ts(rec["timestamp"]) - start_dt).days
    hourly[host][rec["timestamp"][:13]] += 1
    if dst_ip:
        dests[host][dst_ip] += 1
        daily_dest[day].add((host, dst_ip))
    if dst_port is not None:
        ports[host][dst_port] += 1
        services[dst_port].add(host)
        daily_port[day].add((host, dst_port))


def novelty(daily):
    seen, new, observed = set(), 0, 0
    for day in sorted(daily):
        if day > 0:
            new += len(daily[day] - seen)
            observed += len(daily[day])
        seen |= daily[day]
    return {"days_measured": max(len(daily) - 1, 0), "new_pairs": new, "observed_pairs": observed,
            "daily_new_rate": round(new / observed, 6) if observed else 0.0}


window_hours = days * 24
doc = {
    "window": {"start": start, "end": end, "days": days, "end_exclusive": True},
    "external_zones": sorted(EXTERNAL),
    "network_records": records,
    "hosts": sorted(hosts),
    "per_host_destinations": {h: ordered(dests[h]) for h in sorted(dests)},
    "per_host_ports": {h: ordered(ports[h]) for h in sorted(ports)},
    "zone_flows": [{"src_zone": s, "dst_zone": d, "count": n}
                   for (s, d), n in sorted(zone_flows.items(), key=lambda kv: (-kv[1], kv[0]))],
    "known_external_ips": ordered(external_ips),
    "service_profiles": {str(p): sorted(services[p]) for p in sorted(services)},
    "per_host_hourly_outbound": {
        h: {"mean": round(sum(hourly[h].values()) / window_hours, 4), "max": max(hourly[h].values()),
            "window_hours": window_hours}
        for h in sorted(hourly)},
    "novelty": {"destination": novelty(daily_dest), "port": novelty(daily_port)},
}
write_json("baseline_network.json", doc)

print("baseline window   : %s -> %s" % (start, end))
print("hosts with network activity : %d" % len(hosts))
print("distinct dst_ip           : %d" % len({ip for h in dests.values() for ip in h}))
print("distinct dst_port         : %d" % len(services))
print("zone flows recorded       : %d" % len(zone_flows))
print("known external IPs        : %d" % len(external_ips))
print("baseline_network.json written")
PY
