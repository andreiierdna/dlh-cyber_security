#!/bin/bash
# 9-enrich.sh - enrich cleaned events with asset inventory and network zone
# context.
#
# Usage: ./9-enrich.sh [work_dir]
#   work_dir  holds cleaned_events.json; enriched_events.json is written
#             there too (default: .)
# Environment:
#   EVIDENCE_PACK  pack providing context/asset_inventory.json and
#                  context/network_zones.json (default: $HOME/evidence_pack_primary)
#
# Per event:
#   asset     {role, criticality, os, owner, zone} for hostname, null when the
#             host is not in the inventory (lookup is case-insensitive)
#   src_zone  zone whose CIDR contains src_ip, most specific prefix wins;
#   dst_zone  "unknown" when no zone matches, null when the event has no IP
set -euo pipefail
export LC_ALL=C

WORK_DIR="${1:-.}"
PACK_DIR="${EVIDENCE_PACK:-$HOME/evidence_pack_primary}"

die() { echo "error: $*" >&2; exit 1; }

command -v python3 > /dev/null || die "required tool not found: python3"
[[ -f $WORK_DIR/cleaned_events.json ]] || die "not found: $WORK_DIR/cleaned_events.json"
for ctx in asset_inventory.json network_zones.json; do
    [[ -f $PACK_DIR/context/$ctx ]] || die "not found: $PACK_DIR/context/$ctx"
done

python3 -W error - "$WORK_DIR" "$PACK_DIR/context" << 'PY'
import ipaddress
import json
import os
import sys
import tempfile

work_dir, context_dir = sys.argv[1:3]
ASSET_KEYS = ("role", "criticality", "os", "owner", "zone")

with open(os.path.join(context_dir, "asset_inventory.json"), encoding="utf-8") as fh:
    inventory = json.load(fh)
assets = {}
for item in inventory.get("assets", []):
    if item.get("hostname"):
        assets[item["hostname"].lower()] = {key: item.get(key) for key in ASSET_KEYS}

with open(os.path.join(context_dir, "network_zones.json"), encoding="utf-8") as fh:
    zone_doc = json.load(fh)
networks = []
for zone in zone_doc.get("zones", []):
    for cidr in zone.get("cidrs", []):
        try:
            networks.append((ipaddress.ip_network(cidr, strict=False), zone["zone_id"]))
        except ValueError:
            print("warning: invalid CIDR %r in zone %s" % (cidr, zone.get("zone_id")),
                  file=sys.stderr)
# Most specific prefix first, so 10.1.1.0/24 wins over the 0.0.0.0/0 INTERNET zone.
networks.sort(key=lambda item: (-item[0].prefixlen, str(item[0])))

zone_cache = {}


def zone_of(ip):
    if not isinstance(ip, str) or not ip:
        return None
    if ip not in zone_cache:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            zone_cache[ip] = "unknown"
        else:
            zone_cache[ip] = next((zone for net, zone in networks
                                   if address.version == net.version and address in net),
                                  "unknown")
    return zone_cache[ip]


total = with_asset = src_resolved = dst_resolved = 0
unknown_hosts = set()
fd, tmp = tempfile.mkstemp(prefix="enriched_events.json.", dir=os.path.abspath(work_dir))
os.fchmod(fd, 0o644)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as out, \
            open(os.path.join(work_dir, "cleaned_events.json"), "rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            rec = json.loads(raw)
            total += 1
            host = rec.get("hostname")
            asset = assets.get(host.lower()) if isinstance(host, str) and host else None
            if asset:
                with_asset += 1
            elif isinstance(host, str) and host:
                unknown_hosts.add(host)
            rec["asset"] = dict(asset) if asset else None
            rec["src_zone"] = zone_of(rec.get("src_ip"))
            rec["dst_zone"] = zone_of(rec.get("dst_ip"))
            if rec["src_zone"] not in (None, "unknown"):
                src_resolved += 1
            if rec["dst_zone"] not in (None, "unknown"):
                dst_resolved += 1
            out.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
    os.replace(tmp, os.path.join(work_dir, "enriched_events.json"))
except BaseException:
    os.unlink(tmp)
    raise


def pct(n):
    return 100.0 * n / total if total else 0.0


print("events processed    : %d" % total)
print("asset context added : %d (%.1f%%)" % (with_asset, pct(with_asset)))
print("src_zone resolved   : %d (%.1f%%)" % (src_resolved, pct(src_resolved)))
print("dst_zone resolved   : %d (%.1f%%)" % (dst_resolved, pct(dst_resolved)))
print("unknown hosts       : %d" % len(unknown_hosts))
if unknown_hosts:
    print("note: hosts not in asset inventory: " + ", ".join(sorted(unknown_hosts)),
          file=sys.stderr)
print("enriched_events.json written")
PY
