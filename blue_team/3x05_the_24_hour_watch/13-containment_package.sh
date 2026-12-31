#!/bin/bash
# 13-containment_package.sh - prioritized containment (response/containment.json,
# <= 12 actions) and the TLP:AMBER IOC package (response/ioc_package.json).
#
# Actions per incident, from its finding:
#   immediate    block each feed IP observed in the incident; isolate the
#                hosts when the finding confidence is high
#   short_term   reset credentials of the incident accounts; audit service
#                accounts/services when a service or account indicator was hit
#                or T1543.003 is evidenced
#   medium_term  review firewall rules of the affected zones; deploy Sysmon
#                rules on the affected hosts
# IOCs: feed values observed in the findings' events (source ioc_feed) plus
# shift-discovered values backed by events: external IPs that are baseline
# deviation values, accounts that logged on successfully from a feed IP,
# services flagged new_service. Network indicators are defanged. An IOC
# without a backing event_ref, or an action citing an unknown incident,
# exits 1.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=resp

for f in campaign/campaign_assessment.json alerts/incidents.json runtime/shift_start.json enriched/baseline.json \
    investigations/incident_A.json investigations/incident_B.json investigations/incident_C_cli.json; do
    need_json $T "$WS/$f"
done
need_json $T "$ASSETS_DIR/ioc_feed.json"
echo "[$T] loading campaign_assessment and incidents"

python3 -W error - "$WS" "$ASSETS_DIR" "$ENRICHED" "$SHIFT_WORK/handoff/context/asset_inventory.json" "$(now_utc)" << 'PY'
import ipaddress
import json
import os
import re
import sys
import tempfile

ws, assets_dir, enriched, pack_inv, now = sys.argv[1:6]


def load(*p):
    with open(os.path.join(*p), encoding="utf-8") as fh:
        return json.load(fh)


def write(rel, doc):
    path = os.path.join(ws, rel)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def external(v):
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local)


def defang(v):
    return v.replace(".", "[.]")


shift_id = load(ws, "runtime", "shift_start.json")["shift_id"]
campaign = load(ws, "campaign", "campaign_assessment.json")
incidents = {i["incident_id"]: i for i in load(ws, "alerts", "incidents.json")["incidents"]}
findings = [load(ws, "investigations", f) for f in ("incident_A.json", "incident_B.json", "incident_C_cli.json")]
feed = {str(i["value"]).lower(): i for i in load(assets_dir, "ioc_feed.json")["iocs"]}
baseline = load(ws, "enriched", "baseline.json")
zones = {}
if os.path.isfile(pack_inv):
    zones = {a["hostname"].lower(): a.get("zone") for a in load(pack_inv)["assets"]}
for a in load(assets_dir, "assets.json")["assets"]:
    zones.setdefault(a["hostname"].lower(), a.get("zone"))

wanted = {r for f in findings for r in f["event_refs"]}
events = {}
RID = re.compile(r'"record_id":\s*"([^"]+)"')
with open(enriched, encoding="utf-8") as fh:
    for line in fh:
        m = RID.search(line)
        if m and m.group(1) in wanted:
            events[m.group(1)] = json.loads(line)

APPROVER = {"immediate": "SOC Lead on duty (no change approval required)",
            "short_term": "Change Advisory Board (standard change)",
            "medium_term": "Security Architecture review board"}
actions, iocs = [], {}


def add_ioc(kind, value, ev, inc_id, source, conf):
    key = (kind, value.lower())
    cur = iocs.setdefault(key, {"type": kind, "value": value, "first_seen": ev["timestamp"],
                                "last_seen": ev["timestamp"], "incident_id": inc_id, "source": source,
                                "confidence": conf, "event_refs": []})
    cur["first_seen"] = min(cur["first_seen"], ev["timestamp"])
    cur["last_seen"] = max(cur["last_seen"], ev["timestamp"])
    if ev["record_id"] not in cur["event_refs"]:
        cur["event_refs"].append(ev["record_id"])


for f in findings:
    inc_id = f["incident_id"]
    inc = incidents.get(inc_id)
    if inc is None:
        sys.exit("[resp] FAIL: finding %s cites unknown incident %s" % (f["finding_id"], inc_id))
    evs = [events[r] for r in f["event_refs"] if r in events]
    markers = {m["observed_value"]: m for m in baseline["deviation_markers"] if m["host"] in inc["host_list"]}
    hit_types = set()
    for ev in evs:
        for k in ("src_ip", "dst_ip"):
            v = ev.get(k)
            if v and str(v).lower() in feed:
                i = feed[str(v).lower()]
                add_ioc(i["type"], str(v), ev, inc_id, "ioc_feed", i["confidence"])
                hit_types.add(i["type"])
            elif v and external(str(v)) and str(v) in markers:
                add_ioc("ip", str(v), ev, inc_id, "shift_discovered", "low")
        text = " ".join(str(ev.get(k) or "") for k in ("user", "process_name", "command_line", "raw_message")).lower()
        for val, i in feed.items():
            if i["type"] in ("domain", "hash", "service_name", "account") and len(val) >= 6 and val in text:
                add_ioc(i["type"], i["value"], ev, inc_id, "ioc_feed", i["confidence"])
                hit_types.add(i["type"])
        if ev.get("event_category") == "authentication" and ev.get("event_outcome") == "success" \
                and str(ev.get("src_ip") or "").lower() in feed and ev.get("user") \
                and ev["user"].lower() not in feed:
            add_ioc("account", ev["user"], ev, inc_id, "shift_discovered", "medium")
    for m in baseline["deviation_markers"]:
        if m["host"] in inc["host_list"] and m["marker"] == "new_service":
            ev = next((events[r] for r in m["event_refs"] if r in events), None)
            if ev and m["observed_value"].lower() not in feed:
                add_ioc("service_name", m["observed_value"], ev, inc_id, "shift_discovered", "medium")

    ips = sorted({i["value"] for i in iocs.values() if i["incident_id"] == inc_id and i["type"] == "ip"
                  and i["source"] == "ioc_feed"})
    for ip in ips:
        actions.append(("immediate", "Block %s inbound and outbound at the perimeter firewall" % ip, "ip", ip, inc_id,
                        "Drops all traffic to/from one HC-RED7 address; no clinical service uses it"))
    if f["confidence"] == "high":
        for h in inc["host_list"]:
            actions.append(("immediate", "Isolate %s from the network (EDR/switch port), keep power on for forensics" % h,
                            "host", h, inc_id, "Host and its clinical service unavailable until reimaged or cleared"))
    for u in inc["user_list"]:
        actions.append(("short_term", "Disable and reset credentials of %s; revoke sessions and tokens" % u, "user", u,
                        inc_id, "Account owner locked out until identity re-verified"))
    if hit_types & {"service_name", "account"} or "T1543.003" in f["attack_techniques"]:
        actions.append(("short_term", "Audit services and service accounts on %s for MedSyncHelper/WinHealthAgent/med_svc_update patterns"
                        % ",".join(inc["host_list"]), "service", ",".join(inc["host_list"]), inc_id,
                        "Read-only audit; removal of a match needs a follow-up change"))
    hz = sorted({zones.get(h) or "unknown" for h in inc["host_list"]})
    actions.append(("medium_term", "Review and tighten firewall rules for zone(s) %s, deny direct internet egress by default"
                    % ",".join(hz), "rule", ",".join(hz), inc_id,
                    "Possible breakage of vendor flows not documented in change tickets"))
    actions.append(("medium_term", "Deploy Sysmon service-install, process and network rules on %s" % ",".join(inc["host_list"]),
                    "host", ",".join(inc["host_list"]), inc_id, "Small endpoint CPU/log volume increase"))

order = {"immediate": 0, "short_term": 1, "medium_term": 2}
seen, final = set(), []
for a in sorted(actions, key=lambda a: order[a[0]]):
    if (a[0], a[2], a[3]) in seen:
        continue
    seen.add((a[0], a[2], a[3]))
    final.append(a)
final = final[:12]
doc = {"shift_id": shift_id, "generated_at": now, "actions": [
    {"action_id": "ACT-%03d" % n, "priority": p, "action": act[:160], "target_type": tt, "target_value": tv,
     "incident_id": inc_id, "operational_impact": imp[:160], "requires_approval_from": APPROVER[p]}
    for n, (p, act, tt, tv, inc_id, imp) in enumerate(final, 1)]}
for a in doc["actions"]:
    if a["incident_id"] not in incidents:
        sys.exit("[resp] FAIL: %s cites unknown incident %s" % (a["action_id"], a["incident_id"]))
write(os.path.join("response", "containment.json"), doc)

for i in iocs.values():
    if not i["event_refs"] or any(r not in events for r in i["event_refs"]):
        sys.exit("[resp] FAIL: IOC %s has no event backing" % i["value"])
package = {"shift_id": shift_id, "tlp": "AMBER", "cluster_id": campaign["cluster_id"], "generated_at": now,
           "iocs": [{"type": i["type"],
                     "value": defang(i["value"]) if i["type"] in ("ip", "domain") else i["value"],
                     "first_seen": i["first_seen"], "last_seen": i["last_seen"], "incident_id": i["incident_id"],
                     "source": i["source"], "confidence": i["confidence"]}
                    for i in sorted(iocs.values(), key=lambda i: (i["incident_id"], i["type"], i["value"]))]}
write(os.path.join("response", "ioc_package.json"), package)

cnt = lambda key: sum(1 for a in doc["actions"] if a["priority"] == key)  # noqa: E731
print("[resp] actions: immediate=%d short_term=%d medium_term=%d total=%d" % (
    cnt("immediate"), cnt("short_term"), cnt("medium_term"), len(doc["actions"])))
by = {t: sum(1 for i in iocs.values() if i["type"] == t) for t in ("ip", "domain", "hash", "account", "service_name")}
print("[resp] IOCs: ip=%d domain=%d hash=%d account=%d service=%d total=%d" % (
    by["ip"], by["domain"], by["hash"], by["account"], by["service_name"], len(iocs)))
print("[resp] newly discovered (not in feed): %d" % sum(1 for i in iocs.values() if i["source"] == "shift_discovered"))
print("[resp] all IOCs traced to events: OK")
PY
echo "[$T] containment.json written"
echo "[$T] ioc_package.json written"
