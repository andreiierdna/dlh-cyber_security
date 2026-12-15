#!/bin/bash
# 11-incident_assembly.sh - build the Tier 2 escalation package.
#
# Reads  tickets/batch*_*.json, enriched_queue.json (current directory)
#        $HANDOFF_DIR/context/asset_inventory.json
# Writes incidents.json
#
# Selects alerts whose final ticket (latest batch; batch 7 supersedes) is
# true_positive with recommended_action escalate_tier2 or monitor. Alerts in a
# batch 6 incident are assembled once, from that incident ticket; ungrouped
# alerts become an incident of their own. Per incident: timeline of the
# referenced events plus the alerts' correlated events on the same host by the
# same account (source: correlated_event), affected assets, IOCs (IPs, accounts,
# processes), ATT&CK techniques, first containment action from CONTAINMENT below,
# related_incidents sharing a hostname, IP or account.
# incident_id = INC-<queue generated_at date>-NNNN in priority order, so reruns
# give the same ids.
#
# CONTAINMENT (first match):
#   malicious c2/beacon/exfil IOC, asset in MEDICAL_IOT -> block_ip_at_egress
#       (a medical device cannot be isolated without stopping patient care)
#   malicious c2/beacon/exfil IOC                       -> isolate_host
#   malicious bruteforce IOC on an auth alert           -> block_source_ip
#   auth and process alerts for one account             -> disable_account
#   credential chain rule (correlation category)        -> disable_account
#   process alert                                       -> isolate_host
#   otherwise                                           -> investigate_host
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
OUTPUT="${1:-incidents.json}"
compgen -G "tickets/batch*_*.json" > /dev/null || { echo "error: no tickets/batch*_*.json found" >&2; exit 1; }
[[ -f enriched_queue.json ]] || { echo "error: enriched_queue.json not found" >&2; exit 1; }
[[ -f $HANDOFF_DIR/context/asset_inventory.json ]] || { echo "error: asset_inventory.json not found" >&2; exit 1; }

python3 -W error - "$HANDOFF_DIR/context/asset_inventory.json" "$OUTPUT" << 'PY'
import glob
import json
import os
import re
import sys
import tempfile

inventory_path, out_path = sys.argv[1:3]
C2 = {"c2", "beacon", "https_tunnel", "exfil", "data_theft"}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def batch_no(path):
    return int(re.search(r"batch(\d+)_", path).group(1))


queue = load("enriched_queue.json")
ENTRY = {e["alert_id"]: e for e in queue}
assets = {a["hostname"].lower(): a for a in load(inventory_path).get("assets", []) if a.get("hostname")}
IP_ASSET = {a["ip"]: a for a in assets.values() if a.get("ip")}
tickets = []
for path in sorted(glob.glob("tickets/batch*_*.json"), key=batch_no):
    tickets += [dict(t, _batch=batch_no(path)) for t in load(path)]
latest, incident_of = {}, {}
for t in sorted(tickets, key=lambda t: t["_batch"]):
    if t["_batch"] == 6:
        for alert_id in t["contributing_alerts"]:
            incident_of[alert_id] = t
    else:
        latest[t["alert_id"]] = t

selected = [t for t in latest.values() if t["classification"] == "true_positive"
            and t["recommended_action"] in ("escalate_tier2", "monitor")]
units = {}
for t in selected:
    inc = incident_of.get(t["alert_id"])
    key = inc["ticket_id"] if inc else t["ticket_id"]
    unit = units.setdefault(key, {"source_ticket": inc["ticket_id"] if inc else t["ticket_id"],
                                  "incident_ticket": inc, "alerts": []})
    unit["alerts"].append(t)

# event lookup: alert event records and their correlated events
EVENTS = {}
for e in queue:
    rec = e["event_record"] or {}
    for c in rec.get("correlated_events", []):
        EVENTS.setdefault(c["record_id"], c)
    if rec:
        EVENTS[rec["record_id"]] = rec


def describe(ev):
    parts = [ev.get("event_action") or ev.get("event_category") or "event"]
    if ev.get("user"):
        parts.append("user=%s" % ev["user"])
    if ev.get("process_name"):
        parts.append("process=%s" % ev["process_name"])
    if ev.get("command_line"):
        parts.append("cmd=%s" % ev["command_line"][:120])
    if ev.get("src_ip"):
        parts.append("src=%s" % ev["src_ip"])
    if ev.get("dst_ip"):
        parts.append("dst=%s:%s" % (ev["dst_ip"], ev.get("dst_port")))
    return " ".join(parts)


def containment(entries, ioc_hits):
    malicious = [h for h in ioc_hits if h["reputation"] == "malicious"]
    zones = {(e["asset"] or {}).get("network_zone") for e in entries}
    categories = {e["rule_category"] for e in entries}
    if any(C2 & set(h.get("categories", [])) for h in malicious):
        if "MEDICAL_IOT" in zones:
            return "block_ip_at_egress", "malicious C2/exfil destination from a medical device that cannot be isolated"
        return "isolate_host", "confirmed C2 or exfiltration destination"
    if any("bruteforce" in h.get("categories", []) for h in malicious) and "auth" in categories:
        return "block_source_ip", "malicious brute force source"
    users = {e["event_summary"].get("user") for e in entries} - {None}
    if {"auth", "process"} <= categories and len(users) == 1:
        return "disable_account", "account %s both logged on and ran code" % next(iter(users))
    if "correlation" in categories:
        return "disable_account", "credential compromise chain"
    if "process" in categories:
        return "isolate_host", "suspicious code execution"
    return "investigate_host", "no containment pattern matched"


generated = queue[0]["generated_at"][:10].replace("-", "") if queue else "00000000"
drafts = []
for key, unit in units.items():
    entries = [ENTRY[t["alert_id"]] for t in unit["alerts"]]
    inc = unit["incident_ticket"]
    refs = sorted({r for t in unit["alerts"] for r in t["evidence_refs"]} |
                  set(inc["evidence_refs"] if inc else []))
    host = (entries[0]["event_summary"].get("hostname") or "").lower()
    accounts = {e["event_summary"].get("user") for e in entries} - {None}
    related = sorted({c["record_id"] for e in entries for c in (e["event_record"] or {}).get("correlated_events", [])
                      if (c.get("hostname") or "").lower() == host and c.get("user") in accounts} - set(refs))
    timeline = []
    for ref, source in [(r, "ticket_evidence") for r in refs] + [(r, "correlated_event") for r in related]:
        ev = EVENTS.get(ref)
        if ev:
            timeline.append({"timestamp": ev["timestamp"], "hostname": ev.get("hostname") or
                             entries[0]["event_summary"]["hostname"], "event_category": ev.get("event_category"),
                             "event_ref": ref, "source": source, "description": describe(ev)})
        else:
            timeline.append({"timestamp": None, "hostname": None, "event_category": None, "event_ref": ref,
                             "source": source, "description": "event not in the enriched queue context"})
    timeline.sort(key=lambda x: (x["timestamp"] or "9999", x["event_ref"]))
    hosts = sorted({(e["event_summary"].get("hostname") or "").lower() for e in entries} - {""})
    ips = set()
    for item in timeline:
        ev = EVENTS.get(item["event_ref"], {})
        ips |= {ev.get("src_ip"), ev.get("dst_ip")}
    ips -= {None}
    hosts_all = sorted(set(hosts) | {IP_ASSET[ip]["hostname"].lower() for ip in ips if ip in IP_ASSET})
    affected = [{"hostname": h, "criticality": assets[h].get("criticality"),
                 "data_classification": assets[h].get("data_classification"), "network_zone": assets[h].get("zone"),
                 "role": assets[h].get("role")} for h in hosts_all if h in assets]
    users = sorted({EVENTS.get(i["event_ref"], {}).get("user") for i in timeline} - {None})
    processes = sorted({EVENTS.get(i["event_ref"], {}).get("process_name") for i in timeline} - {None})
    ioc_hits = {h["indicator"]: h for e in entries for h in e["ioc_hits"]}
    action, why = containment(entries, list(ioc_hits.values()))
    top = max(entries, key=lambda e: (e["priority_score"], e["alert_ref"]))
    rule = os.path.basename(top["rule_file"])[:-4][4:]
    drafts.append({
        "_order": (-max(e["priority_score"] for e in entries), timeline[0]["timestamp"] or "", key),
        "source_ticket": unit["source_ticket"],
        "summary": "%s on %s (%d alert%s, %s)" % (top["rule_title"], top["event_summary"]["hostname"], len(entries),
                                                 "" if len(entries) == 1 else "s",
                                                 "; ".join(sorted({t["classification"] + "/" + t["recommended_action"]
                                                                   for t in unit["alerts"]}))),
        "primary_rule": rule,
        "hostname": top["event_summary"]["hostname"],
        "contributing_alerts": sorted(t["alert_id"] for t in unit["alerts"]),
        "contributing_tickets": sorted(t["ticket_id"] for t in unit["alerts"]),
        "recommended_action": "escalate_tier2" if any(t["recommended_action"] == "escalate_tier2"
                                                      for t in unit["alerts"]) else "monitor",
        "timeline": timeline,
        "affected_assets": affected,
        "iocs": {"ips": sorted(ips), "domains": [], "user_accounts": users, "process_names": processes,
                 "reputation": {i: h["reputation"] for i, h in sorted(ioc_hits.items())}},
        "attack_techniques": sorted({tech for t in unit["alerts"] for tech in t["attack_techniques"]}),
        "recommended_containment": action,
        "containment_rationale": why,
    })

drafts.sort(key=lambda d: d["_order"])
for n, d in enumerate(drafts, 1):
    d["incident_id"] = "INC-%s-%04d" % (generated, n)
keys = {d["incident_id"]: set(d["iocs"]["ips"]) | set(d["iocs"]["user_accounts"]) | {d["hostname"]} for d in drafts}
incidents = []
for d in drafts:
    d.pop("_order")
    d["related_incidents"] = sorted(i for i, k in keys.items() if i != d["incident_id"] and k & keys[d["incident_id"]])
    incidents.append(dict([("incident_id", d.pop("incident_id"))] + list(d.items())))

doc = {"generated_by": "11-incident_assembly.sh", "total": len(incidents), "incidents": incidents}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

print("incidents assembled")
for i in incidents:
    print("  %s  %-14s %-29s %s" % (i["incident_id"], i["hostname"], i["primary_rule"][:29], i["recommended_containment"]))
print("total incidents         : %d" % len(incidents))
print("%s written" % os.path.basename(out_path))
PY
