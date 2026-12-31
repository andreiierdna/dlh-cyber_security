#!/bin/bash
# 10-campaign_correlation.sh - mechanical campaign verdict over incidents
# A, B and C (CLI findings + incidents.json), set beside the Wazuh export
# view, into campaign/campaign_assessment.json.
#
# Per incident: ioc_feed_matches = event_refs whose event src_ip/dst_ip/user
# is a feed value. Per pair: shared incidents.json ioc_list values, shared
# finding techniques, minutes from the earlier last_seen to the later
# first_seen (0 when they overlap). A pair is linked when
#   shared IOC >= 1 and either incident has a direct feed match, or
#   shared techniques >= 2 and temporal distance <= 360 min, or
#   the incidents share a user or a host.
# campaign_linked: at least one linked pair. cluster_id HC-RED7 only when an
# incident of a linked pair has a direct feed match, else unknown.
# confidence: high = linked + HC-RED7 + >= 2 linked pairs; medium = linked;
# low = not linked.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=campaign

for f in incident_A.json incident_B.json incident_C_cli.json; do
    need_json $T "$WS/investigations/$f"
done
need_json $T "$WS/alerts/incidents.json"
need_json $T "$ASSETS_DIR/ioc_feed.json"
need_json $T "$WAZUH_EXPORTS/exported_dashboard_workflow.json"
[[ -s $WAZUH_EXPORTS/campaign_dashboard_summary.md ]] || fail $T "missing campaign_dashboard_summary.md"
echo "[$T] loading 3 incident findings"
echo "[$T] ioc feed: $(jq '.iocs | length' "$ASSETS_DIR/ioc_feed.json") IOCs loaded"

python3 -W error - "$WS" "$ASSETS_DIR/ioc_feed.json" "$WAZUH_EXPORTS" "$ENRICHED" << 'PY'
import json
import os
import re
import sys
import tempfile
from datetime import datetime
from itertools import combinations

ws, feed_p, exports, enriched = sys.argv[1:5]
FMT = "%Y-%m-%dT%H:%M:%SZ"


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


feed = {str(i["value"]).lower() for i in load(feed_p)["iocs"]}
findings = {"A": load(os.path.join(ws, "investigations", "incident_A.json")),
            "B": load(os.path.join(ws, "investigations", "incident_B.json")),
            "C": load(os.path.join(ws, "investigations", "incident_C_cli.json"))}
incidents = {i["incident_id"]: i for i in load(os.path.join(ws, "alerts", "incidents.json"))["incidents"]}
inc = {}
for k, f in findings.items():
    if f["incident_id"] not in incidents:
        sys.exit("[campaign] FAIL: %s cites unknown %s" % (k, f["incident_id"]))
    inc[k] = incidents[f["incident_id"]]

wanted = {r for f in findings.values() for r in f["event_refs"]}
events = {}
RID = re.compile(r'"record_id":\s*"([^"]+)"')
with open(enriched, encoding="utf-8") as fh:
    for line in fh:
        m = RID.search(line)
        if m and m.group(1) in wanted:
            events[m.group(1)] = json.loads(line)
feed_matches = {}
for k, f in findings.items():
    n = 0
    for ref in f["event_refs"]:
        e = events.get(ref, {})
        vals = {str(e.get(x)).lower() for x in ("src_ip", "dst_ip", "user") if e.get(x)}
        n += bool(vals & feed)
    feed_matches[k] = n


def ts(s):
    return datetime.strptime(s, FMT)


ioc_m, tac_m, dist_m, linked, reasons = {}, {}, {}, [], {}
for a, b in combinations("ABC", 2):
    pair = "%s-%s" % (a, b)
    ioc_m[pair] = len(set(inc[a]["ioc_list"]) & set(inc[b]["ioc_list"]))
    tac_m[pair] = len(set(findings[a]["attack_techniques"]) & set(findings[b]["attack_techniques"]))
    first, second = sorted((inc[a], inc[b]), key=lambda i: i["first_seen"])
    dist_m[pair] = max(0, int((ts(second["first_seen"]) - ts(first["last_seen"])).total_seconds() // 60))
    why = []
    if ioc_m[pair] >= 1 and (feed_matches[a] or feed_matches[b] or inc[a]["ioc_list"] or inc[b]["ioc_list"]):
        why.append("shared_ioc")
    if tac_m[pair] >= 2 and dist_m[pair] <= 360:
        why.append("shared_tactics+temporal")
    if set(inc[a]["user_list"]) & set(inc[b]["user_list"]) or set(inc[a]["host_list"]) & set(inc[b]["host_list"]):
        why.append("shared_user_or_host")
    if why:
        linked.append(pair)
        reasons[pair] = why
campaign = bool(linked)
direct = {k for k in "ABC" if feed_matches[k] or inc[k]["ioc_list"]}
cluster = "HC-RED7" if campaign and any(set(p.split("-")) & direct for p in linked) else "unknown"
confidence = "high" if campaign and cluster == "HC-RED7" and len(linked) >= 2 else "medium" if campaign else "low"

with open(os.path.join(exports, "campaign_dashboard_summary.md"), encoding="utf-8") as fh:
    md = fh.read()
grab = lambda key: (re.search(r"\*\*%s:\*\*\s*(\S+)" % key, md) or [None, "absent"])[1]  # noqa: E731
wf = load(os.path.join(exports, "exported_dashboard_workflow.json"))
export_view = "campaign_linked=%s cluster=%s confidence=%s (campaign_dashboard_summary.md); workflow verdict=%s cluster=%s ioc_hits=%s" % (
    grab("campaign_linked"), grab("cluster_id"), grab("confidence"), wf.get("verdict"), wf.get("cluster"),
    json.dumps(wf.get("ioc_hits"), sort_keys=True))
doc = {"incidents": [inc[k]["incident_id"] for k in "ABC"],
       "ioc_overlap_matrix": ioc_m, "tactic_overlap_matrix": tac_m,
       "temporal_distance_minutes": dist_m, "ioc_feed_matches": feed_matches,
       "linked_pairs": linked, "linkage_reasons": reasons,
       "campaign_linked": campaign, "cluster_id": cluster, "confidence": confidence,
       "export_view_verdict": export_view,
       "supporting_counts": {"shared_iocs_total": sum(ioc_m.values()),
                             "shared_tactics_total": sum(tac_m.values())}}
path = os.path.join(ws, "campaign", "campaign_assessment.json")
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
os.replace(tmp, path)
for pair in ioc_m:
    print("[campaign] %s: ioc_overlap=%d tactic_overlap=%d temporal_dist=%dmin" % (
        pair, ioc_m[pair], tac_m[pair], dist_m[pair]))
print("[campaign] feed matches: " + " ".join("%s=%d" % kv for kv in feed_matches.items()))
print("[campaign] linked pairs: " + (", ".join("%s (%s)" % (p, " + ".join(reasons[p])) for p in linked) or "none"))
print("[campaign] export view: " + export_view)
print("[campaign] verdict: campaign_linked=%s cluster=%s confidence=%s" % (str(campaign).lower(), cluster, confidence))
PY
echo "[$T] campaign_assessment.json written"
