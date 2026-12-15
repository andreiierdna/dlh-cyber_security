#!/bin/bash
# 10-fp_tuning.sh - aggregate the shift's false positives into tuning
# recommendations for the detection engineer.
#
# Reads  tickets/batch*_*.json (current directory)
# Writes tuning_recommendations.json
#
# Final verdict per alert = its latest ticket (batch 7 overrides supersede
# earlier batches; batch 6 incident tickets are not alert verdicts). Final
# false_positive tickets are grouped by (rule_id, fp_reason); every group of
# MIN_GROUP or more gets a recommendation with a pasteable Sigma filter
# fragment built from the tickets' own values. Smaller groups and false
# positives later reversed by an override are listed for the audit trail.
set -euo pipefail
export LC_ALL=C

MIN_GROUP=2
OUTPUT="${1:-tuning_recommendations.json}"
compgen -G "tickets/batch*_*.json" > /dev/null || { echo "error: no tickets/batch*_*.json found" >&2; exit 1; }
[[ -f enriched_queue.json ]] || { echo "error: enriched_queue.json not found (run 2-context_assembly.sh)" >&2; exit 1; }

python3 -W error - "$MIN_GROUP" "$OUTPUT" << 'PY'
import glob
import json
import os
import re
import sys
import tempfile
from collections import defaultdict

MIN_GROUP, out_path = int(sys.argv[1]), sys.argv[2]


def batch_no(path):
    return int(re.search(r"batch(\d+)_", path).group(1))


tickets = []
for path in sorted(glob.glob("tickets/batch*_*.json"), key=batch_no):
    with open(path, encoding="utf-8") as fh:
        tickets += [dict(t, _batch=batch_no(path)) for t in json.load(fh)]
with open("enriched_queue.json", encoding="utf-8") as fh:
    ENTRY = {e["alert_id"]: e for e in json.load(fh)}
latest, history = {}, defaultdict(list)
for t in sorted(tickets, key=lambda t: t["_batch"]):
    if t["_batch"] == 6:
        continue
    history[t["alert_id"]].append(t)
    latest[t["alert_id"]] = t

TEMPLATES = {
    "service_account_activity": (
        "filter_service_accounts:\n  user|startswith:\n{values}\ncondition: <existing> and not filter_service_accounts",
        "user", "A service account whose credentials are stolen would be excluded; keep the allowlist to accounts "
                "with a fixed host list in asset_inventory.json service_accounts."),
    "management_subnet": (
        "filter_management_subnet:\n  src_ip|cidr:\n{values}\ncondition: <existing> and not filter_management_subnet",
        "src_ip", "An attacker pivoting through an ADMIN workstation would be excluded; pair the filter with the "
                  "lateral movement rule 009 so admin hosts stay covered."),
    "baseline_match": (
        "filter_baseline_process:\n  baseline_seen: true\ncondition: <existing> and not filter_baseline_process",
        "process_name", "A LOLBin abused on a host where it already runs (powershell.exe on an admin workstation) "
                        "would no longer alert; keep the parent and command line selections."),
    "clean_ioc_no_deviation": (
        "filter_known_destination:\n  baseline_known_destination: true\ncondition: <existing> and not filter_known_destination",
        "dst_ip", "A clean-reputation service abused for C2 (cloud storage, CDN fronting) would be excluded if the "
                  "host already talks to it."),
    "unknown_ip_low_asset": (
        "filter_internal_low_asset:\n  src_zone:\n{values}\ncondition: <existing> and not filter_internal_low_asset",
        "src_zone", "An attacker coming from the DMZ to a PHI workstation would be excluded; only add zones that "
                    "never carry interactive logons from outside."),
    "baseline_edge_burst": (
        "# raise the aggregation threshold to twice the baseline peak\ncondition: selection | count() by src_ip > {limit}",
        None, "A slow brute force that stays under twice the baseline peak would be missed; compensate with the "
              "per-host failure rule from 3x01."),
    "suspicious_but_baseline_known_elsewhere": (
        "filter_known_elsewhere:\n  dst_ip:\n{values}\ncondition: <existing> and not filter_known_elsewhere",
        "dst_ip", "A shared destination later turned malicious would be silenced on every host; review the list "
                  "monthly against ioc_context.json."),
}

groups = defaultdict(list)
for t in latest.values():
    if t["classification"] == "false_positive" and t.get("fp_reason"):
        groups[(t["rule_id"], t["fp_reason"])].append(t)


def field_values(tickets_, field):
    """Distinct values of field in the alerts' event summary or event record."""
    values = set()
    for t in tickets_:
        entry = ENTRY.get(t["alert_id"], {})
        value = (entry.get("event_summary") or {}).get(field)
        if value is None:
            value = (entry.get("event_record") or {}).get(field)
        if value is not None:
            values.add(str(value))
    return sorted(values)


recommendations, small = [], []
for (rule_id, reason), members in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    members.sort(key=lambda t: t["alert_ref"])
    if len(members) < MIN_GROUP:
        small.append({"rule_id": rule_id, "rule_file": members[0]["rule_file"], "fp_reason": reason,
                      "fp_count": len(members), "ticket_ids": [t["ticket_id"] for t in members]})
        continue
    template, field, risk = TEMPLATES.get(reason, ("filter_review:\n  # manual review required\n", None,
                                                    "Unknown fp_reason; review before changing the rule."))
    values = field_values(members, field) if field else []
    peak = max((t.get("user_history") or {}).get("max_failures_1h_window", 0) for t in members)
    fragment = template.format(values="\n".join("    - '%s'" % v for v in values) or "    - '<value>'",
                               limit=2 * peak)
    recommendations.append({
        "rule_id": rule_id,
        "rule_file": members[0]["rule_file"],
        "rule_title": members[0]["rule_title"],
        "fp_count": len(members),
        "fp_reason": reason,
        "sample_alert_ids": [t["alert_id"] for t in members[:5]],
        "sample_ticket_ids": [t["ticket_id"] for t in members[:5]],
        "proposed_change": fragment,
        "expected_fp_reduction": len(members),
        "tp_risk_note": risk,
    })

reversed_fps = []
for alert_id, chain in sorted(history.items()):
    fps = [t for t in chain if t["classification"] == "false_positive"]
    if fps and latest[alert_id]["classification"] != "false_positive":
        reversed_fps.append({"alert_id": alert_id, "alert_ref": fps[-1]["alert_ref"], "rule_file": fps[-1]["rule_file"],
                             "fp_ticket": fps[-1]["ticket_id"], "fp_reason": fps[-1].get("fp_reason"),
                             "final_ticket": latest[alert_id]["ticket_id"],
                             "final_classification": latest[alert_id]["classification"],
                             "override_reason": latest[alert_id].get("override_reason"),
                             "note": "decision-tree false positive reversed by a later batch; do not tune the rule "
                                     "on this ticket"})

doc = {
    "generated_by": "10-fp_tuning.sh",
    "min_group_size": MIN_GROUP,
    "final_false_positives": sum(len(m) for m in groups.values()),
    "recommendations": recommendations,
    "below_threshold_groups": small,
    "reversed_false_positives": reversed_fps,
}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

print("tuning recommendations")
for r in recommendations:
    name = os.path.basename(r["rule_file"])[:-4]
    print("  %s %-31s fp=%d  reason=%s" % (name[:3], name[4:35], r["fp_count"], r["fp_reason"]))
if not recommendations:
    print("  none: no (rule, fp_reason) group reached %d final false positives" % MIN_GROUP)
print("below threshold groups  : %d" % len(small))
print("reversed false positives: %d" % len(reversed_fps))
print("recommendations written : %d" % len(recommendations))
print(os.path.basename(out_path))
PY
