#!/bin/bash
# 15-generate_alerts.sh - run the active catalog over the evaluation window
# and write the ranked alert queue consumed by 3x03.
#
# Reads  rules/sigma/*.yml, rules/sigma/tuned/*.yml, rule_prioritization.json
#        $HANDOFF_DIR/context/asset_inventory.json
#        $BASELINE_PKG/baselines/baseline_summary.json (evaluation window)
# Writes alert_queue.json (JSON array), alert_queue_schema.json
#
# Active rules: the accepted tuned variant when one exists, else the original
# if its baseline fp_count is within the tune threshold (fp_baseline.json).
# A rule still noisy after task 11 does not ship: it is listed as withheld.
# Each match becomes an alert: alert_id = uuid5(MedDefense namespace,
# "<rule_id>:<event_ref>"). Alerts of the same (rule_id, hostname, user) that
# fire within DEDUP_SECONDS of the previous kept alert are merged into it
# (merged_event_refs, duplicate_count). Order: priority_score desc, then
# event_summary.timestamp asc, then alert_id. generated_at is the evaluation
# window end, or SOURCE_DATE_EPOCH when set, so reruns are identical.
set -euo pipefail
export LC_ALL=C

export HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
export BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
export ASSETS_DIR="${ASSETS_DIR:-$HOME/3x02_assets}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_DIR="${RULES_DIR:-rules/sigma}"
DEDUP_SECONDS=60

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in rule_prioritization.json fp_baseline.json; do
    [[ -f $f ]] || { echo "error: $f not found (run tasks 10-14 first)" >&2; exit 1; }
done
[[ -f $HANDOFF_DIR/context/asset_inventory.json ]] || { echo "error: asset_inventory.json not found" >&2; exit 1; }

python3 -W error - "$SCRIPT_DIR/3-sigma_runner.sh" "$RULES_DIR" "$DEDUP_SECONDS" << 'PY'
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone

import yaml

runner, rules_dir, dedup = sys.argv[1], sys.argv[2], int(sys.argv[3])
FMT = "%Y-%m-%dT%H:%M:%SZ"
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://meddefense.local/3x02/alert_queue")
SUMMARY_FIELDS = ("user", "src_ip", "dst_ip", "process_name", "canonical_label", "event_category", "entity_host")
SCHEMA_VERSION = "1.0"
pkg = os.environ["BASELINE_PKG"]
summary_path = next(p for p in (os.path.join(pkg, "baselines", "baseline_summary.json"),
                                os.path.join(pkg, "baseline_summary.json")) if os.path.isfile(p))
with open(summary_path, encoding="utf-8") as fh:
    window = json.load(fh)["evaluation_window"]
with open("rule_prioritization.json", encoding="utf-8") as fh:
    priority = {r["rule_file"]: r for r in json.load(fh)["rules"]}
with open(os.path.join(os.environ["HANDOFF_DIR"], "context", "asset_inventory.json"), encoding="utf-8") as fh:
    assets = {a["hostname"].lower(): a for a in json.load(fh).get("assets", []) if a.get("hostname")}
ASSET_KEYS = ("hostname", "ip", "site", "zone", "role", "os", "criticality", "data_classification", "owner")
if os.environ.get("SOURCE_DATE_EPOCH"):
    generated_at = datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), timezone.utc).strftime(FMT)
else:
    generated_at = window["end"]

with open("fp_baseline.json", encoding="utf-8") as fh:
    fp_doc = json.load(fh)
baseline_fp = {r["rule_file"]: r["fp_count"] for r in fp_doc["rules"]}
active, withheld = {}, []
for path in sorted(glob.glob(os.path.join(rules_dir, "*.yml"))):
    name = os.path.basename(path)
    if not re.match(r"\d{3}_", name):
        continue
    tuned = os.path.join(rules_dir, "tuned", name)
    if os.path.isfile(tuned):
        active[name] = tuned
    elif baseline_fp.get(name, 0) <= fp_doc["tune_threshold"]:
        active[name] = path
    else:
        withheld.append("%s (baseline fp %d, tuning rejected)" % (name, baseline_fp[name]))

raw_alerts = []
for name, path in sorted(active.items()):
    rel = os.path.relpath(path, rules_dir)
    if rel not in priority:
        sys.exit("error: %s has no entry in rule_prioritization.json" % rel)
    prio = priority[rel]
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    techniques = sorted({str(t)[7:].upper() for t in doc["tags"] if re.match(r"^attack\.t\d{4}", str(t))})
    result = json.loads(subprocess.run(
        [runner, path, "--window", "%s,%s" % (window["start"], window["end"]), "--preprocess",
         "--fields", ",".join(SUMMARY_FIELDS)], check=True, capture_output=True, text=True).stdout)
    for m in result["matches"]:
        host = (m.get("hostname") or m.get("entity_host") or "").lower() or None
        asset = assets.get(host) or assets.get(m.get("entity_host") or "")
        raw_alerts.append({
            "alert_id": str(uuid.uuid5(NAMESPACE, "%s:%s" % (doc["id"], m["event_ref"]))),
            "generated_at": generated_at,
            "rule_id": str(doc["id"]),
            "rule_file": rel,
            "rule_title": doc["title"],
            "rule_level": doc["level"],
            "priority_score": prio["priority_score"],
            "event_ref": {"record_id": m["event_ref"], "source": "data/normalized_events.json"},
            "event_summary": {"timestamp": m["timestamp"], "hostname": host, "user": m.get("user"),
                              "src_ip": m.get("src_ip"), "dst_ip": m.get("dst_ip"),
                              "process_name": m.get("process_name"), "canonical_label": m.get("canonical_label"),
                              "event_category": m.get("event_category")},
            "asset_context": {k: asset.get(k) for k in ASSET_KEYS} if asset else None,
            "attack_techniques": techniques,
            "status": "new",
            "evidence_hash": m["evidence_hash"],
            "duplicate_count": 0,
            "merged_event_refs": [],
        })

raw_alerts.sort(key=lambda a: (a["rule_id"], str(a["event_summary"]["hostname"]), str(a["event_summary"]["user"]),
                               a["event_summary"]["timestamp"], a["alert_id"]))
kept, last = [], {}
for alert in raw_alerts:
    key = (alert["rule_id"], alert["event_summary"]["hostname"], alert["event_summary"]["user"])
    ts = datetime.strptime(alert["event_summary"]["timestamp"], FMT)
    prev = last.get(key)
    if prev and (ts - prev[1]).total_seconds() <= dedup:
        prev[0]["duplicate_count"] += 1
        prev[0]["merged_event_refs"].append(alert["event_ref"]["record_id"])
        last[key] = (prev[0], ts)
        continue
    kept.append(alert)
    last[key] = (alert, ts)
kept.sort(key=lambda a: (-a["priority_score"], a["event_summary"]["timestamp"], a["alert_id"]))
for rank, alert in enumerate(kept, 1):
    alert["queue_rank"] = rank


def write(path, doc):
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", dir=os.path.abspath("."))
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2, ensure_ascii=False)
        out.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


write("alert_queue.json", kept)

nullable = lambda t: [t, "null"]  # noqa: E731
summary_props = {"timestamp": {"type": "string", "format": "date-time"}, "hostname": {"type": nullable("string")},
                 "user": {"type": nullable("string")}, "src_ip": {"type": nullable("string")},
                 "dst_ip": {"type": nullable("string")}, "process_name": {"type": nullable("string")},
                 "canonical_label": {"type": nullable("string")}, "event_category": {"type": nullable("string")}}
schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://meddefense.local/3x02/alert_queue_schema.json",
    "title": "MedDefense alert queue",
    "description": "Contract between the 3x02 detection catalog and 3x03 triage. Locked at schema_version %s: "
                   "fields may only be added in a new version, never renamed or removed." % SCHEMA_VERSION,
    "schema_version": SCHEMA_VERSION,
    "locked": True,
    "type": "array",
    "ordering": "priority_score descending, then event_summary.timestamp ascending, then alert_id",
    "deduplication": "same (rule_id, event_summary.hostname, event_summary.user) within %d s of the previous "
                     "kept alert is merged into it" % dedup,
    "items": {
        "type": "object",
        "additionalProperties": False,
        "required": ["alert_id", "queue_rank", "generated_at", "rule_id", "rule_file", "rule_title", "rule_level",
                     "priority_score", "event_ref", "event_summary", "asset_context", "attack_techniques",
                     "status", "evidence_hash", "duplicate_count", "merged_event_refs"],
        "properties": {
            "alert_id": {"type": "string", "format": "uuid", "description": "uuid5(namespace, rule_id:event_ref)"},
            "queue_rank": {"type": "integer", "minimum": 1, "description": "1 = work first"},
            "generated_at": {"type": "string", "format": "date-time"},
            "rule_id": {"type": "string", "format": "uuid", "description": "Sigma rule id"},
            "rule_file": {"type": "string", "description": "rule path under rules/sigma/"},
            "rule_title": {"type": "string"},
            "rule_level": {"enum": ["informational", "low", "medium", "high", "critical"]},
            "priority_score": {"type": "number", "description": "rule_prioritization.json priority_score"},
            "event_ref": {"type": "object", "additionalProperties": False, "required": ["record_id", "source"],
                          "properties": {"record_id": {"type": "string"}, "source": {"type": "string"}}},
            "event_summary": {"type": "object", "additionalProperties": False,
                              "required": sorted(summary_props), "properties": summary_props},
            "asset_context": {"type": ["object", "null"], "description": "asset_inventory.json entry of the host",
                              "properties": {k: {"type": nullable("string")} for k in ASSET_KEYS}},
            "attack_techniques": {"type": "array", "items": {"type": "string", "pattern": "^T\\d{4}(\\.\\d{3})?$"}},
            "status": {"const": "new"},
            "evidence_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$",
                              "description": "sha256 of the matched raw line of normalized_events.json"},
            "duplicate_count": {"type": "integer", "minimum": 0},
            "merged_event_refs": {"type": "array", "items": {"type": "string"}},
        },
    },
}
write("alert_queue_schema.json", schema)

print("rules executed            : %d" % len(active))
for rule in withheld:
    print("rule withheld (noisy)     : %s" % rule)
print("raw matches               : %d" % len(raw_alerts))
print("after deduplication       : %d" % len(kept))
print("top 5 alerts")
for a in kept[:5]:
    name = os.path.basename(a["rule_file"])[:-4]
    print("%2d  %5.1f  %-8s  %s %-28s  %s" % (a["queue_rank"], a["priority_score"], a["rule_level"], name[:3],
                                              name[4:32], a["event_summary"]["hostname"]))
print("alert_queue.json        : %d alerts" % len(kept))
print("alert_queue_schema.json : written")
PY
