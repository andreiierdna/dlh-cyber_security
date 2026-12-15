#!/bin/bash
# 0-queue_assessment.sh - validate the alert queue and print the shift briefing.
#
# Reads  $CATALOG_DIR/alerts/alert_queue.json, alert_queue_schema.json
#        $CATALOG_DIR/rules/{sigma,tuned}/*.yml (ATT&CK tactic tags of each rule)
# Writes queue_assessment.json (current directory)
#
# Schema validation uses a built-in JSON Schema subset (type, required,
# properties, additionalProperties, enum, const, pattern, minimum, items,
# format date-time/uuid) so no extra package is needed.
# Priority bands: critical >= 20, high 10-19.x, medium 5-9.x, low < 5.
set -euo pipefail
export LC_ALL=C

CATALOG_DIR="${CATALOG_DIR:-$HOME/3x02_package/detection_catalog}"
QUEUE="$CATALOG_DIR/alerts/alert_queue.json"
SCHEMA="$CATALOG_DIR/alerts/alert_queue_schema.json"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in "$QUEUE" "$SCHEMA"; do
    [[ -f $f ]] || { echo "error: not found: $f" >&2; exit 1; }
done

python3 -W error - "$CATALOG_DIR" "$QUEUE" "$SCHEMA" << 'PY'
import json
import os
import re
import sys
import tempfile
import uuid
from collections import Counter, defaultdict
from datetime import datetime

import yaml

catalog, queue_path, schema_path = sys.argv[1:4]
TYPES = {"object": dict, "array": list, "string": str, "number": (int, float), "integer": int,
         "boolean": bool, "null": type(None)}


def band(score):
    return "critical" if score >= 20 else "high" if score >= 10 else "medium" if score >= 5 else "low"


def type_ok(value, expected):
    for name in expected if isinstance(expected, list) else [expected]:
        if name in ("number", "integer") and isinstance(value, bool):
            continue
        if isinstance(value, TYPES[name]):
            return True
    return False


def validate(value, schema, path, errors):
    if "type" in schema and not type_ok(value, schema["type"]):
        errors.append("%s: expected %s" % (path, schema["type"]))
        return
    if "const" in schema and value != schema["const"]:
        errors.append("%s: must equal %r" % (path, schema["const"]))
    if "enum" in schema and value not in schema["enum"]:
        errors.append("%s: %r not in enum" % (path, value))
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append("%s: %r does not match %s" % (path, value, schema["pattern"]))
        fmt = schema.get("format")
        try:
            if fmt == "date-time":
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            elif fmt == "uuid":
                uuid.UUID(value)
        except ValueError:
            errors.append("%s: invalid %s" % (path, fmt))
    if isinstance(value, (int, float)) and not isinstance(value, bool) and "minimum" in schema \
            and value < schema["minimum"]:
        errors.append("%s: below minimum %s" % (path, schema["minimum"]))
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append("%s: missing %s" % (path, key))
        props = schema.get("properties", {})
        for key, item in value.items():
            if key in props:
                validate(item, props[key], "%s.%s" % (path, key), errors)
            elif schema.get("additionalProperties") is False:
                errors.append("%s: unexpected field %s" % (path, key))
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            validate(item, schema["items"], "%s[%d]" % (path, i), errors)


with open(queue_path, encoding="utf-8") as fh:
    queue = json.load(fh)
with open(schema_path, encoding="utf-8") as fh:
    schema = json.load(fh)

errors = []
top = []
validate(queue, {k: v for k, v in schema.items() if k != "items"}, "queue", top)
item_schema = schema.get("items", {})
for i, alert in enumerate(queue if isinstance(queue, list) else []):
    found = []
    validate(alert, item_schema, "alert", found)
    if found:
        errors.append({"index": i, "alert_id": alert.get("alert_id"), "errors": found})
if top:
    errors.insert(0, {"index": None, "alert_id": None, "errors": top})


def rule_tactics(rule_file):
    sub = "tuned" if rule_file.startswith("tuned/") else "sigma"
    path = os.path.join(catalog, "rules", sub, os.path.basename(rule_file))
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fh:
        tags = yaml.safe_load(fh).get("tags", [])
    return sorted({t[7:] for t in map(str, tags) if t.startswith("attack.") and not re.match(r"attack\.t\d", t)})


bands = Counter({b: 0 for b in ("critical", "high", "medium", "low")})
by_rule, by_host, by_tactic = Counter(), Counter(), Counter()
rule_titles, host_score = {}, defaultdict(float)
stamps = []
for alert in queue:
    bands[band(alert["priority_score"])] += 1
    by_rule[alert["rule_id"]] += 1
    rule_titles[alert["rule_id"]] = (alert["rule_file"], alert["rule_title"])
    host = alert["event_summary"].get("hostname") or "unattributed"
    by_host[host] += 1
    host_score[host] += alert["priority_score"]
    for tactic in rule_tactics(alert["rule_file"]):
        by_tactic[tactic] += 1
    stamps.append(alert["event_summary"]["timestamp"])


def ordered(counter):
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))


generated = queue[0]["generated_at"] if queue else None
doc = {
    "generated_by": "0-queue_assessment.sh",
    "queue_path": "alerts/alert_queue.json",
    "queue_generated_at": generated,
    "queue_size": len(queue),
    "validation_errors": errors,
    "band_thresholds": {"critical": ">= 20", "high": "10-19.x", "medium": "5-9.x", "low": "< 5"},
    "by_priority_band": dict(bands),
    "by_rule": [{"rule_id": r, "rule_file": rule_titles[r][0], "rule_title": rule_titles[r][1], "count": n}
                for r, n in ordered(by_rule)],
    "by_hostname": [{"hostname": h, "count": n} for h, n in ordered(by_host)],
    "by_attack_tactic": [{"tactic": t, "count": n} for t, n in ordered(by_tactic)],
    "time_span": {"first": min(stamps) if stamps else None, "last": max(stamps) if stamps else None},
    "top_targets": [{"hostname": h, "cumulative_priority_score": round(s, 3), "alerts": by_host[h]}
                    for h, s in sorted(host_score.items(), key=lambda kv: (-kv[1], kv[0]))[:3]],
}
fd, tmp = tempfile.mkstemp(prefix="queue_assessment.json.", dir=os.path.abspath("."))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, "queue_assessment.json")

print("=== SHIFT BRIEFING %s ===" % (generated or "")[:10])
print("queue size           : %d alerts" % len(queue))
print("validation errors    : %2d" % len(errors))
print("time span            : %s -> %s" % (doc["time_span"]["first"], doc["time_span"]["last"]))
print("priority bands")
for name in ("critical", "high", "medium", "low"):
    print("  %-9s : %2d" % (name, bands[name]))
print("top rules (%d)" % min(5, len(by_rule)))
for entry in doc["by_rule"][:5]:
    name = os.path.basename(entry["rule_file"])[:-4]
    print("  %s %-30s %2d" % (name[:3], name[4:34] + (" (tuned)" if entry["rule_file"].startswith("tuned/") else ""),
                              entry["count"]))
print("top hosts (%d by cumulative score)" % len(doc["top_targets"]))
for entry in doc["top_targets"]:
    print("  %-15s score %g" % (entry["hostname"], entry["cumulative_priority_score"]))
print("attack tactics covered : %d" % len(by_tactic))
print("queue_assessment.json written")
PY
