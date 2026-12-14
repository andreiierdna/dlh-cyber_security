#!/bin/bash
# 0-detection_matrix.sh - decide which detection types each source supports.
#
# Reads  $HANDOFF_DIR/data/enriched_events.json
#        $HANDOFF_DIR/schema/event_schema.json      (fields profiled)
#        $BASELINE_PKG/baselines/baseline_summary.json (baseline window)
# Writes detection_matrix.json (current directory)
#
# Per source_type:
#   stable_fields            schema fields non-null on >= 95% of records
#   high_cardinality_fields  fields whose distinct values exceed 0.5 x records
#   supported_detection_types, decided by these criteria (also written to
#   the output as "criteria"):
#     signature    a discriminating field (event_id, signature, audit_type,
#                  process_name, command_line) is present on >= 50% of records
#     anomaly      the source covers the whole baseline window and carries a
#                  countable entity (hostname, src_ip or dst_ip) on >= 50%
#     behavioral   an actor dimension (user or process_name) is present on
#                  >= 40% of records and the source covers the baseline window
#     correlation  a join key shared with other sources (hostname, src_ip,
#                  dst_ip) is present on >= 50% of records
#   recommended_attack_tactics: ATT&CK tactics implied by the event
#                  categories the source carries (table below)
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
OUTPUT="${1:-detection_matrix.json}"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in "$HANDOFF_DIR/data/enriched_events.json" "$HANDOFF_DIR/schema/event_schema.json"; do
    [[ -f $f ]] || { echo "error: not found: $f" >&2; exit 1; }
done
SUMMARY="$BASELINE_PKG/baselines/baseline_summary.json"
[[ -f $SUMMARY ]] || SUMMARY="$BASELINE_PKG/baseline_summary.json"
[[ -f $SUMMARY ]] || { echo "error: baseline_summary.json not found under $BASELINE_PKG" >&2; exit 1; }

python3 -W error - "$HANDOFF_DIR" "$SUMMARY" "$OUTPUT" << 'PY'
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict

handoff, summary_path, out_path = sys.argv[1:4]
STABLE_PCT = 95.0
HIGH_CARD_RATIO = 0.5
SIGNATURE_FIELDS = ("event_id", "signature", "audit_type", "process_name", "command_line")
ENTITY_FIELDS = ("hostname", "src_ip", "dst_ip")
ACTOR_FIELDS = ("user", "process_name")
JOIN_FIELDS = ("hostname", "src_ip", "dst_ip")
SIGNATURE_MIN, ENTITY_MIN, ACTOR_MIN, JOIN_MIN = 50.0, 50.0, 40.0, 50.0
TACTICS = {  # event_category -> ATT&CK tactics it can surface
    "authentication": ["TA0001", "TA0006"], "session": ["TA0001", "TA0008"],
    "account_management": ["TA0003", "TA0004"], "process": ["TA0002", "TA0007"],
    "script": ["TA0002", "TA0005"], "scheduled_task": ["TA0002", "TA0003"],
    "service": ["TA0003", "TA0004"], "file": ["TA0009", "TA0010"], "registry": ["TA0003", "TA0005"],
    "dns": ["TA0011"], "network": ["TA0008", "TA0010", "TA0011"],
    "network_alert": ["TA0001", "TA0007", "TA0011"], "network_flow": ["TA0010", "TA0011"],
    "audit": ["TA0004", "TA0005"], "system": ["TA0005"],
}
TS_RE = re.compile(rb'"source_type":"([^"]+)"')

with open(os.path.join(handoff, "schema", "event_schema.json"), encoding="utf-8") as fh:
    FIELDS = [f["name"] for f in json.load(fh)["fields"]]
with open(summary_path, encoding="utf-8") as fh:
    WINDOW = json.load(fh)["baseline_window"]
SRC = os.path.join(handoff, "data", "enriched_events.json")

# pass 1: record counts per source (cheap), needed to cap cardinality tracking
totals = Counter()
with open(SRC, "rb") as fh:
    for raw in fh:
        m = TS_RE.search(raw)
        if m:
            totals[m.group(1).decode()] += 1

present = defaultdict(Counter)
distinct = defaultdict(lambda: defaultdict(set))
saturated = defaultdict(set)
categories = defaultdict(Counter)
span = {}
with open(SRC, "rb") as fh:
    for raw in fh:
        if not raw.strip():
            continue
        rec = json.loads(raw)
        st = rec.get("source_type") or "unknown"
        limit = totals[st] * HIGH_CARD_RATIO
        categories[st][rec.get("event_category") or "unknown"] += 1
        ts = rec.get("timestamp")
        lo, hi = span.get(st, (ts, ts))
        span[st] = (min(lo, ts), max(hi, ts))
        for field in FIELDS:
            value = rec.get(field)
            if value in (None, "", [], {}):
                continue
            present[st][field] += 1
            if field in saturated[st]:
                continue
            seen = distinct[st][field]
            seen.add(hash(json.dumps(value, sort_keys=True)))
            if len(seen) > limit:
                saturated[st].add(field)
                seen.clear()


def pct(st, field):
    return 100.0 * present[st][field] / totals[st] if totals[st] else 0.0


def best(st, fields):
    scored = sorted(((round(pct(st, f), 2), f) for f in fields), reverse=True)
    return {f: p for p, f in scored if p > 0}


covers_baseline = {st: span[st][0][:10] <= WINDOW["start"][:10] and span[st][1] >= WINDOW["end"][:10]
                   for st in span}
entries = []
for st in sorted(totals, key=lambda s: (-totals[s], s)):
    types, rationale = [], {}
    sig = best(st, SIGNATURE_FIELDS)
    if any(p >= SIGNATURE_MIN for p in sig.values()):
        types.append("signature")
        rationale["signature"] = {"criterion": "discriminator_present_pct>=%g" % SIGNATURE_MIN,
                                  "evidence": {f: p for f, p in sig.items() if p >= SIGNATURE_MIN}}
    ent = best(st, ENTITY_FIELDS)
    if covers_baseline[st] and any(p >= ENTITY_MIN for p in ent.values()):
        types.append("anomaly")
        rationale["anomaly"] = {"criterion": "covers_baseline_window and entity_present_pct>=%g" % ENTITY_MIN,
                                "evidence": {"first_event": span[st][0], "last_event": span[st][1],
                                             **{f: p for f, p in ent.items() if p >= ENTITY_MIN}}}
    act = best(st, ACTOR_FIELDS)
    if covers_baseline[st] and any(p >= ACTOR_MIN for p in act.values()):
        types.append("behavioral")
        rationale["behavioral"] = {"criterion": "covers_baseline_window and actor_present_pct>=%g" % ACTOR_MIN,
                                   "evidence": {f: p for f, p in act.items() if p >= ACTOR_MIN}}
    join = best(st, JOIN_FIELDS)
    if any(p >= JOIN_MIN for p in join.values()):
        types.append("correlation")
        rationale["correlation"] = {"criterion": "join_key_present_pct>=%g" % JOIN_MIN,
                                    "evidence": {f: p for f, p in join.items() if p >= JOIN_MIN}}
    tactics = sorted({t for cat in categories[st] for t in TACTICS.get(cat, [])})
    entries.append({
        "source_type": st,
        "record_count": totals[st],
        "first_event": span[st][0],
        "last_event": span[st][1],
        "stable_fields": sorted(f for f in FIELDS if pct(st, f) >= STABLE_PCT),
        "high_cardinality_fields": sorted(saturated[st]),
        "supported_detection_types": types,
        "unsupported_detection_types": [t for t in ("signature", "anomaly", "behavioral", "correlation")
                                        if t not in types],
        "rationale": rationale,
        "event_categories": dict(sorted(categories[st].items(), key=lambda kv: (-kv[1], kv[0]))),
        "recommended_attack_tactics": tactics,
    })

doc = {
    "generated_by": "0-detection_matrix.sh",
    "baseline_window": WINDOW,
    "criteria": {"stable_field_min_pct": STABLE_PCT, "high_cardinality_ratio": HIGH_CARD_RATIO,
                 "signature": {"fields": SIGNATURE_FIELDS, "min_pct": SIGNATURE_MIN},
                 "anomaly": {"fields": ENTITY_FIELDS, "min_pct": ENTITY_MIN, "requires": "covers_baseline_window"},
                 "behavioral": {"fields": ACTOR_FIELDS, "min_pct": ACTOR_MIN, "requires": "covers_baseline_window"},
                 "correlation": {"fields": JOIN_FIELDS, "min_pct": JOIN_MIN},
                 "tactics_by_event_category": TACTICS},
    "source_count": len(entries),
    "sources": entries,
}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

for e in entries:
    print("%-16s %d types  [%s]" % (e["source_type"], len(e["supported_detection_types"]),
                                    " ".join(e["supported_detection_types"])))
print("%d source types analyzed" % len(entries))
print("%s written" % os.path.basename(out_path))
PY
