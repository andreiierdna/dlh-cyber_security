#!/bin/bash
# 11-tune_rules.sh - tune every rule fp_baseline.json marks as noisy.
#
# Reads  fp_baseline.json, rules/sigma/NNN_*.yml (current directory)
#        ground truth from 3-sigma_runner.sh --ground-truth (3x01 anomalies)
# Writes rules/sigma/tuned/NNN_*.yml (accepted variants only), tuning_report.json
#
# For each rule with fp_count > threshold:
#   1. run it over the baseline window (every match is a false positive) and
#      the evaluation window (matches in the ground truth are true positives),
#      collecting CANDIDATE_FIELDS for each match;
#   2. greedily pick the (field, value) covering the most remaining false
#      positives until at most TUNE_THRESHOLD remain (MAX_VALUES at most).
#      Never excluded: a value carried by an evaluation true positive, a value
#      that would leave the rule with no match at all in either window (that
#      neuters the rule instead of tuning it), values in NEVER_EXCLUDE (excluding the real
#      evidence origin would leave only Module 2 test telemetry), and host or
#      IP values (CANDIDATE_FIELDS has none: excluding an asset blinds the rule).
#      A rule may restrict its tunable fields with a top-level tuning_fields
#      list (009 allows only user: tuning extends its account allowlist);
#   3. write the variant with one filter_tuning_<field> selection per field and
#      condition "(original) and not 1 of filter_tuning_*" (aggregation kept);
#   4. re-run it on both windows; accept only if fp_after < 0.5 x fp_before and
#      tp_after >= tp_before. Rejected variants are reported and not kept.
set -euo pipefail
export LC_ALL=C

export HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
export BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
export ASSETS_DIR="${ASSETS_DIR:-$HOME/3x02_assets}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_DIR="${RULES_DIR:-rules/sigma}"
FP_FILE="${FP_FILE:-fp_baseline.json}"
OUTPUT="${1:-tuning_report.json}"
CANDIDATE_FIELDS=(source_origin event_id logon_type canonical_label user src_zone dst_zone
    process_name parent_process_name dst_port)
MAX_VALUES=12

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
[[ -f $FP_FILE ]] || { echo "error: $FP_FILE not found (run 10-fp_baseline.sh first)" >&2; exit 1; }
mkdir -p "$RULES_DIR/tuned"

python3 -W error - "$SCRIPT_DIR/3-sigma_runner.sh" "$RULES_DIR" "$FP_FILE" "$OUTPUT" "$MAX_VALUES" \
    "${CANDIDATE_FIELDS[@]}" << 'PY'
import copy
import glob
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import uuid
from collections import Counter

import yaml

runner, rules_dir, fp_file, out_path = sys.argv[1:5]
MAX_VALUES = int(sys.argv[5])
NEVER_EXCLUDE = {"source_origin": {json.dumps("evidence_pack")}}
FIELDS = sys.argv[6:]
tuned_dir = os.path.join(rules_dir, "tuned")
pkg = os.environ["BASELINE_PKG"]
summary_path = next(p for p in (os.path.join(pkg, "baselines", "baseline_summary.json"),
                                os.path.join(pkg, "baseline_summary.json")) if os.path.isfile(p))
with open(summary_path, encoding="utf-8") as fh:
    summary = json.load(fh)
BASE = "%s,%s" % (summary["baseline_window"]["start"], summary["baseline_window"]["end"])
EVAL = "%s,%s" % (summary["evaluation_window"]["start"], summary["evaluation_window"]["end"])
with open(fp_file, encoding="utf-8") as fh:
    fp_doc = json.load(fh)
truth = set(json.loads(subprocess.run([runner, "--ground-truth"], check=True, capture_output=True,
                                      text=True).stdout)["refs"])


def run(path, window):
    out = subprocess.run([runner, path, "--window", window, "--preprocess", "--fields", ",".join(FIELDS)],
                         check=True, capture_output=True, text=True).stdout
    return json.loads(out)["matches"]


def v4_from(text):
    raw = bytearray(hashlib.sha256(text.encode()).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


def key(value):
    return json.dumps(value, sort_keys=True)


# stale variants are regenerated from scratch on every run
for old in glob.glob(os.path.join(tuned_dir, "*.yml")):
    os.unlink(old)

report = []
noisy = [r for r in fp_doc["rules"] if r["needs_tuning"]]
for entry in noisy:
    path = os.path.join(rules_dir, entry["rule_file"])
    print("tuning %s %s" % (entry["rule_number"], entry["rule_name"]))
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    allowed = [f for f in FIELDS if f in doc.get("tuning_fields", FIELDS)]
    fps = run(path, BASE)
    eval_matches = run(path, EVAL)
    tps = [m for m in eval_matches if m["event_ref"] in truth]
    protected = {f: {key(m.get(f)) for m in tps} for f in FIELDS}

    remaining, remaining_eval = list(fps), list(eval_matches)
    exclusions, picks = {}, []
    goal = min(fp_doc["tune_threshold"], len(fps) * 0.5)
    while len(remaining) > goal and sum(len(v) for v in exclusions.values()) < MAX_VALUES:
        counts = Counter()
        for m in remaining:
            for f in allowed:
                value = m.get(f)
                if value is not None and key(value) not in protected[f] and \
                        key(value) not in NEVER_EXCLUDE.get(f, ()):
                    counts[(f, key(value))] += 1
        chosen = None
        for (field, value_key), covered in sorted(counts.items(),
                                                  key=lambda kv: (-kv[1], FIELDS.index(kv[0][0]), kv[0][1])):
            survivors = [m for m in remaining + remaining_eval if key(m.get(field)) != value_key]
            if survivors:
                chosen = (field, value_key, covered)
                break
        if chosen is None:
            break
        field, value_key, covered = chosen
        value = json.loads(value_key)
        exclusions.setdefault(field, []).append(value)
        picks.append({"field": field, "value": value, "fp_removed": covered})
        remaining = [m for m in remaining if key(m.get(field)) != value_key]
        remaining_eval = [m for m in remaining_eval if key(m.get(field)) != value_key]

    tuned = copy.deepcopy(doc)
    detection = tuned["detection"]
    for field in sorted(exclusions, key=FIELDS.index):
        detection["filter_tuning_%s" % field] = {field: exclusions[field]}
    base, _, agg = str(detection["condition"]).partition("|")
    condition = "(%s) and not 1 of filter_tuning_*" % base.strip() if exclusions else base.strip()
    detection["condition"] = condition + (" | " + agg.strip() if agg.strip() else "")
    tuned["id"] = v4_from("%s:tuned:%s" % (doc["id"], key(exclusions)))
    tuned["title"] = doc["title"] + " (tuned)"
    tuned["related"] = [{"id": str(doc["id"]), "type": "derived"}]
    justification = "; ".join("%s=%r removes %d baseline FP" % (p["field"], p["value"], p["fp_removed"])
                              for p in picks) or "no excludable value found"
    tuned["description"] = (doc["description"].rstrip() + " Tuned by 11-tune_rules.sh: " + justification +
                            "; no excluded value occurs in an evaluation-window true positive.")
    tuned_path = os.path.join(tuned_dir, entry["rule_file"])
    with open(tuned_path, "w", encoding="utf-8") as out:
        yaml.safe_dump(tuned, out, sort_keys=False, allow_unicode=True, width=100)

    fp_after = len(run(tuned_path, BASE))
    tp_after = sum(1 for m in run(tuned_path, EVAL) if m["event_ref"] in truth)
    accepted = bool(exclusions) and fp_after < entry["fp_count"] * 0.5 and tp_after >= len(tps)
    if not accepted:
        os.unlink(tuned_path)
    report.append({
        "original_rule_id": entry["rule_id"],
        "tuned_rule_id": tuned["id"],
        "rule_number": entry["rule_number"],
        "rule_name": entry["rule_name"],
        "tuned_rule_file": "tuned/" + entry["rule_file"] if accepted else None,
        "fp_before": entry["fp_count"],
        "fp_before_recount": len(fps),
        "fp_after": fp_after,
        "tp_before": len(tps),
        "tp_after": tp_after,
        "exclusions_added": picks,
        "tuning_justification": "Excluded the values covering most baseline false positives: %s. Values seen in "
                                "the %d evaluation-window true positive(s) were protected." % (justification, len(tps)),
        "acceptance": "fp_after < 0.5 x fp_before and tp_after >= tp_before",
        "accepted": accepted,
    })
    print("  exclusions added : %d" % len(picks))
    print("  fp %d -> %d    tp %d -> %d    %s" % (entry["fp_count"], fp_after, len(tps), tp_after,
                                                  "ACCEPTED" if accepted else "REJECTED"))

doc = {"generated_by": "11-tune_rules.sh", "tune_threshold": fp_doc["tune_threshold"],
       "candidate_fields": FIELDS, "max_values": MAX_VALUES, "rules": report}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)
accepted = sum(1 for r in report if r["accepted"])
print("%d rules tuned  %d accepted  %d rejected" % (len(report), accepted, len(report) - accepted))
print("%s written" % os.path.basename(out_path))
PY
