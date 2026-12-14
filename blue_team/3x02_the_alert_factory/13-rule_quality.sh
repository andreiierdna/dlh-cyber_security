#!/bin/bash
# 13-rule_quality.sh - precision, recall and F1 of every rule against the
# 3x01 labeled ground truth.
#
# Reads  rules/sigma/*.yml, rules/sigma/tuned/*.yml, fp_baseline.json,
#        tuning_report.json (current directory)
#        ground truth from 3-sigma_runner.sh --ground-truth, built from
#        $BASELINE_PKG/anomalies/ranked_anomalies.json and
#        $BASELINE_PKG/taxonomy/labeled_events.json
# Writes rule_quality.json (current directory)
#
# Per rule, evaluation-window run with --preprocess:
#   tp_count  matches in the ground truth
#   fp_count  evaluation matches outside the ground truth + baseline-window
#             matches (fp_baseline.json; fp_after from tuning_report.json for
#             tuned variants)
#   fn_count  ground truth events of the rule's category not matched
#   category  network (network_connection/firewall logsource), auth (security
#             or auth service, correlation stream), file (file_access),
#             process otherwise; matches the 3x01 anomaly source categories
#   precision = tp/(tp+fp), recall = tp/(tp+fn), f1 = harmonic mean; a ratio
#   with a zero denominator is 0. f1 < 0.3 [WEAK], f1 >= 0.7 [STRONG].
set -euo pipefail
export LC_ALL=C

export HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
export BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
export ASSETS_DIR="${ASSETS_DIR:-$HOME/3x02_assets}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_DIR="${RULES_DIR:-rules/sigma}"
OUTPUT="${1:-rule_quality.json}"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in fp_baseline.json tuning_report.json; do
    [[ -f $f ]] || { echo "error: $f not found (run tasks 10 and 11 first)" >&2; exit 1; }
done

python3 -W error - "$SCRIPT_DIR/3-sigma_runner.sh" "$RULES_DIR" "$OUTPUT" << 'PY'
import glob
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter

import yaml

runner, rules_dir, out_path = sys.argv[1:4]
WEAK, STRONG = 0.3, 0.7
pkg = os.environ["BASELINE_PKG"]
summary_path = next(p for p in (os.path.join(pkg, "baselines", "baseline_summary.json"),
                                os.path.join(pkg, "baseline_summary.json")) if os.path.isfile(p))
with open(summary_path, encoding="utf-8") as fh:
    window = json.load(fh)["evaluation_window"]
EVAL = "%s,%s" % (window["start"], window["end"])
with open("fp_baseline.json", encoding="utf-8") as fh:
    baseline_fp = {r["rule_file"]: r["fp_count"] for r in json.load(fh)["rules"]}
with open("tuning_report.json", encoding="utf-8") as fh:
    tuned_fp = {r["tuned_rule_file"]: r["fp_after"] for r in json.load(fh)["rules"] if r["accepted"]}
truth = json.loads(subprocess.run([runner, "--ground-truth"], check=True, capture_output=True,
                                  text=True).stdout)
refs = truth["refs"]
per_category = Counter(refs.values())


def category(doc):
    ls = {k: str(v).lower() for k, v in doc["logsource"].items()}
    if ls.get("category") in ("network_connection", "firewall"):
        return "network"
    if ls.get("category") == "file_access":
        return "file"
    if ls.get("service") in ("security", "auth", "correlation_primitives"):
        return "auth"
    return "process"


def ratio(a, b):
    return round(a / b, 4) if b else 0.0


paths = sorted(glob.glob(os.path.join(rules_dir, "*.yml")) + glob.glob(os.path.join(rules_dir, "tuned", "*.yml")))
print("evaluating %d rules against labeled ground truth" % len(paths))
entries = []
for path in paths:
    rel = os.path.relpath(path, rules_dir)
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    result = json.loads(subprocess.run([runner, path, "--window", EVAL, "--preprocess"], check=True,
                                       capture_output=True, text=True).stdout)
    matched = {m["event_ref"] for m in result["matches"]}
    cat = category(doc)
    tp = len(matched & set(refs))
    eval_fp = len(matched) - tp
    base_fp = tuned_fp.get(rel) if rel.startswith("tuned/") else baseline_fp.get(rel)
    if base_fp is None:
        sys.exit("error: no baseline fp measurement for %s" % rel)
    fp = eval_fp + base_fp
    tp_in_category = len({r for r in matched if refs.get(r) == cat})
    fn = per_category.get(cat, 0) - tp_in_category
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0
    name = os.path.basename(path)[:-4]
    entries.append({
        "rule_id": str(doc["id"]), "rule_file": rel, "rule_number": name[:3], "rule_name": name[4:],
        "rule_title": doc["title"], "level": doc["level"], "tuned": rel.startswith("tuned/"),
        "category": cat, "eval_matches": len(matched), "tp_count": tp, "fp_count": fp,
        "fp_eval": eval_fp, "fp_baseline": base_fp, "fn_count": fn,
        "ground_truth_in_category": per_category.get(cat, 0),
        "precision": precision, "recall": recall, "f1": f1,
        "grade": "STRONG" if f1 >= STRONG else "WEAK" if f1 < WEAK else "FAIR",
    })

doc = {
    "generated_by": "13-rule_quality.sh",
    "evaluation_window": window,
    "ground_truth": {"total": truth["total"], "per_category": truth["per_category"], "method": truth["method"]},
    "thresholds": {"weak_below": WEAK, "strong_at_or_above": STRONG},
    "rules": entries,
}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)


def line(e):
    label = e["rule_name"] + (" (tuned)" if e["tuned"] else "")
    mark = {"STRONG": "  [STRONG]", "WEAK": "  [WEAK]"}.get(e["grade"], "")
    return "  %s %-28s f1=%.2f  p=%.2f r=%.2f%s" % (e["rule_number"], label[:28], e["f1"], e["precision"],
                                                    e["recall"], mark)


ranked = sorted(entries, key=lambda e: (-e["f1"], -e["precision"], e["rule_file"]))
print("strongest")
for e in ranked[:5]:
    print(line(e))
print("weakest")
for e in sorted(entries, key=lambda e: (e["f1"], e["precision"], e["rule_file"]))[:5]:
    print(line(e))
print("%s written" % os.path.basename(out_path))
PY
