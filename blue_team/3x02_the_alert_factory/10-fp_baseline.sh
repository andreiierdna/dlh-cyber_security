#!/bin/bash
# 10-fp_baseline.sh - false positive count of every rule on the clean
# baseline window.
#
# Reads  rules/sigma/NNN_*.yml (current directory)
#        $BASELINE_PKG/baselines/baseline_summary.json (baseline window)
# Runs   3-sigma_runner.sh RULE --window START,END --preprocess --count-only
# Writes fp_baseline.json (current directory)
#
# Every match in the baseline window is a false positive: 3x01 confirmed the
# window contains only authorized activity. fp_rate_per_day = fp_count /
# baseline days. Rules with fp_count > TUNE_THRESHOLD are marked [TUNE].
set -euo pipefail
export LC_ALL=C

export HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
export BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
export ASSETS_DIR="${ASSETS_DIR:-$HOME/3x02_assets}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_DIR="${RULES_DIR:-rules/sigma}"
OUTPUT="${1:-fp_baseline.json}"
TUNE_THRESHOLD=10

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
[[ -d $RULES_DIR ]] || { echo "error: rules directory not found: $RULES_DIR" >&2; exit 1; }

python3 -W error - "$SCRIPT_DIR/3-sigma_runner.sh" "$RULES_DIR" "$OUTPUT" "$TUNE_THRESHOLD" << 'PY'
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta

import yaml

runner, rules_dir, out_path, tune = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
pkg = os.environ["BASELINE_PKG"]
summary_path = next(p for p in (os.path.join(pkg, "baselines", "baseline_summary.json"),
                                os.path.join(pkg, "baseline_summary.json")) if os.path.isfile(p))
with open(summary_path, encoding="utf-8") as fh:
    window = json.load(fh)["baseline_window"]
days = window["duration_days"]
last_day = (datetime.strptime(window["end"][:10], "%Y-%m-%d") - timedelta(days=1)).strftime("%Y-%m-%d")

rules = sorted(p for p in glob.glob(os.path.join(rules_dir, "*.yml")) if re.match(r"\d{3}_", os.path.basename(p)))
print("evaluating %d rules against baseline window %s -> %s" % (len(rules), window["start"][:10], last_day))
entries = []
for path in rules:
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    out = subprocess.run([runner, path, "--window", "%s,%s" % (window["start"], window["end"]), "--preprocess",
                          "--count-only"], check=True, capture_output=True, text=True).stdout
    fp = int(out.strip())
    name = os.path.basename(path)[:-4]
    entries.append({
        "rule_id": str(doc["id"]), "rule_number": name[:3], "rule_name": name[4:], "rule_file": os.path.basename(path),
        "rule_title": doc["title"], "level": doc["level"], "fp_count": fp,
        "baseline_window_start": window["start"], "baseline_window_end": window["end"],
        "fp_rate_per_day": round(fp / days, 3), "needs_tuning": fp > tune,
    })

doc = {"generated_by": "10-fp_baseline.sh", "tune_threshold": tune, "baseline_days": days, "rules": entries}
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

for e in sorted(entries, key=lambda e: (-e["fp_count"], e["rule_number"])):
    print("  %s %-30s fp=%5d%s" % (e["rule_number"], e["rule_name"][:30], e["fp_count"],
                                   "   [TUNE]" if e["needs_tuning"] else ""))
print("%s written" % os.path.basename(out_path))
PY
