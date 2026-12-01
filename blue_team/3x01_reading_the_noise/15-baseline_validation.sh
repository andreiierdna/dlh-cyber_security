#!/bin/bash
# 15-baseline_validation.sh - backtest the baseline: replay the anomaly
# scripts over the baseline window itself (expect ~0) and over the evaluation
# window, and compare.
#
# Reads  $BASELINE_PKG/baseline_summary.json (+ what tasks 10-12 read)
# Writes $BASELINE_PKG/self_check_{auth,process,network}.json
#        $BASELINE_PKG/live_check_{auth,process,network}.json
#        $BASELINE_PKG/baseline_validation.json
# Environment:
#   SELF_CHECK_MAX  acceptable self-check anomalies (default:
#                   thresholds.self_check_max_anomalies, 5); pass needs fewer
#   MIN_SNR         minimum live/self ratio (default: thresholds.min_signal_to_noise, 3.0)
# Exit status: 0 on pass, 1 on fail.
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUMMARY="$BASELINE_PKG/baseline_summary.json"
declare -A SCRIPTS=([auth]=10-anomalies_auth.sh [process]=11-anomalies_process.sh [network]=12-anomalies_network.sh)

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
command -v jq > /dev/null || { echo "error: jq not found" >&2; exit 1; }
[[ -f $SUMMARY ]] || { echo "error: missing $SUMMARY (run 9-baseline_summary.sh first)" >&2; exit 1; }

B_START=$(jq -r '.baseline_window.start' "$SUMMARY")
B_END=$(jq -r '.baseline_window.end' "$SUMMARY")
for kind in auth process network; do
    script="$SCRIPT_DIR/${SCRIPTS[$kind]}"
    [[ -x $script ]] || { echo "error: $script not found or not executable" >&2; exit 1; }
    EVAL_START="$B_START" EVAL_END="$B_END" "$script" "$BASELINE_PKG/self_check_$kind.json" > /dev/null
    env -u EVAL_START -u EVAL_END "$script" "$BASELINE_PKG/live_check_$kind.json" > /dev/null
done

python3 -W error - "$BASELINE_PKG" << 'PY'
import json
import os
import sys
import tempfile

pkg = sys.argv[1]
KINDS = ("auth", "process", "network")


def load(name):
    with open(os.path.join(pkg, name), encoding="utf-8") as fh:
        return json.load(fh)


th = {k: v["value"] for k, v in load("baseline_summary.json")["thresholds"].items()}
max_self = int(os.environ.get("SELF_CHECK_MAX") or th["self_check_max_anomalies"])
min_snr = float(os.environ.get("MIN_SNR") or th["min_signal_to_noise"])
runs = {}
for run in ("self_check", "live_check"):
    docs = {k: load("%s_%s.json" % (run, k)) for k in KINDS}
    runs[run] = {
        "window": docs["auth"]["evaluation_window"],
        "total": sum(d["total"] for d in docs.values()),
        "per_type": {k: d["counts"] for k, d in docs.items()},
        "files": ["%s_%s.json" % (run, k) for k in KINDS],
    }
self_total, live_total = runs["self_check"]["total"], runs["live_check"]["total"]
snr = round(live_total / max(self_total, 1), 3)
passed = self_total < max_self and snr >= min_snr
doc = {
    "generated_by": "15-baseline_validation.sh",
    "self_check_total": self_total,
    "live_check_total": live_total,
    "signal_to_noise_ratio": snr,
    "criteria": {"self_check_total_below": max_self, "min_signal_to_noise_ratio": min_snr},
    "self_check": runs["self_check"],
    "live_check": runs["live_check"],
    "verdict": "pass" if passed else "fail",
}
fd, tmp = tempfile.mkstemp(prefix="baseline_validation.json.", dir=os.path.abspath(pkg))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, os.path.join(pkg, "baseline_validation.json"))

print("self-check anomalies (baseline window): %d" % self_total)
print("live-check anomalies (evaluation win ): %d" % live_total)
print("signal-to-noise ratio                : %s" % snr)
print("verdict                              : %s" % doc["verdict"])
print("baseline_validation.json written")
sys.exit(0 if passed else 1)
PY
