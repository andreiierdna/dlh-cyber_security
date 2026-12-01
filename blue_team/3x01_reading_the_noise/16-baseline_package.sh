#!/bin/bash
# 16-baseline_package.sh - assemble the self-contained baseline_package/.
#
# Copies the outputs of tasks 0-15 (written flat into $BASELINE_PKG) and the
# toolkit scripts (from this script's directory) into the package layout,
# writes MANIFEST.json (path, size, sha256 per file) and runs a sanity check:
# every file present and non-empty, hashes match the manifest, JSON documents
# parse, labeled_events.json is NDJSON, toolkit scripts are executable and
# pass bash -n. labeled_events.json is hard-linked when possible (it is the
# largest file; a hard link is an identical copy that costs no extra space).
#
# Layout (the contract consumed by 3x02, 3x03 and the capstone):
#   baselines/ anomalies/ taxonomy/ reports/ toolkit/ MANIFEST.json
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BASELINES=(baseline_auth.json baseline_process.json baseline_network.json baseline_file.json
    temporal_profile.json baseline_summary.json)
ANOMALIES=(anomalies_auth.json anomalies_process.json anomalies_network.json
    correlated_anomalies.json ranked_anomalies.json)
TAXONOMY=(event_taxonomy.json labeled_events.json)
REPORTS=(format_analysis.json field_index.json baseline_validation.json)
TOOLKIT=(2-query_toolkit.sh 4-baseline_auth.sh 5-baseline_process.sh 6-baseline_network.sh
    7-baseline_file.sh 8-temporal_profile.sh 9-baseline_summary.sh 10-anomalies_auth.sh
    11-anomalies_process.sh 12-anomalies_network.sh 13-correlate_anomalies.sh
    14-rank_anomalies.sh 15-baseline_validation.sh)

die() { echo "error: $*" >&2; exit 1; }
command -v python3 > /dev/null || die "python3 not found"
mkdir -p "$BASELINE_PKG"

# copy_group <dir> <source_dir> <files...>
copy_group() {
    local dir=$1 src_dir=$2 file src dst count=0
    shift 2
    mkdir -p "$BASELINE_PKG/$dir"
    for file in "$@"; do
        src="$src_dir/$file"
        dst="$BASELINE_PKG/$dir/$file"
        [[ -f $src ]] || die "missing $src (run the task that produces it first)"
        if [[ ! $src -ef $dst ]]; then
            if [[ $file == labeled_events.json ]]; then
                ln -f "$src" "$dst" 2> /dev/null || cp -f "$src" "$dst"
            else
                cp -f "$src" "$dst"
            fi
        fi
        count=$((count + 1))
    done
    printf 'copying %-11s ... %d files\n' "$dir" "$count"
}

copy_group baselines "$BASELINE_PKG" "${BASELINES[@]}"
copy_group anomalies "$BASELINE_PKG" "${ANOMALIES[@]}"
copy_group taxonomy "$BASELINE_PKG" "${TAXONOMY[@]}"
copy_group reports "$BASELINE_PKG" "${REPORTS[@]}"
copy_group toolkit "$SCRIPT_DIR" "${TOOLKIT[@]}"
chmod 755 "$BASELINE_PKG"/toolkit/*.sh

layout() {
    local f
    for f in "${BASELINES[@]}"; do echo "baselines/$f"; done
    for f in "${ANOMALIES[@]}"; do echo "anomalies/$f"; done
    for f in "${TAXONOMY[@]}"; do echo "taxonomy/$f"; done
    for f in "${REPORTS[@]}"; do echo "reports/$f"; done
    for f in "${TOOLKIT[@]}"; do echo "toolkit/$f"; done
}

mapfile -t PACKAGE_FILES < <(layout)
python3 -W error - "$BASELINE_PKG" "${PACKAGE_FILES[@]}" << 'PY'
import hashlib
import json
import os
import subprocess
import sys
import tempfile

pkg = sys.argv[1]
paths = sys.argv[2:]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


entries = []
for rel in paths:
    full = os.path.join(pkg, rel)
    entries.append({"path": rel, "size": os.path.getsize(full), "sha256": sha256(full)})
manifest = {"package": "baseline_package", "layout_version": "1.0", "entries": len(entries), "files": entries}
fd, tmp = tempfile.mkstemp(prefix="MANIFEST.json.", dir=os.path.abspath(pkg))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(manifest, out, indent=2)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, os.path.join(pkg, "MANIFEST.json"))
print("MANIFEST.json       : %d entries" % len(entries))

problems = []
with open(os.path.join(pkg, "MANIFEST.json"), encoding="utf-8") as fh:
    listed = json.load(fh)["files"]
for entry in listed:
    full = os.path.join(pkg, entry["path"])
    if not os.path.isfile(full) or os.path.getsize(full) == 0:
        problems.append("missing or empty: " + entry["path"])
        continue
    if sha256(full) != entry["sha256"]:
        problems.append("hash mismatch: " + entry["path"])
    if entry["path"].endswith("labeled_events.json"):
        with open(full, "rb") as fh:
            for count, line in enumerate(fh):
                if count >= 1000:
                    break
                try:
                    json.loads(line)
                except ValueError:
                    problems.append("invalid NDJSON line %d in %s" % (count + 1, entry["path"]))
                    break
    elif entry["path"].endswith(".json"):
        try:
            with open(full, encoding="utf-8") as fh:
                json.load(fh)
        except ValueError as exc:
            problems.append("invalid JSON %s: %s" % (entry["path"], exc))
    elif entry["path"].endswith(".sh"):
        if not os.access(full, os.X_OK):
            problems.append("not executable: " + entry["path"])
        if subprocess.run(["bash", "-n", full], capture_output=True).returncode != 0:
            problems.append("bash syntax error: " + entry["path"])
with open(os.path.join(pkg, "baselines", "baseline_summary.json"), encoding="utf-8") as fh:
    summary = json.load(fh)
for section in ("auth", "process", "network", "file", "temporal", "thresholds"):
    if section not in summary:
        problems.append("baseline_summary.json lacks section " + section)

if problems:
    print("sanity check        : FAILED")
    for problem in problems:
        print("  - " + problem)
    sys.exit(1)
print("sanity check        : ok")
PY
echo "baseline_package/ ready"
