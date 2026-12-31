#!/bin/bash
# 1-wazuh_workspace.sh - prepare the Wazuh export-mode workspace.
#
# Usage: ./1-wazuh_workspace.sh
# Reads  $WAZUH_EXPORTS/index_metadata.json, field_mapping.json, *_search_results.json
#        $ASSETS_DIR/dashboard_credentials.json (username only; the password is
#        never printed or copied)
#        $ASSETS_DIR/query_results/
# Writes workspace/workspace_init.json
#
# The "most commonly used" field mappings are ranked by how often the four
# dashboard traces use the Wazuh field (fields_examined, field_name_translation,
# kql_query), then by how many exported documents carry a value in it; ties
# keep the order of field_mapping.json. Mappings whose two names are equal
# (@timestamp) need no translation and are not listed.
# Export mode: no container and no browser are needed. The image reference in
# container_image.txt is recorded for the live-dashboard variant only.
set -euo pipefail
export LC_ALL=C

ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
WAZUH_EXPORTS="${WAZUH_EXPORTS:-$ASSETS_DIR/wazuh_exports}"
OUT=workspace/workspace_init.json

die() { echo "error: $*" >&2; exit 1; }
command -v python3 > /dev/null || die "python3 not on PATH"

REQUIRED_EXPORTS=(field_mapping.json index_metadata.json
    anchor_search_results.json scenario_a_search_results.json
    scenario_b_search_results.json scenario_c_search_results.json
    anchor_dashboard_trace.json scenario_a_dashboard_trace.json
    scenario_b_dashboard_trace.json scenario_c_dashboard_trace.json)
REQUIRED_QUERIES=(kql_anchor_query.json lucene_anchor_query.json
    kql_scenario_a.json kql_scenario_b.json kql_scenario_c.json)

missing=()
for f in "${REQUIRED_EXPORTS[@]}"; do
    [[ -s $WAZUH_EXPORTS/$f ]] || missing+=("wazuh_exports/$f")
done
for f in "${REQUIRED_QUERIES[@]}"; do
    [[ -s $ASSETS_DIR/query_results/$f ]] || missing+=("query_results/$f")
done
[[ -s $ASSETS_DIR/dashboard_credentials.json ]] || missing+=(dashboard_credentials.json)
[[ ${#missing[@]} -eq 0 ]] || die "missing export files: ${missing[*]}"

mkdir -p workspace
python3 -W error - "$ASSETS_DIR" "$WAZUH_EXPORTS" "$OUT" \
    "$(( ${#REQUIRED_EXPORTS[@]} + ${#REQUIRED_QUERIES[@]} ))" << 'PY'
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

assets, exports, out, verified = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def resolve(event, field):
    """Value of a Wazuh field in one exported hit: hit-level keys (_id,
    @timestamp), flat dotted keys (data.source_origin), then nested paths."""
    if field in event:
        return event[field]
    node = event.get("_source", {})
    if field in node:
        return node[field]
    for part in field.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


meta = load(os.path.join(exports, "index_metadata.json"))
mapping = load(os.path.join(exports, "field_mapping.json"))["mappings"]
creds = load(os.path.join(assets, "dashboard_credentials.json"))

SCENARIOS = ("anchor", "scenario_a", "scenario_b", "scenario_c")
events, traces = [], []
for name in SCENARIOS:
    events += load(os.path.join(exports, name + "_search_results.json"))["events"]
    traces.append(load(os.path.join(exports, name + "_dashboard_trace.json")))


def populated(value):
    return value not in (None, "", [], {})


def trace_uses(trace, field):
    kql = trace.get("kql_query", "")
    return (field in trace.get("fields_examined", [])) + \
        (field in trace.get("field_name_translation", {}).values()) + \
        (field + ":" in kql)


usage = []
for i, m in enumerate(mapping):
    if m["normalized"] == m["wazuh"]:
        continue
    uses = sum(trace_uses(t, m["wazuh"]) for t in traces)
    docs = sum(populated(resolve(e, m["wazuh"])) for e in events)
    usage.append((uses, docs, i, m))
top = sorted(usage, key=lambda t: (-t[0], -t[1], t[2]))[:10]

print("mode          : wazuh_export (no live dashboard required)")
print("index         : %s" % meta["source_index"])
print("documents     : {:,}".format(meta["total_documents"]))
print("time range    : %s to %s" % (meta["time_range"]["earliest"], meta["time_range"]["latest"]))
print("credentials   : %s (from dashboard_credentials.json)" % creds["username"])
print("field mapping : loaded (%d mappings; top 10 by use in the %d dashboard traces)"
      % (len(mapping), len(traces)))
print("  %-14s    %-20s %5s %5s" % ("normalized", "wazuh", "uses", "docs"))
for uses, docs, _, m in top:
    print("  %-14s -> %-20s %5d %5d" % (m["normalized"], m["wazuh"], uses, docs))
print("export files  : all present (%d files verified)" % verified)

doc = {
    "mode": "wazuh_export",
    "source_index": meta["source_index"],
    "total_documents": meta["total_documents"],
    "time_range": {"earliest": meta["time_range"]["earliest"],
                   "latest": meta["time_range"]["latest"]},
    "export_files_verified": True,
    "field_mapping_loaded": bool(mapping),
    "initialized_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(out) or ".", suffix=".tmp")
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out)
PY
echo "workspace_init.json written"
