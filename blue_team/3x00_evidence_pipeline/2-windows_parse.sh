#!/bin/bash
# 2-windows_parse.sh - merge the Windows NDJSON exports and the Module 2
# student telemetry into one intermediate NDJSON file.
#
# Usage: ./2-windows_parse.sh [evidence_pack_dir] [output_file]
#   evidence_pack_dir  default: $EVIDENCE_PACK, else $HOME/evidence_pack_primary
#   output_file        default: windows_events.json (current directory)
#
# Every output record carries timestamp_raw, hostname, event_id, channel,
# provider, raw_message, event_data and source_origin, plus source_file and
# source_line for traceability. Output order follows the input files, so
# reruns are byte-identical.
set -euo pipefail
export LC_ALL=C

PACK_DIR="${1:-${EVIDENCE_PACK:-$HOME/evidence_pack_primary}}"
OUTPUT="${2:-windows_events.json}"

die() { echo "error: $*" >&2; exit 1; }

command -v python3 > /dev/null || die "required tool not found: python3"
[[ -d $PACK_DIR/windows ]] || die "windows/ not found in evidence pack: $PACK_DIR"

TMP_OUTPUT=$(mktemp "$OUTPUT.XXXXXX")
trap 'rm -f "$TMP_OUTPUT"' EXIT

python3 -W error - "$PACK_DIR" "$TMP_OUTPUT" "$OUTPUT" << 'PY'
import json
import os
import sys

pack, tmp_path, out_name = sys.argv[1:4]

SOURCES = ("security.json", "sysmon.json", "powershell.json")
TELEMETRY = "student_telemetry/windows_events.json"
REQUIRED = ("timestamp_raw", "hostname", "event_id", "channel", "provider",
            "raw_message", "event_data", "source_origin")

# Student telemetry only carries a short source_type label, and some labels
# are wrong (7045 and 4104 are tagged "Sysmon"), so well-known event IDs win.
SECURITY = ("Security", "Microsoft-Windows-Security-Auditing")
SYSMON = ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon")
POWERSHELL = ("Microsoft-Windows-PowerShell/Operational",
              "Microsoft-Windows-PowerShell")
SYSTEM = ("System", "Service Control Manager")
CHANNEL_BY_EVENT_ID = {4104: POWERSHELL, 7045: SYSTEM}
CHANNEL_BY_LABEL = {"security": SECURITY, "sysmon": SYSMON,
                    "powershell": POWERSHELL, "system": SYSTEM}


def warn(message):
    print("warning: " + message, file=sys.stderr)


def read_ndjson(rel):
    path = os.path.join(pack, rel)
    if not os.path.isfile(path):
        warn("missing source file: " + rel)
        return
    malformed = 0
    with open(path, "rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            try:
                record = json.loads(raw)
            except ValueError:
                malformed += 1
                continue
            if not isinstance(record, dict):
                malformed += 1
                continue
            yield line_no, record
    if malformed:
        warn("%s: skipped %d malformed line(s)" % (rel, malformed))


def evidence_record(record, rel, line_no, stats):
    for key in REQUIRED:
        if key not in record:
            record[key] = {} if key == "event_data" else None
            stats["filled"] += 1
    if record["source_origin"] != "evidence_pack":
        stats["origin_fixed"] += 1
        record["source_origin"] = "evidence_pack"
    record["source_file"] = rel
    record["source_line"] = line_no
    return record


def telemetry_record(record, line_no):
    event_id = record.get("event_id")
    label = str(record.get("source_type") or "").lower()
    channel, provider = record.get("channel"), record.get("provider")
    if not channel:
        channel, provider = (CHANNEL_BY_EVENT_ID.get(event_id)
                             or CHANNEL_BY_LABEL.get(label)
                             or (None, provider))
    event_data = record.get("event_data")
    event_data = dict(event_data) if isinstance(event_data, dict) else {}
    out = {
        "timestamp_raw": record.get("timestamp_raw", record.get("timestamp")),
        "hostname": record.get("hostname"),
        "event_id": event_id,
        "channel": channel,
        "provider": provider,
        "raw_message": record.get("raw_message"),
        "event_data": event_data,
        "source_origin": record.get("source_origin") or "student_telemetry",
    }
    # Keep every telemetry-only key (source_type, event_category, user,
    # command_line, ...) inside event_data so nothing is lost.
    for key, value in record.items():
        if key not in out and key not in ("timestamp", "event_data"):
            event_data.setdefault(key, value)
    out["source_file"] = TELEMETRY
    out["source_line"] = line_no
    return out


def dump(record):
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


total = 0
stats = {"filled": 0, "origin_fixed": 0}
with open(tmp_path, "w", encoding="utf-8") as out:
    for name in SOURCES:
        rel = "windows/" + name
        count = 0
        for line_no, record in read_ndjson(rel):
            out.write(dump(evidence_record(record, rel, line_no, stats)) + "\n")
            count += 1
        print("reading %-18s ... %5d records" % (name, count))
        total += count

    count = 0
    for line_no, record in read_ndjson(TELEMETRY):
        out.write(dump(telemetry_record(record, line_no)) + "\n")
        count += 1
    print("appending student telemetry ... %d records" % count)
    total += count

if stats["filled"]:
    warn("%d missing required key(s) filled with null" % stats["filled"])
if stats["origin_fixed"]:
    warn("%d evidence record(s) had source_origin reset to evidence_pack"
         % stats["origin_fixed"])
print("%s: %d records" % (out_name, total))
PY

chmod 644 "$TMP_OUTPUT"
mv -f -- "$TMP_OUTPUT" "$OUTPUT"
trap - EXIT
