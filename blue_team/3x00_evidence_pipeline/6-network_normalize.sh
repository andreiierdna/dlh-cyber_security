#!/bin/bash
# 6-network_normalize.sh - normalize firewall.csv, suricata_eve.json and
# pcap_summary.json into the unified schema (event_schema.json).
#
# Usage: ./6-network_normalize.sh [evidence_pack_dir] [work_dir]
#   evidence_pack_dir  default: $EVIDENCE_PACK, else $HOME/evidence_pack_primary
#   work_dir           holds event_schema.json and normalized_events.json;
#                      outputs are written there too (default: .)
# Environment:
#   SCHEMA_FILE            schema to conform to (default: <work_dir>/event_schema.json)
#   PCAP_UTC_OFFSET_HOURS  UTC offset of the naive pcap_summary timestamps
#                          (default -6, CST as documented in the pack README)
#
# Outputs:
#   network_events.json     network records only (NDJSON)
#   normalized_events.json  network records appended; network records from a
#                           previous run are replaced, so reruns are idempotent
#   quarantine.json         network records that fail the schema are appended
#                           the same way (endpoint quarantine entries are kept)
set -euo pipefail
export LC_ALL=C

PACK_DIR="${1:-${EVIDENCE_PACK:-$HOME/evidence_pack_primary}}"
WORK_DIR="${2:-.}"
SCHEMA_FILE="${SCHEMA_FILE:-$WORK_DIR/event_schema.json}"
PCAP_UTC_OFFSET_HOURS="${PCAP_UTC_OFFSET_HOURS:--6}"

die() { echo "error: $*" >&2; exit 1; }

command -v python3 > /dev/null || die "required tool not found: python3"
[[ -d $PACK_DIR/network ]] || die "network/ not found in evidence pack: $PACK_DIR"
[[ -f $SCHEMA_FILE ]] || die "schema not found: $SCHEMA_FILE"

python3 -W error - "$PACK_DIR" "$WORK_DIR" "$SCHEMA_FILE" "$PCAP_UTC_OFFSET_HOURS" << 'PY'
import csv
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone

pack, work_dir, schema_path = sys.argv[1:4]
PCAP_TZ = timezone(timedelta(hours=float(sys.argv[4])))
UTC = timezone.utc
NETWORK_TYPES = {"firewall", "suricata", "pcap"}

with open(schema_path, encoding="utf-8") as fh:
    FIELDS = json.load(fh)["fields"]

EPOCH = re.compile(r"\d{9,13}(?:\.\d+)?")
TZ_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")
ISO_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
US_FORMATS = ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S")
SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low"}
FIREWALL_OUTCOME = {"ALLOW": "success", "PASS": "success", "ACCEPT": "success",
                    "BLOCK": "failure", "DENY": "failure", "DROP": "failure",
                    "REJECT": "failure"}


class Quarantine(Exception):
    pass


def clean(value):
    if isinstance(value, str):
        value = value.strip()
        return None if value in ("", "-") else value
    return value


def to_int(value):
    value = clean(value)
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def to_float(value):
    value = clean(value)
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def lower(value):
    value = clean(value)
    return value.lower() if isinstance(value, str) else None


def total(*values):
    return None if any(v is None for v in values) else sum(values)


def to_utc(raw, naive_tz=UTC):
    """Epoch, ISO 8601 or US 12h/24h timestamp -> ISO 8601 UTC, else None."""
    raw = clean(raw)
    if raw is None:
        return None
    text = str(raw)
    try:
        if EPOCH.fullmatch(text):
            seconds = float(text)
            dt = datetime.fromtimestamp(seconds / 1000 if seconds > 1e12 else seconds, UTC)
        else:
            try:
                dt = datetime.fromisoformat(
                    TZ_NO_COLON.sub(r"\1:\2", text.replace("Z", "+00:00")))
            except ValueError:
                dt = None
                for fmt in US_FORMATS:
                    try:
                        dt = datetime.strptime(text, fmt)
                        break
                    except ValueError:
                        continue
                if dt is None:
                    return None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=naive_tz)
    except (ValueError, OverflowError, OSError):
        return None
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def base(source_type, rel, line_no, ts_raw, timestamp, raw_line):
    if timestamp is None:
        raise Quarantine("unparseable timestamp: %r" % ts_raw)
    key = "%s:%s" % (rel, line_no)
    return {
        "record_id": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32],
        "timestamp": timestamp,
        "timestamp_raw": str(ts_raw),
        "hostname": None,
        "source_type": source_type,
        "source_origin": "evidence_pack",
        "source_file": rel,
        "raw_message": raw_line,
        "tags": [],
    }


TYPE_CHECKS = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "float": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "timestamp": lambda v: isinstance(v, str) and ISO_UTC.fullmatch(v) is not None,
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
}


def conform(values):
    record = {}
    for field in FIELDS:
        name = field["name"]
        value = values.get(name)
        if value is None or value == "":
            if field["required"]:
                raise Quarantine("missing required field: " + name)
            value = None
        elif not TYPE_CHECKS[field["type"]](value):
            raise Quarantine("field %s is not of type %s" % (name, field["type"]))
        record[name] = value
    return record


# --- per-source parsers: yield (line_no, raw_line, values-or-Quarantine) ----
def firewall_records(rel):
    with open(os.path.join(pack, rel), encoding="utf-8-sig", errors="replace",
              newline="") as fh:
        lines = iter(enumerate(fh, 1))
        _, header_line = next(lines, (0, ""))
        header = [h.strip().lower() for h in next(csv.reader([header_line]), [])]
        for line_no, line in lines:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            try:
                row = dict(zip(header, next(csv.reader([line]))))
                action = clean(row.get("action"))
                verdict = action.upper() if action else None
                outcome = FIREWALL_OUTCOME.get(verdict)
                bytes_in, bytes_out = to_int(row.get("bytes_in")), to_int(row.get("bytes_out"))
                values = base("firewall", rel, line_no, row.get("timestamp"),
                              to_utc(row.get("timestamp")), line)
                mapped = {"timestamp", "src_ip", "src_port", "dst_ip", "dst_port",
                          "protocol", "action", "rule_id", "bytes_in", "bytes_out"}
                values.update({
                    "event_category": "network",
                    "event_action": "firewall_" + verdict.lower() if verdict else None,
                    "event_outcome": outcome,
                    "action": action,
                    "severity": "low" if outcome == "failure" else "info",
                    "src_ip": clean(row.get("src_ip")),
                    "src_port": to_int(row.get("src_port")),
                    "dst_ip": clean(row.get("dst_ip")),
                    "dst_port": to_int(row.get("dst_port")),
                    "protocol": lower(row.get("protocol")),
                    "bytes_in": bytes_in,
                    "bytes_out": bytes_out,
                    "bytes_total": total(bytes_in, bytes_out),
                    "rule_id": clean(row.get("rule_id")),
                    "source_fields": {k: v for k, v in row.items() if k not in mapped} or None,
                })
                yield line_no, line, values
            except Quarantine as exc:
                yield line_no, line, exc


def json_lines(rel):
    with open(os.path.join(pack, rel), "rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    raise ValueError("not a JSON object")
            except ValueError as exc:
                yield line_no, line, Quarantine("malformed JSON: %s" % exc)
                continue
            yield line_no, line, rec


def suricata_records(rel):
    for line_no, line, rec in json_lines(rel):
        if isinstance(rec, Quarantine):
            yield line_no, line, rec
            continue
        try:
            alert = rec.get("alert") if isinstance(rec.get("alert"), dict) else {}
            flow = rec.get("flow") if isinstance(rec.get("flow"), dict) else {}
            event_type = clean(rec.get("event_type"))
            is_alert = event_type == "alert" or bool(alert)
            to_server, to_client = to_int(flow.get("bytes_toserver")), to_int(flow.get("bytes_toclient"))
            signature_id = alert.get("signature_id")
            values = base("suricata", rel, line_no, rec.get("timestamp"),
                          to_utc(rec.get("timestamp")), line)
            mapped = {"timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto"}
            values.update({
                "event_category": "network_alert" if is_alert else "network",
                "event_action": "ids_alert" if is_alert else event_type,
                "action": clean(alert.get("action")),
                "severity": SURICATA_SEVERITY.get(to_int(alert.get("severity")),
                                                  "low" if is_alert else "info"),
                "src_ip": clean(rec.get("src_ip")),
                "src_port": to_int(rec.get("src_port")),
                "dst_ip": clean(rec.get("dest_ip")),
                "dst_port": to_int(rec.get("dest_port")),
                "protocol": lower(rec.get("proto")),
                "bytes_in": to_client,
                "bytes_out": to_server,
                "bytes_total": total(to_server, to_client),
                "rule_id": None if signature_id is None else str(signature_id),
                "signature": clean(alert.get("signature")),
                "source_fields": {k: v for k, v in rec.items() if k not in mapped} or None,
            })
            yield line_no, line, values
        except Quarantine as exc:
            yield line_no, line, exc


def pcap_records(rel):
    for line_no, line, rec in json_lines(rel):
        if isinstance(rec, Quarantine):
            yield line_no, line, rec
            continue
        try:
            values = base("pcap", rel, line_no, rec.get("start_time"),
                          to_utc(rec.get("start_time"), PCAP_TZ), line)
            mapped = {"start_time", "end_time", "src_ip", "src_port", "dst_ip",
                      "dst_port", "protocol", "bytes_total", "duration_seconds"}
            fields = {k: v for k, v in rec.items() if k not in mapped}
            fields["end_time"] = to_utc(rec.get("end_time"), PCAP_TZ)
            fields["end_time_raw"] = rec.get("end_time")
            values.update({
                "event_category": "network_flow",
                "event_action": "flow_summary",
                "severity": "info",
                "src_ip": clean(rec.get("src_ip")),
                "src_port": to_int(rec.get("src_port")),
                "dst_ip": clean(rec.get("dst_ip")),
                "dst_port": to_int(rec.get("dst_port")),
                "protocol": lower(rec.get("protocol")),
                "bytes_total": to_int(rec.get("bytes_total")),
                "duration_seconds": to_float(rec.get("duration_seconds")),
                "source_fields": fields,
            })
            yield line_no, line, values
        except Quarantine as exc:
            yield line_no, line, exc


def dump(record):
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


def atomic_writer(path):
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".",
                               dir=os.path.dirname(os.path.abspath(path)))
    os.fchmod(fd, 0o644)
    return tmp, os.fdopen(fd, "w", encoding="utf-8")


def rewrite_without_network(path, new_lines):
    """Copy path minus records of a network source_type, then append new_lines."""
    tmp, out = atomic_writer(path)
    try:
        with out:
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    for raw in fh:
                        if not raw.strip():
                            continue
                        try:
                            if json.loads(raw).get("source_type") in NETWORK_TYPES:
                                continue
                        except (ValueError, AttributeError):
                            pass
                        out.write(raw.decode("utf-8").rstrip("\n") + "\n")
            for line in new_lines:
                out.write(line + "\n")
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


SOURCES = (("firewall.csv", "firewall", firewall_records),
           ("suricata_eve.json", "suricata", suricata_records),
           ("pcap_summary.json", "pcap", pcap_records))
network_lines, quarantine_lines = [], []
for name, source_type, parser in SOURCES:
    rel = "network/" + name
    if not os.path.isfile(os.path.join(pack, rel)):
        print("warning: missing source file: " + rel, file=sys.stderr)
        continue
    normalized = quarantined = 0
    for line_no, line, values in parser(rel):
        try:
            if isinstance(values, Quarantine):
                raise values
            network_lines.append(dump(conform(values)))
            normalized += 1
        except Quarantine as exc:
            quarantined += 1
            quarantine_lines.append(dump({
                "source_type": source_type, "source_file": rel,
                "source_line": line_no, "raw_line": line,
                "quarantine_reason": str(exc)}))
    note = "  (%d quarantined)" % quarantined if quarantined else ""
    print("%-19s : %6d records normalized%s" % (name, normalized, note))

normalized_path = os.path.join(work_dir, "normalized_events.json")
if not os.path.isfile(normalized_path):
    print("warning: %s not found; it will contain network records only"
          % normalized_path, file=sys.stderr)
rewrite_without_network(normalized_path, network_lines)
rewrite_without_network(os.path.join(work_dir, "quarantine.json"), quarantine_lines)
print("appended to normalized_events.json")

tmp, out = atomic_writer(os.path.join(work_dir, "network_events.json"))
with out:
    for line in network_lines:
        out.write(line + "\n")
os.replace(tmp, os.path.join(work_dir, "network_events.json"))
print("network_events.json written")
PY
