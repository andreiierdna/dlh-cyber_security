#!/bin/bash
# 8-data_quality.sh - detect and repair data quality defects in the normalized
# dataset and log every correction.
#
# Usage: ./8-data_quality.sh [work_dir]
#   work_dir  holds normalized_events.json, quarantine.json and
#             event_schema.json; outputs are written there too (default: .)
# Environment:
#   EVIDENCE_PACK        pack whose README.txt "Window :" line defines the
#                        expected date range (default: $HOME/evidence_pack_primary)
#   EXPECTED_START/END   override the expected range (ISO 8601 UTC)
#   TZ_TOLERANCE_HOURS   allowed distance outside the range (default 12)
#
# Defects handled:
#   malformed timestamps  records whose timestamp is not ISO 8601, plus the
#                         records 5-normalize.sh quarantined for an unparseable
#                         timestamp_raw. Repair keeps the day/time found in the
#                         raw value, takes month/year from the neighbouring
#                         lines of the same file, and accepts the result only
#                         if it falls between those neighbours. Repaired
#                         records are re-normalized with 5-normalize.sh;
#                         failures go to the unrepairable log section.
#   encoding errors       latin-1 lines (re-decoded at parse time) and UTF-8
#                         mojibake; U+FFFD with no recoverable bytes is logged
#   hostname case         lowercase, and separator variants (db_patient_02,
#                         IDS01) mapped to the dominant spelling of that host
#   suspected wrong tz    valid timestamps outside the expected range by more
#                         than the tolerance are tagged, not changed
#   duplicates            identical timestamp, hostname, source_type and
#                         raw_message after cleaning: first occurrence kept
set -euo pipefail
export LC_ALL=C

WORK_DIR="${1:-.}"
PACK_DIR="${EVIDENCE_PACK:-$HOME/evidence_pack_primary}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "error: $*" >&2; exit 1; }

command -v python3 > /dev/null || die "required tool not found: python3"
[[ -f $WORK_DIR/normalized_events.json ]] || die "not found: $WORK_DIR/normalized_events.json"
[[ -x $SCRIPT_DIR/5-normalize.sh ]] || die "5-normalize.sh not found next to this script"

python3 -W error - "$WORK_DIR" "$PACK_DIR" "$SCRIPT_DIR/5-normalize.sh" << 'PY'
import bisect
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

work_dir, pack_dir, normalize_script = sys.argv[1:4]
UTC = timezone.utc
NORMALIZED = os.path.join(work_dir, "normalized_events.json")
QUARANTINE = os.path.join(work_dir, "quarantine.json")
SCHEMA = os.path.join(work_dir, "event_schema.json")
TOLERANCE = timedelta(hours=float(os.environ.get("TZ_TOLERANCE_HOURS", "12")))

ISO_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
TRAILING_DAY_TIME = re.compile(r"(?:^|\s)(\d{1,2}) (\d{2}):(\d{2}):(\d{2})$")
MOJIBAKE = re.compile("[\u00c2-\u00f4][\u0080-\u00bf]")
WINDOW_LINE = re.compile(r"Window\s*:\s*(\S+)\s+to\s+(\S+)")
FALLBACK_FORMATS = ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S",
                    "%Y-%m-%dT%H:%M:%S", "%d/%m/%Y %H:%M:%S", "%b %d %Y %H:%M:%S")


def parse_iso(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def iso(dt):
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def record_id(source_file, source_line):
    key = "%s:%s" % (source_file, source_line)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def dump(record):
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


def read_ndjson(path):
    if not os.path.isfile(path):
        return
    with open(path, "rb") as fh:
        for raw in fh:
            if raw.strip():
                yield json.loads(raw)


def host_key(hostname):
    return re.sub(r"[^a-z0-9]", "", hostname.lower())


# --- pass 1: neighbour index, hostname spellings, timestamp distribution ----
candidates = [q for q in read_ndjson(QUARANTINE)
              if str(q.get("quarantine_reason", "")).startswith("unparseable timestamp")
              and q.get("source_file") and q.get("source_line")]
# Normalized records do not carry their source line, but record_id is
# sha256("<file>:<line>")[:32], so the records up to 50 lines around each
# quarantined line can be found by id.
NEIGHBOUR_SPAN = 50
wanted = {}
for q in candidates:
    for delta in range(1, NEIGHBOUR_SPAN + 1):
        for line in (q["source_line"] - delta, q["source_line"] + delta):
            if line > 0:
                wanted[record_id(q["source_file"], line)] = (q["source_file"], line)
neighbours = defaultdict(dict)          # source_file -> {line: datetime}
spellings = defaultdict(Counter)        # host_key -> Counter(lowercase spelling)
timestamps = []
for rec in read_ndjson(NORMALIZED):
    ts = parse_iso(rec.get("timestamp"))
    if ts is not None:
        timestamps.append(ts)
        hit = wanted.get(rec.get("record_id"))
        if hit:
            neighbours[hit[0]][hit[1]] = ts
    host = rec.get("hostname")
    if isinstance(host, str) and host:
        spellings[host_key(host)][host.lower()] += 1
wanted = None

canonical_host = {}
for key, counter in spellings.items():
    best = sorted(counter.items(), key=lambda kv: (-kv[1], "-" not in kv[0], kv[0]))[0][0]
    canonical_host[key] = best

# --- expected window ---------------------------------------------------------
window_source = None
start = parse_iso(os.environ["EXPECTED_START"]) if os.environ.get("EXPECTED_START") else None
end = parse_iso(os.environ["EXPECTED_END"]) if os.environ.get("EXPECTED_END") else None
if start and end:
    window_source = "EXPECTED_START/EXPECTED_END"
else:
    readme = os.path.join(pack_dir, "README.txt")
    if os.path.isfile(readme):
        with open(readme, encoding="utf-8", errors="replace") as fh:
            match = WINDOW_LINE.search(fh.read())
        if match:
            start, end = parse_iso(match.group(1)), parse_iso(match.group(2))
            window_source = readme.replace(os.path.expanduser("~"), "~", 1) + " Window line"
    if not (start and end) and timestamps:
        timestamps.sort()
        start = timestamps[len(timestamps) // 1000]
        end = timestamps[-1 - len(timestamps) // 1000]
        window_source = "data (0.1th-99.9th percentile of timestamps)"
        print("warning: no pack README window; expected range derived from data",
              file=sys.stderr)
timestamps = None

# --- malformed timestamp repair ---------------------------------------------
corrections, unrepairable = [], []
counts = Counter()


def neighbour_bounds(source_file, line):
    index = neighbours.get(source_file, {})
    lines = sorted(index)
    pos = bisect.bisect_left(lines, line)
    prev_ts = index[lines[pos - 1]] if pos > 0 else None
    next_ts = index[lines[pos]] if pos < len(lines) else None
    return prev_ts, next_ts


def repair_candidates(raw, prev_ts, next_ts):
    """Yield (datetime, method) guesses for a malformed timestamp string."""
    raw = str(raw or "").strip()
    for fmt in FALLBACK_FORMATS:
        try:
            dt = datetime.strptime(raw, fmt)
        except ValueError:
            continue
        yield (dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC),
               "fallback format %s" % fmt)
    match = TRAILING_DAY_TIME.search(raw)
    if match:
        day, hour, minute, second = (int(g) for g in match.groups())
        for ref in (prev_ts, next_ts):
            if ref is None:
                continue
            try:
                dt = datetime(ref.year, ref.month, day, hour, minute, second, tzinfo=UTC)
            except ValueError:
                continue
            yield dt, "day/time '%s' kept, month/year from adjacent records" % match.group(0).strip()


def within(dt, prev_ts, next_ts):
    if prev_ts is None and next_ts is None:
        return False
    if prev_ts is not None and dt < prev_ts:
        return False
    if next_ts is not None and dt > next_ts:
        return False
    return True


repaired_meta = {}                       # record_id -> (original raw, reason)
repaired_intermediates = defaultdict(list)
for q in candidates:
    counts["ts_detected"] += 1
    rid = record_id(q["source_file"], q["source_line"])
    raw_ts = q.get("timestamp_raw")
    prev_ts, next_ts = neighbour_bounds(q["source_file"], q["source_line"])
    chosen = None
    for dt, method in repair_candidates(raw_ts, prev_ts, next_ts):
        if within(dt, prev_ts, next_ts):
            chosen = (dt, method)
            break
    if chosen is None:
        counts["ts_dropped"] += 1
        unrepairable.append({
            "defect_type": "malformed_timestamp", "original_value": raw_ts,
            "corrected_value": None, "record_id": rid,
            "reason": "no fallback format produced a time between the adjacent records (%s .. %s)"
                      % (iso(prev_ts) if prev_ts else "none", iso(next_ts) if next_ts else "none"),
            "source_file": q["source_file"], "source_line": q["source_line"],
            "raw_message": q.get("raw_message")})
        continue
    dt, method = chosen
    intermediate = {k: v for k, v in q.items() if k not in ("source_type", "quarantine_reason")}
    intermediate["timestamp_raw"] = iso(dt)
    intermediate["year_hint"] = None
    target = "windows_events.json" if q.get("source_type") == "windows_json" else "linux_events.json"
    repaired_intermediates[target].append(intermediate)
    repaired_meta[rid] = (raw_ts, "%s; verified between adjacent records %s and %s of %s"
                          % (method, iso(prev_ts) if prev_ts else "start",
                             iso(next_ts) if next_ts else "end", q["source_file"]))

repaired_records = []
if repaired_intermediates:
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("windows_events.json", "linux_events.json"):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as out:
                for rec in repaired_intermediates.get(name, []):
                    out.write(dump(rec) + "\n")
        subprocess.run([normalize_script, tmp], check=True, stdout=subprocess.DEVNULL,
                       env=dict(os.environ, SCHEMA_FILE=os.path.abspath(SCHEMA)))
        for rec in read_ndjson(os.path.join(tmp, "normalized_events.json")):
            original, reason = repaired_meta[rec["record_id"]]
            rec["timestamp_raw"] = original
            rec["tags"] = sorted(set(rec["tags"]) | {"timestamp_repaired"})
            corrections.append({
                "defect_type": "malformed_timestamp", "original_value": original,
                "corrected_value": rec["timestamp"], "record_id": rec["record_id"],
                "reason": reason})
            counts["ts_repaired"] += 1
            repaired_records.append(rec)
        for q in read_ndjson(os.path.join(tmp, "quarantine.json")):
            rid = record_id(q.get("source_file"), q.get("source_line"))
            counts["ts_dropped"] += 1
            unrepairable.append({
                "defect_type": "malformed_timestamp",
                "original_value": repaired_meta.get(rid, (None,))[0],
                "corrected_value": None, "record_id": rid,
                "reason": "re-normalization failed: " + q.get("quarantine_reason", ""),
                "source_file": q.get("source_file"), "source_line": q.get("source_line"),
                "raw_message": q.get("raw_message")})


# --- per-record cleaning -----------------------------------------------------
def fix_text(value):
    """Return (fixed, defect) for one string; defect is None if clean."""
    if not isinstance(value, str):
        return value, None
    if MOJIBAKE.search(value):
        try:
            fixed = value.encode("latin-1").decode("utf-8")
            return unicodedata.normalize("NFC", fixed), "mojibake re-decoded from latin-1 as UTF-8"
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    if "\ufffd" in value:
        return value, "unrecoverable"
    return value, None


def clean_record(rec):
    """Apply in-place fixes; return False if the record must be dropped."""
    rid = rec["record_id"]
    tags = set(rec.get("tags") or [])

    if not (isinstance(rec.get("timestamp"), str) and ISO_UTC.fullmatch(rec["timestamp"])):
        counts["ts_detected"] += 1
        original = rec.get("timestamp")
        dt = parse_iso(original) or parse_iso(rec.get("timestamp_raw"))
        if dt is None:
            counts["ts_dropped"] += 1
            unrepairable.append({
                "defect_type": "malformed_timestamp", "original_value": original,
                "corrected_value": None, "record_id": rid,
                "reason": "timestamp and timestamp_raw do not parse as ISO 8601",
                "source_file": rec.get("source_file"), "source_line": None,
                "raw_message": rec.get("raw_message")})
            return False
        rec["timestamp"] = iso(dt)
        tags.add("timestamp_repaired")
        counts["ts_repaired"] += 1
        corrections.append({"defect_type": "malformed_timestamp", "original_value": original,
                            "corrected_value": rec["timestamp"], "record_id": rid,
                            "reason": "re-parsed and converted to ISO 8601 UTC"})

    sf = rec.get("source_fields") if isinstance(rec.get("source_fields"), dict) else {}
    if sf.get("source_encoding") == "latin-1":
        counts["enc_detected"] += 1
        counts["enc_repaired"] += 1
        original = rec["raw_message"].encode("latin-1", "replace").decode("ascii", "backslashreplace")
        rec["raw_message"] = unicodedata.normalize("NFC", rec["raw_message"])
        tags.add("encoding_repaired")
        corrections.append({"defect_type": "encoding_error", "original_value": original,
                            "corrected_value": rec["raw_message"], "record_id": rid,
                            "reason": "source line was latin-1, not UTF-8; re-decoded from latin-1 and stored as UTF-8"})
    else:
        fixed, defect = fix_text(rec.get("raw_message"))
        if defect:
            counts["enc_detected"] += 1
            if defect == "unrecoverable":
                corrections.append({"defect_type": "encoding_error", "original_value": rec["raw_message"],
                                    "corrected_value": None, "record_id": rid,
                                    "reason": "U+FFFD replacement character present; original bytes are lost"})
            else:
                counts["enc_repaired"] += 1
                corrections.append({"defect_type": "encoding_error", "original_value": rec["raw_message"],
                                    "corrected_value": fixed, "record_id": rid, "reason": defect})
                rec["raw_message"] = fixed
                if isinstance(sf.get("message"), str):
                    sf["message"] = fix_text(sf["message"])[0]
                tags.add("encoding_repaired")

    host = rec.get("hostname")
    if isinstance(host, str) and host:
        canonical = canonical_host.get(host_key(host), host.lower())
        if canonical != host:
            counts["host_normalized"] += 1
            reason = ("hostname case normalized to lowercase" if host.lower() == canonical
                      else "hostname case/separator variant mapped to dominant spelling '%s'" % canonical)
            corrections.append({"defect_type": "hostname_case", "original_value": host,
                                "corrected_value": canonical, "record_id": rid, "reason": reason})
            rec["hostname"] = canonical
            tags.add("hostname_normalized")

    ts = parse_iso(rec["timestamp"])
    if start and end and (ts < start - TOLERANCE or ts > end + TOLERANCE):
        counts["tz_flagged"] += 1
        distance = (start - ts) if ts < start else (ts - end)
        tags.add("suspected_wrong_tz")
        corrections.append({"defect_type": "suspected_wrong_tz", "original_value": rec["timestamp"],
                            "corrected_value": rec["timestamp"], "record_id": rid,
                            "reason": "outside expected range %s..%s by %.1fh (> %.0fh); flagged, not changed"
                                      % (iso(start), iso(end), distance.total_seconds() / 3600,
                                         TOLERANCE.total_seconds() / 3600)})
    rec["tags"] = sorted(tags)
    return True


def all_records():
    yield from read_ndjson(NORMALIZED)
    yield from repaired_records


seen = {}
written = 0
fd, tmp_clean = tempfile.mkstemp(prefix="cleaned_events.json.", dir=os.path.abspath(work_dir))
os.fchmod(fd, 0o644)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        for rec in all_records():
            if not clean_record(rec):
                continue
            key = hashlib.sha1(json.dumps(
                [rec["timestamp"], rec["hostname"], rec["source_type"], rec["raw_message"]],
                ensure_ascii=False).encode("utf-8")).digest()
            first = seen.get(key)
            if first is not None:
                counts["dup_removed"] += 1
                corrections.append({"defect_type": "duplicate", "original_value": rec["record_id"],
                                    "corrected_value": None, "record_id": rec["record_id"],
                                    "reason": "identical timestamp, hostname, source_type and raw_message to first occurrence %s; dropped" % first})
                continue
            seen[key] = rec["record_id"]
            out.write(dump(rec) + "\n")
            written += 1
    os.replace(tmp_clean, os.path.join(work_dir, "cleaned_events.json"))
except BaseException:
    os.unlink(tmp_clean)
    raise

log = {
    "generated_by": "8-data_quality.sh",
    "expected_range": {"start": iso(start) if start else None, "end": iso(end) if end else None,
                       "tolerance_hours": TOLERANCE.total_seconds() / 3600, "source": window_source},
    "summary": {
        "records_written": written,
        "malformed_timestamps": {"detected": counts["ts_detected"], "repaired": counts["ts_repaired"],
                                 "dropped": counts["ts_dropped"]},
        "duplicates": {"detected": counts["dup_removed"], "removed": counts["dup_removed"]},
        "hostname_case": {"normalized": counts["host_normalized"]},
        "encoding_errors": {"detected": counts["enc_detected"], "repaired": counts["enc_repaired"]},
        "suspected_wrong_tz": {"flagged": counts["tz_flagged"]},
    },
    "corrections": corrections,
    "unrepairable": unrepairable,
}
fd, tmp_log = tempfile.mkstemp(prefix="cleaning_log.json.", dir=os.path.abspath(work_dir))
os.fchmod(fd, 0o644)
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(log, out, ensure_ascii=False, indent=2)
    out.write("\n")
os.replace(tmp_log, os.path.join(work_dir, "cleaning_log.json"))

print("malformed timestamps   : %5d detected  %5d repaired  %5d dropped"
      % (counts["ts_detected"], counts["ts_repaired"], counts["ts_dropped"]))
print("duplicates             : %5d detected  %5d removed"
      % (counts["dup_removed"], counts["dup_removed"]))
print("hostname case          : %5d normalized" % counts["host_normalized"])
print("encoding errors        : %5d detected  %5d repaired"
      % (counts["enc_detected"], counts["enc_repaired"]))
print("suspected wrong tz     : %5d flagged" % counts["tz_flagged"])
print("cleaned_events.json    written")
print("cleaning_log.json      written")
PY
