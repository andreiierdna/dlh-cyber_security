#!/bin/bash
# 0-source_inventory.sh - inventory the raw sources of an evidence pack.
#
# Usage: ./0-source_inventory.sh [evidence_pack_dir] [output_json]
#   evidence_pack_dir  default: $EVIDENCE_PACK, else $HOME/evidence_pack_primary
#   output_json        default: source_inventory.json (current directory)
#
# Environment:
#   PCAP_UTC_OFFSET_HOURS  UTC offset of the naive pcap_summary timestamps
#                          (default -6, CST as documented in the pack README)
#
# Walks windows/, linux/ and network/ and writes a JSON manifest with, per file:
# path, source_type, size_bytes, sha256, line_count|record_count and the
# earliest/latest event time (ISO 8601 UTC). Output is deterministic: running
# it twice on the same pack produces byte-identical JSON.
set -euo pipefail
export LC_ALL=C

PACK_DIR="${1:-${EVIDENCE_PACK:-$HOME/evidence_pack_primary}}"
OUTPUT="${2:-source_inventory.json}"
PCAP_UTC_OFFSET_HOURS="${PCAP_UTC_OFFSET_HOURS:--6}"

CATEGORIES=(windows linux network)
EXPECTED_FILES=(
    windows/security.json windows/sysmon.json windows/powershell.json
    linux/auth.log linux/audit.log linux/syslog
    network/firewall.csv network/suricata_eve.json network/pcap_summary.json
)

warn() { echo "warning: $*" >&2; }
die() { echo "error: $*" >&2; exit 1; }

for tool in jq python3 sha256sum stat find sort awk; do
    command -v "$tool" > /dev/null || die "required tool not found: $tool"
done
[[ -d $PACK_DIR ]] || die "evidence pack not found: $PACK_DIR"
PACK_DIR="$(cd "$PACK_DIR" && pwd -P)"

# Map a pack-relative path to its source_type; fails for anything unexpected.
source_type_of() {
    case $1 in
        windows/*.json | windows/*.jsonl) echo windows_json ;;
        linux/*) echo linux_text ;;
        network/*.csv) echo network_csv ;;
        network/*.json | network/*.jsonl) echo network_json ;;
        *) return 1 ;;
    esac
}

# Count records/lines and extract the event time range of one file.
# Args: source_type file naive_utc_offset_hours file_mtime_epoch
# Prints one JSON object.
extract_meta() {
    python3 -W error - "$@" << 'PY'
import csv
import json
import re
import sys
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
START_KEYS = ("timestamp_raw", "timestamp", "@timestamp", "start_time",
              "TimeCreated", "time", "UtcTime")
END_KEYS = ("end_time",)
CSV_TIME_COLUMNS = ("timestamp", "time", "datetime", "date", "start_time",
                    "@timestamp")
US_FORMATS = ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S")
EPOCH_RE = re.compile(r"\d{9,13}(?:\.\d+)?")
TZ_NO_COLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")
AUDIT_RE = re.compile(rb"msg=audit\((\d+(?:\.\d+)?):")
RFC3339_RE = re.compile(
    rb"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s")
SYSLOG_RE = re.compile(rb"([A-Z][a-z]{2}) ([ \d]\d) (\d{2}):(\d{2}):(\d{2}) ")

source_type, path = sys.argv[1], sys.argv[2]
offset_hours = float(sys.argv[3])
naive_tz = timezone(timedelta(hours=offset_hours))
mtime = datetime.fromtimestamp(float(sys.argv[4]), UTC)


class TimeRange:
    def __init__(self):
        self.first = None
        self.last = None
        self.unparsed = 0
        self.naive_used = False
        self.year_inferred = False

    def add(self, dt):
        if self.first is None or dt < self.first:
            self.first = dt
        if self.last is None or dt > self.last:
            self.last = dt


tr = TimeRange()


def from_epoch(value):
    if value > 1e12:  # milliseconds
        value /= 1000.0
    try:
        return datetime.fromtimestamp(value, UTC)
    except (OverflowError, OSError, ValueError):
        return None


def parse_time(value):
    """ISO 8601, US 12h/24h or epoch -> aware UTC datetime, else None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return from_epoch(float(value))
    text = str(value).strip()
    if EPOCH_RE.fullmatch(text):
        return from_epoch(float(text))
    try:
        dt = datetime.fromisoformat(
            TZ_NO_COLON_RE.sub(r"\1:\2", text.replace("Z", "+00:00")))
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
        tr.naive_used = True
    return dt.astimezone(UTC)


def first_time(record, keys):
    for key in keys:
        if key in record:
            dt = parse_time(record[key])
            if dt is not None:
                return dt
    return None


def syslog_time(match):
    """Traditional syslog has no year: use the file mtime year, minus one
    if that would put the event more than a day after the file was written."""
    month = MONTHS.get(match.group(1).decode())
    if month is None:
        return None
    day, hour, minute, second = (int(g) for g in match.groups()[1:])
    try:
        dt = datetime(mtime.year, month, day, hour, minute, second,
                      tzinfo=naive_tz)
        if dt > mtime + timedelta(days=1):
            dt = dt.replace(year=dt.year - 1)
    except ValueError:
        return None
    tr.year_inferred = True
    if offset_hours:
        tr.naive_used = True
    return dt.astimezone(UTC)


def scan_json():
    records = malformed = 0
    with open(path, "rb") as fh:
        for raw in fh:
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
            records += 1
            start = first_time(record, START_KEYS)
            if start is None:
                tr.unparsed += 1
                continue
            tr.add(start)
            end = first_time(record, END_KEYS)
            if end is not None:
                tr.add(end)
    return "record_count", records, {"malformed_records": malformed}


def scan_csv():
    records = 0
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        rows = csv.reader(fh)
        names = [h.strip().lower() for h in next(rows, [])]
        column = next((names.index(c) for c in CSV_TIME_COLUMNS
                       if c in names), 0)
        for row in rows:
            if not any(cell.strip() for cell in row):
                continue
            records += 1
            dt = parse_time(row[column]) if column < len(row) else None
            if dt is None:
                tr.unparsed += 1
            else:
                tr.add(dt)
    return "record_count", records, {}


def text_time(raw):
    match = AUDIT_RE.search(raw)
    if match:
        return from_epoch(float(match.group(1)))
    match = RFC3339_RE.match(raw)
    if match:
        return parse_time(match.group(1).decode())
    match = SYSLOG_RE.match(raw)
    if match:
        return syslog_time(match)
    return None


def scan_text():
    lines = 0
    with open(path, "rb") as fh:
        for raw in fh:
            lines += 1
            if not raw.strip():
                continue
            dt = text_time(raw)
            if dt is None:
                tr.unparsed += 1
            else:
                tr.add(dt)
    return "line_count", lines, {}


SCANNERS = {
    "windows_json": scan_json,
    "network_json": scan_json,
    "network_csv": scan_csv,
    "linux_text": scan_text,
}
count_key, count, extra = SCANNERS[source_type]()


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


assumptions = []
if tr.year_inferred:
    assumptions.append("syslog timestamps carry no year; year inferred "
                       "from file mtime")
if tr.naive_used:
    assumptions.append("timestamps without a timezone read as UTC%+03d:00"
                       % offset_hours)

result = {
    count_key: count,
    "first_event_time": iso(tr.first),
    "last_event_time": iso(tr.last),
    "unparsed_timestamps": tr.unparsed,
}
result.update(extra)
result["time_assumptions"] = assumptions
print(json.dumps(result))
PY
}

# Expected checksums from the pack's own MANIFEST.sha256 (Windows paths, CRLF).
declare -A MANIFEST_SUMS=()
if [[ -f $PACK_DIR/MANIFEST.sha256 ]]; then
    while read -r sum name || [[ -n $sum ]]; do
        name=${name%$'\r'}
        name=${name#\*}
        name=${name//\\//}
        name=${name#./}
        [[ -n $sum && -n $name && $sum != \#* ]] && MANIFEST_SUMS[$name]=${sum,,}
    done < "$PACK_DIR/MANIFEST.sha256"
else
    warn "no MANIFEST.sha256 in pack; checksums cannot be cross-checked"
fi

# Args: relative_path source_type absolute_path. Prints one JSON object.
file_entry() {
    local rel=$1 stype=$2 file=$3 size sha mtime offset=0
    size=$(stat -c %s -- "$file")
    mtime=$(stat -c %Y -- "$file")
    sha=$(sha256sum < "$file")
    sha=${sha%% *}
    case ${rel##*/} in
        pcap_summary*) offset=$PCAP_UTC_OFFSET_HOURS ;;
    esac
    extract_meta "$stype" "$file" "$offset" "$mtime" | jq -c \
        --arg path "$rel" --arg type "$stype" --argjson size "$size" \
        --arg sha "$sha" --arg listed "${MANIFEST_SUMS[$rel]:-}" '
        {path: $path, source_type: $type, size_bytes: $size, sha256: $sha}
        + .
        + {manifest_sha256_match:
            (if $listed == "" then null else $listed == $sha end)}'
}

json_array() { jq -cn '$ARGS.positional' --args "$@"; }

WORK_DIR=$(mktemp -d)
TMP_OUTPUT=""
trap 'rm -rf "$WORK_DIR"; [[ -z $TMP_OUTPUT ]] || rm -f "$TMP_OUTPUT"' EXIT
ENTRIES="$WORK_DIR/entries.ndjson"
: > "$ENTRIES"

unclassified=()
missing=()
for category in "${CATEGORIES[@]}"; do
    if [[ ! -d $PACK_DIR/$category ]]; then
        warn "category directory missing: $category/"
        continue
    fi
    while IFS= read -r -d '' file; do
        rel=${file#"$PACK_DIR"/}
        if ! stype=$(source_type_of "$rel"); then
            warn "unclassified file (not inventoried): $rel"
            unclassified+=("$rel")
            continue
        fi
        file_entry "$rel" "$stype" "$file" >> "$ENTRIES"
    done < <(find "$PACK_DIR/$category" -type f ! -name '.*' -print0 | sort -z)
done

for rel in "${EXPECTED_FILES[@]}"; do
    if [[ ! -f $PACK_DIR/$rel ]]; then
        warn "expected file missing: $rel"
        missing+=("$rel")
    fi
done

jq -r 'select(.manifest_sha256_match == false) | .path' "$ENTRIES" |
    while IFS= read -r rel; do warn "sha256 differs from MANIFEST.sha256: $rel"; done

TMP_OUTPUT=$(mktemp "$OUTPUT.XXXXXX")
jq -s \
    --arg pack "$(basename "$PACK_DIR")" \
    --argjson categories "$(json_array "${CATEGORIES[@]}")" \
    --argjson missing "$(json_array "${missing[@]}")" \
    --argjson unclassified "$(json_array "${unclassified[@]}")" '
    . as $files
    | def totals: {file_count: length, total_bytes: (map(.size_bytes) | add // 0)};
    {
        evidence_pack: $pack,
        file_count: ($files | length),
        total_bytes: ($files | map(.size_bytes) | add // 0),
        categories: (reduce $categories[] as $c ({};
            .[$c] = ($files | map(select(.path | startswith($c + "/"))) | totals))),
        missing_expected_files: $missing,
        unclassified_files: $unclassified,
        files: $files
    }' "$ENTRIES" > "$TMP_OUTPUT"
chmod 644 "$TMP_OUTPUT"
mv -f -- "$TMP_OUTPUT" "$OUTPUT"
TMP_OUTPUT=""

# Human-readable summary (MB = 1024 * 1024 bytes).
jq -r '(.categories | to_entries[] | [.key, .value.file_count, .value.total_bytes]),
       ["total", .file_count, .total_bytes] | @tsv' "$OUTPUT" |
    awk -F'\t' '{ printf "%-7s : %d files  |%6.1f MB\n", $1, $2, $3 / 1048576 }'
echo "manifest written to $OUTPUT"
