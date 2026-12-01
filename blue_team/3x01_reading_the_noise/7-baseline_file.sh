#!/bin/bash
# 7-baseline_file.sh - baseline of access to sensitive files.
#
# Reads  $BASELINE_PKG/labeled_events.json, event_taxonomy.json
# Writes $BASELINE_PKG/baseline_file.json
#
# Only records labeled file_read_sensitive, file_write_sensitive or
# file_permission_change inside the baseline window are used. The accessed
# path is file_path, or else the first command_line argument starting with
# one of SENSITIVE_PATHS (case-insensitive). Keep SENSITIVE_PATHS in sync with
# 3-event_taxonomy.sh, which assigns the labels.
set -euo pipefail
export LC_ALL=C

BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
SENSITIVE_PATHS=(
    '/etc/shadow' '/etc/gshadow' '/etc/sudoers' '/etc/ssh/' '/etc/passwd' '/etc/group'
    '/var/log/audit/' "C:\\Windows\\System32\\config\\"
    '/opt/meddefense/' '/etc/meddefense/' '/var/lib/meddefense/'
    "C:\\Program Files\\MedDefense\\" "C:\\ProgramData\\MedDefense\\"
)
RARE_MAX_ACCESSES=3

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in labeled_events.json event_taxonomy.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: run 3-event_taxonomy.sh first ($f missing)" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$RARE_MAX_ACCESSES" "${SENSITIVE_PATHS[@]}" << 'PY'
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

pkg, RARE_MAX = sys.argv[1], int(sys.argv[2])
PREFIXES = sys.argv[3:]
FMT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
FILE_LABELS = {"file_read_sensitive", "file_write_sensitive", "file_permission_change"}
PATH_IN_TEXT = re.compile(r"""['"]?((?:%s)[^\s'"]*)""" % "|".join(re.escape(p) for p in PREFIXES),
                          re.IGNORECASE)
LOWER_PREFIXES = tuple(p.lower() for p in PREFIXES)

with open(os.path.join(pkg, "event_taxonomy.json"), encoding="utf-8") as fh:
    TAXONOMY = json.load(fh)


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime(FMT)


def load_windows():
    days = int(os.environ.get("BASELINE_DAYS") or 7)
    start = parse_ts(TAXONOMY["dataset"]["first_event"]).replace(hour=0, minute=0, second=0)
    return iso(start), iso(start + timedelta(days=days)), days


def iter_window(start, end):
    with open(os.path.join(pkg, "labeled_events.json"), "rb") as fh:
        for raw in fh:
            m = TS_RE.search(raw, 0, 160)
            if m and not (start <= m.group(1).decode() < end):
                continue
            if not raw.strip():
                continue
            rec = json.loads(raw)
            if isinstance(rec.get("timestamp"), str) and start <= rec["timestamp"] < end:
                yield rec


def sensitive_path(rec):
    path = rec.get("file_path")
    if isinstance(path, str) and path.lower().startswith(LOWER_PREFIXES):
        return path
    match = PATH_IN_TEXT.search(rec.get("command_line") or "")
    return match.group(1) if match else None


def actor_process(rec):
    command = rec.get("command_line")
    if rec.get("source_type") == "linux_text" and isinstance(command, str):
        tokens = [t for t in command.split() if t != "sudo" and not t.startswith("-") and "=" not in t]
        if tokens:
            return re.split(r"[\\/]", tokens[0])[-1]
    return rec.get("process_name") or "unknown"


def write_json(name, doc):
    fd, tmp = tempfile.mkstemp(prefix=name + ".", dir=os.path.abspath(pkg))
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2, ensure_ascii=False)
        out.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(pkg, name))


def ordered(counter):
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))


start, end, days = load_windows()
per_path = defaultdict(lambda: {"count": 0, "processes": Counter(), "users": Counter(),
                                "access_types": Counter(), "hosts": Counter()})
per_host = defaultdict(set)
total = unresolved = 0
for rec in iter_window(start, end):
    label = rec.get("canonical_label")
    if label not in FILE_LABELS:
        continue
    path = sensitive_path(rec)
    if not path:
        unresolved += 1
        continue
    total += 1
    host = rec.get("entity_host") or "unattributed"
    entry = per_path[path]
    entry["count"] += 1
    entry["processes"][actor_process(rec)] += 1
    entry["users"][rec.get("user") or "unknown"] += 1
    entry["access_types"][label] += 1
    entry["hosts"][host] += 1
    per_host[host].add(path)

doc = {
    "window": {"start": start, "end": end, "days": days, "end_exclusive": True},
    "sensitive_path_prefixes": PREFIXES,
    "total_accesses": total,
    "labeled_without_resolvable_path": unresolved,
    "sensitive_paths": sorted(per_path),
    "per_path_access": {p: {"count": e["count"], "processes": ordered(e["processes"]),
                            "users": ordered(e["users"]), "access_types": ordered(e["access_types"]),
                            "hosts": ordered(e["hosts"])}
                        for p, e in sorted(per_path.items())},
    "per_host_paths": {h: sorted(paths) for h, paths in sorted(per_host.items())},
    "rare_accesses": [{"path": p, "count": e["count"]} for p, e in sorted(per_path.items())
                      if e["count"] < RARE_MAX],
    "rare_definition": {"max_accesses": RARE_MAX},
}
write_json("baseline_file.json", doc)

print("baseline window   : %s -> %s" % (start, end))
print("sensitive paths   : %d" % len(per_path))
print("total accesses    : %d" % total)
print("per host coverage : %d hosts" % len(per_host))
print("rare accesses     : %d" % len(doc["rare_accesses"]))
print("baseline_file.json written")
PY
