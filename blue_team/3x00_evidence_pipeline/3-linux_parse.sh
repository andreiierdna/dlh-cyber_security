#!/bin/bash
# 3-linux_parse.sh - parse auth.log, audit.log and syslog into intermediate
# NDJSON records and append the Module 2 student telemetry.
#
# Usage: ./3-linux_parse.sh [evidence_pack_dir] [output_file]
#   evidence_pack_dir  default: $EVIDENCE_PACK, else $HOME/evidence_pack_primary
#   output_file        default: linux_events.json (current directory)
#
# Record shape: timestamp_raw, year_hint, hostname, program, audit_type, pid,
# user, raw_message, parsed_fields, source_origin, source_file, source_line.
# Lines that do not fit any grammar are still emitted (with
# parsed_fields.parse_error) so normalization can quarantine them; no line is
# dropped. auditd lines sharing one msg=audit(<time>:<serial>) are grouped
# into a single record.
set -euo pipefail
export LC_ALL=C

PACK_DIR="${1:-${EVIDENCE_PACK:-$HOME/evidence_pack_primary}}"
OUTPUT="${2:-linux_events.json}"

die() { echo "error: $*" >&2; exit 1; }

command -v python3 > /dev/null || die "required tool not found: python3"
[[ -d $PACK_DIR/linux ]] || die "linux/ not found in evidence pack: $PACK_DIR"

TMP_OUTPUT=$(mktemp "$OUTPUT.XXXXXX")
trap 'rm -f "$TMP_OUTPUT"' EXIT

python3 -W error - "$PACK_DIR" "$TMP_OUTPUT" "$OUTPUT" << 'PY'
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

pack, tmp_path, out_name = sys.argv[1:4]
UTC = timezone.utc
TELEMETRY = "student_telemetry/linux_events.json"
MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

# "<timestamp> <host> <program>[<pid>]: <message>". The timestamp is matched
# lazily so malformed timestamps are kept verbatim in timestamp_raw.
SYSLOG_LINE = re.compile(
    r"^(?P<ts>.*?)\s+(?P<host>[A-Za-z0-9_.-]+) (?P<prog>[A-Za-z0-9_./-]+)"
    r"(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
SYSLOG_TS = re.compile(r"([A-Z][a-z]{2}) ([ \d]?\d) (\d{2}):(\d{2}):(\d{2})")
AUDIT_LINE = re.compile(
    r"^type=(?P<type>\S+) msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<serial>\d+)\):"
    r"\s*(?P<body>.*)$")
KV = re.compile(r"""(\w+)=("[^"]*"|'[^']*'|\S*)""")

SSHD = re.compile(
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
PAM_SESSION = re.compile(
    r"pam_unix\((?P<service>[^:)]+):(?P<facility>[^)]+)\): session "
    r"(?P<action>opened|closed) for user (?P<user>[^\s(]+)(?:\(uid=(?P<uid>\d+)\))?"
    r"(?: by (?P<by_user>[^\s(]*)\(uid=(?P<by_uid>\d+)\))?")
LOGIND = re.compile(r"New session (?P<session>\S+) of user (?P<user>\S+?)\.?$")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$")
SUDO_KV = re.compile(r"(TTY|PWD|USER|COMMAND)=(.*?)(?= ; [A-Z]+=|$)")
CRON_CMD = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<command>.*)\)$")
UFW = re.compile(r"\[UFW (?P<action>[A-Z]+)\]")
DOVECOT = re.compile(r"Login: us.r[= ]<?(?P<user>[^>,\s]+)>?,? rip=(?P<ip>[\d.:a-fA-F]+)")
POSTFIX = re.compile(r"^(?P<action>connect|disconnect) from (?P<client>\S+)")
NTPD = re.compile(r"synchronized to (?P<server>\S+?),? stratum (?P<stratum>\d+)")
DHCLIENT = re.compile(r"bound to (?P<ip>\S+) -- renewal in (?P<renewal>\d+) seconds")


def decode(raw):
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw.decode("latin-1"), "latin-1"


def year_for(ts, mtime):
    """Traditional syslog carries no year: take it from the file mtime, minus
    one if the date would fall more than a day after the file was written.
    Returns None when the timestamp is not a valid syslog timestamp."""
    m = SYSLOG_TS.fullmatch(ts)
    if not m or m.group(1) not in MONTHS:
        return None
    day, hour, minute, second = (int(g) for g in m.groups()[1:])
    try:
        dt = datetime(mtime.year, MONTHS[m.group(1)], day, hour, minute,
                      second, tzinfo=UTC)
        if dt > mtime + timedelta(days=1):
            dt = dt.replace(year=dt.year - 1)
    except ValueError:
        return None
    return dt.year


def unquote(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_message(prog, msg):
    """Extract (user, fields) from a syslog message body."""
    fields = {}
    prog_l = prog.lower()
    m = SSHD.search(msg)
    if m:
        fields.update(auth_result=m["result"], auth_method=m["method"],
                      src_ip=m["ip"], src_port=m["port"])
        if m["invalid"]:
            fields["invalid_user"] = True
        return m["user"], fields
    m = PAM_SESSION.search(msg)
    if m:
        fields.update(pam_service=m["service"], session_action=m["action"])
        for key in ("uid", "by_user", "by_uid"):
            if m[key]:
                fields[key] = m[key]
        return m["user"], fields
    m = LOGIND.search(msg)
    if m:
        fields["session_id"] = m["session"]
        return m["user"], fields
    if prog_l == "sudo":
        m = SUDO.match(msg)
        if m:
            for key, value in SUDO_KV.findall(m["rest"]):
                name = {"USER": "target_user", "COMMAND": "command"}.get(key, key.lower())
                fields[name] = value
            return m["user"], fields
    if prog_l == "cron":
        m = CRON_CMD.match(msg)
        if m:
            fields["command"] = m["command"]
            return m["user"], fields
    m = UFW.search(msg)
    if m:
        fields["ufw_action"] = m["action"]
        fields.update((k, unquote(v)) for k, v in KV.findall(msg))
        return None, fields
    m = DOVECOT.search(msg)
    if m:
        fields.update(service="imap", src_ip=m["ip"])
        return m["user"], fields
    m = POSTFIX.match(msg)
    if m:
        fields.update(smtp_action=m["action"], client=m["client"])
        return None, fields
    m = NTPD.search(msg)
    if m:
        fields.update(ntp_server=m["server"], stratum=m["stratum"])
        return None, fields
    m = DHCLIENT.search(msg)
    if m:
        fields.update(leased_ip=m["ip"], renewal_seconds=m["renewal"])
        return None, fields
    fields.update((k, unquote(v)) for k, v in KV.findall(msg))
    return None, fields


def base_record(rel, line_no, raw_message):
    return {
        "timestamp_raw": None,
        "year_hint": None,
        "hostname": None,
        "program": None,
        "audit_type": None,
        "pid": None,
        "user": None,
        "raw_message": raw_message,
        "parsed_fields": {},
        "source_origin": "evidence_pack",
        "source_file": rel,
        "source_line": line_no,
    }


def file_mtime(path):
    return datetime.fromtimestamp(os.stat(path).st_mtime, UTC)


def parse_syslog_file(rel):
    path = os.path.join(pack, rel)
    mtime = file_mtime(path)
    lines = 0
    records = []
    with open(path, "rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            lines += 1
            raw = raw.rstrip(b"\r\n")
            if not raw.strip():
                continue
            text, encoding = decode(raw)
            record = base_record(rel, line_no, text)
            m = SYSLOG_LINE.match(text)
            if not m:
                record["parsed_fields"]["parse_error"] = "no syslog header"
            else:
                ts = m["ts"].strip()
                record.update(
                    timestamp_raw=ts,
                    year_hint=year_for(ts, mtime),
                    hostname=m["host"],
                    program=m["prog"],
                    pid=int(m["pid"]) if m["pid"] else None)
                user, fields = parse_message(m["prog"], m["msg"])
                record["user"] = user
                record["parsed_fields"] = fields
                record["parsed_fields"]["message"] = m["msg"]
            if encoding:
                record["parsed_fields"]["source_encoding"] = encoding
            records.append(record)
    return records, lines


def audit_fields(body):
    fields = {}
    for key, value in KV.findall(body):
        if key == "msg" and value[:1] == "'":
            inner = value[1:-1]
            nested = audit_fields(inner)
            if nested:
                for k, v in nested.items():
                    fields.setdefault(k, v)
            else:
                fields.setdefault("msg", inner)
            continue
        fields.setdefault(key, unquote(value))
    return fields


def parse_audit_file(rel):
    path = os.path.join(pack, rel)
    groups = {}
    orphans = []
    lines = 0
    with open(path, "rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            lines += 1
            raw = raw.rstrip(b"\r\n")
            if not raw.strip():
                continue
            text, encoding = decode(raw)
            m = AUDIT_LINE.match(text)
            if not m:
                record = base_record(rel, line_no, text)
                record["parsed_fields"]["parse_error"] = "no auditd header"
                orphans.append((line_no, record))
                continue
            group_id = "%s:%s" % (m["ts"], m["serial"])
            groups.setdefault(group_id, []).append(
                (line_no, m["type"], m["ts"], int(m["serial"]),
                 audit_fields(m["body"]), text, encoding))

    records = list(orphans)
    for group_id, members in groups.items():
        line_no, _, ts, serial, _, _, _ = members[0]
        types = [member[1] for member in members]
        fields = {}
        for member in members:
            for key, value in member[4].items():
                fields.setdefault(key, value)
        record = base_record(rel, line_no, "\n".join(m[5] for m in members))
        record["timestamp_raw"] = ts
        record["audit_type"] = "SYSCALL" if "SYSCALL" in types else types[0]
        record["hostname"] = fields.get("node") or fields.get("hostname")
        record["pid"] = int(fields["pid"]) if fields.get("pid", "").isdigit() else None
        record["user"] = fields.get("acct")
        fields["audit_group_id"] = group_id
        fields["audit_serial"] = serial
        fields["audit_record_count"] = len(members)
        if len(members) > 1:
            fields["audit_record_types"] = types
        if any(m[6] for m in members):
            fields["source_encoding"] = "latin-1"
        record["parsed_fields"] = fields
        records.append((line_no, record))
    records.sort(key=lambda item: item[0])
    return [record for _, record in records], lines


def telemetry_records():
    path = os.path.join(pack, TELEMETRY)
    if not os.path.isfile(path):
        print("warning: missing source file: " + TELEMETRY, file=sys.stderr)
        return
    with open(path, "rb") as fh:
        for line_no, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            try:
                src = json.loads(raw)
            except ValueError:
                print("warning: %s:%d malformed JSON skipped" % (TELEMETRY, line_no),
                      file=sys.stderr)
                continue
            record = base_record(TELEMETRY, line_no, src.get("raw_message"))
            record.update(
                timestamp_raw=src.get("timestamp_raw", src.get("timestamp")),
                hostname=src.get("hostname"),
                program=src.get("program"),
                audit_type=src.get("audit_type"),
                pid=src.get("pid"),
                user=src.get("user"),
                source_origin=src.get("source_origin") or "student_telemetry")
            fields = dict(src.get("parsed_fields") or {})
            for key, value in src.items():
                if key not in record and key not in ("timestamp", "parsed_fields"):
                    fields.setdefault(key, value)
            record["parsed_fields"] = fields
            yield record


def dump(record):
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


total = 0
with open(tmp_path, "w", encoding="utf-8") as out:
    for name in ("auth.log", "audit.log", "syslog"):
        rel = "linux/" + name
        if not os.path.isfile(os.path.join(pack, rel)):
            print("warning: missing source file: " + rel, file=sys.stderr)
            continue
        parse = parse_audit_file if name == "audit.log" else parse_syslog_file
        records, lines = parse(rel)
        for record in records:
            out.write(dump(record) + "\n")
        suffix = " (grouped)" if name == "audit.log" else ""
        print("parsing %-13s ... %5d lines  -> %5d records%s"
              % (name, lines, len(records), suffix))
        total += len(records)

    count = 0
    for record in telemetry_records():
        out.write(dump(record) + "\n")
        count += 1
    print("appending student telemetry ... %d records" % count)
    total += count

print("%s: written (%d records)" % (out_name, total))
PY

chmod 644 "$TMP_OUTPUT"
mv -f -- "$TMP_OUTPUT" "$OUTPUT"
trap - EXIT
