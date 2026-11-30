#!/bin/bash
# 5-normalize.sh - normalize the Windows and Linux intermediate files into the
# unified schema defined in event_schema.json.
#
# Usage: ./5-normalize.sh [work_dir]
#   work_dir  directory holding windows_events.json, linux_events.json and
#             event_schema.json; outputs are written there too (default: .)
# Environment:
#   SCHEMA_FILE  schema to conform to (default: <work_dir>/event_schema.json)
#
# Outputs (NDJSON, one record per line):
#   normalized_events.json  records carrying every schema field, in schema
#                           order; missing optional fields are explicit null
#   quarantine.json         intermediate records that could not be normalized,
#                           with source_type and quarantine_reason added
set -euo pipefail
export LC_ALL=C

WORK_DIR="${1:-.}"
SCHEMA_FILE="${SCHEMA_FILE:-$WORK_DIR/event_schema.json}"
NORMALIZED="$WORK_DIR/normalized_events.json"
QUARANTINE="$WORK_DIR/quarantine.json"

die() { echo "error: $*" >&2; exit 1; }

command -v python3 > /dev/null || die "required tool not found: python3"
[[ -f $SCHEMA_FILE ]] || die "schema not found: $SCHEMA_FILE"
for input in windows_events.json linux_events.json; do
    [[ -f $WORK_DIR/$input ]] || die "intermediate file not found: $WORK_DIR/$input"
done

TMP_NORMALIZED=$(mktemp "$NORMALIZED.XXXXXX")
TMP_QUARANTINE=$(mktemp "$QUARANTINE.XXXXXX")
trap 'rm -f "$TMP_NORMALIZED" "$TMP_QUARANTINE"' EXIT

python3 -W error - "$WORK_DIR" "$SCHEMA_FILE" "$TMP_NORMALIZED" "$TMP_QUARANTINE" << 'PY'
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

work_dir, schema_path, norm_path, quar_path = sys.argv[1:5]
UTC = timezone.utc

with open(schema_path, encoding="utf-8") as fh:
    SCHEMA = json.load(fh)
FIELDS = SCHEMA["fields"]

MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
SYSLOG_TS = re.compile(r"([A-Z][a-z]{2}) ([ \d]?\d) (\d{2}):(\d{2}):(\d{2})")
EPOCH = re.compile(r"\d{9,13}(?:\.\d+)?")
TZ_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")
ISO_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
BRACKET_IP = re.compile(r"\[([0-9a-fA-F.:]+)\]")

# --- mapping tables: (event_category, event_action, event_outcome, severity)
WINDOWS_EVENTS = {
    1102: ("audit", "audit_log_cleared", "success", "high"),
    4104: ("script", "script_block_logged", None, "info"),
    4624: ("authentication", "logon", "success", "info"),
    4625: ("authentication", "logon", "failure", "low"),
    4634: ("session", "logoff", "success", "info"),
    4647: ("session", "logoff", "success", "info"),
    4648: ("authentication", "explicit_credential_logon", "success", "low"),
    4672: ("authentication", "special_privileges_assigned", "success", "low"),
    4688: ("process", "process_create", "success", "info"),
    4689: ("process", "process_terminate", "success", "info"),
    4697: ("service", "service_installed", "success", "medium"),
    4698: ("scheduled_task", "scheduled_task_created", "success", "medium"),
    4699: ("scheduled_task", "scheduled_task_deleted", "success", "low"),
    4702: ("scheduled_task", "scheduled_task_updated", "success", "low"),
    4720: ("account_management", "user_created", "success", "medium"),
    4722: ("account_management", "user_enabled", "success", "low"),
    4724: ("account_management", "password_reset", "success", "medium"),
    4725: ("account_management", "user_disabled", "success", "low"),
    4726: ("account_management", "user_deleted", "success", "medium"),
    4728: ("account_management", "group_member_added", "success", "medium"),
    4732: ("account_management", "group_member_added", "success", "medium"),
    4740: ("account_management", "account_locked", None, "medium"),
    4756: ("account_management", "group_member_added", "success", "medium"),
    5140: ("file", "network_share_access", "success", "info"),
    5145: ("file", "network_share_access", "success", "info"),
    5156: ("network", "connection_allowed", "success", "info"),
    5157: ("network", "connection_blocked", "failure", "low"),
    7045: ("service", "service_installed", "success", "medium"),
}
SYSMON_EVENTS = {
    1: ("process", "process_create", None, "info"),
    2: ("file", "file_time_changed", None, "low"),
    3: ("network", "network_connection", None, "info"),
    5: ("process", "process_terminate", None, "info"),
    6: ("process", "driver_load", None, "low"),
    7: ("process", "image_load", None, "info"),
    8: ("process", "create_remote_thread", None, "medium"),
    10: ("process", "process_access", None, "low"),
    11: ("file", "file_create", None, "info"),
    12: ("registry", "registry_key_create_delete", None, "info"),
    13: ("registry", "registry_value_set", None, "info"),
    14: ("registry", "registry_rename", None, "info"),
    15: ("file", "file_stream_create", None, "info"),
    22: ("dns", "dns_query", None, "info"),
    23: ("file", "file_delete", None, "info"),
    25: ("process", "process_tampering", None, "high"),
}
# Account management events: Subject acts on Target.
ACTOR_TARGET_EVENTS = {4720, 4722, 4724, 4725, 4726, 4728, 4732, 4740, 4756}
AUDIT_EVENTS = {
    "USER_AUTH": ("authentication", "pam_authentication"),
    "USER_ACCT": ("authentication", "pam_account_check"),
    "USER_LOGIN": ("authentication", "user_login"),
    "USER_LOGOUT": ("session", "user_logout"),
    "CRED_ACQ": ("authentication", "credential_acquired"),
    "CRED_DISP": ("authentication", "credential_disposed"),
    "CRED_REFR": ("authentication", "credential_refreshed"),
    "USER_START": ("session", "session_start"),
    "USER_END": ("session", "session_end"),
    "USER_CMD": ("process", "user_command"),
    "ADD_USER": ("account_management", "user_created"),
    "DEL_USER": ("account_management", "user_deleted"),
    "ADD_GROUP": ("account_management", "group_created"),
    "SERVICE_START": ("service", "service_start"),
    "SERVICE_STOP": ("service", "service_stop"),
    "SYSCALL": ("process", "syscall"),
    "EXECVE": ("process", "execve"),
    "PROCTITLE": ("process", "proctitle"),
    "PATH": ("file", "path_access"),
    "AVC": ("audit", "selinux_avc_denial"),
    "CONFIG_CHANGE": ("audit", "audit_config_change"),
}
SYSTEM_PROGRAMS = {"ntpd", "dhclient", "freshclam", "rsyslogd", "suricata",
                   "systemd", "kernel", "dovecot", "cron", "postfix/smtpd"}
STUDENT_LINUX_CATEGORIES = {
    "user_creation": "account_management",
    "service_config": "service",
    "cron_test": "scheduled_task",
    "file_operation": "file",
    "network_test": "network",
    "auditd_test": "audit",
}


class Quarantine(Exception):
    pass


# --- value helpers -----------------------------------------------------------
def clean(value):
    if isinstance(value, str):
        value = value.strip()
        return None if value in ("", "-", "?", "(null)") else value
    return value


def to_int(value):
    value = clean(value)
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value)
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def lower(value):
    value = clean(value)
    return value.lower() if isinstance(value, str) else None


def basename(path):
    path = clean(path)
    if not isinstance(path, str):
        return None
    return re.split(r"[\\/]", path)[-1] or None


def split_user(value, domain=None):
    """'DOMAIN\\user' -> ('user', 'DOMAIN')."""
    value = clean(value)
    if not isinstance(value, str):
        return None, None
    if "\\" in value:
        domain, value = value.split("\\", 1)
    return clean(value), clean(domain)


def first(mapping, *keys):
    for key in keys:
        value = clean(mapping.get(key))
        if value is not None:
            return value
    return None


def to_utc(raw, year_hint=None):
    """Convert a source timestamp to ISO 8601 UTC, or None if unparseable."""
    raw = clean(raw)
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        raw = str(raw)
    if not isinstance(raw, str):
        return None
    try:
        if EPOCH.fullmatch(raw):
            seconds = float(raw)
            dt = datetime.fromtimestamp(seconds / 1000 if seconds > 1e12 else seconds, UTC)
        elif SYSLOG_TS.fullmatch(raw):
            if not isinstance(year_hint, int):
                return None
            mon, day, hour, minute, second = SYSLOG_TS.fullmatch(raw).groups()
            if mon not in MONTHS:
                return None
            dt = datetime(year_hint, MONTHS[mon], int(day), int(hour),
                          int(minute), int(second), tzinfo=UTC)
        else:
            dt = datetime.fromisoformat(
                TZ_NO_COLON.sub(r"\1:\2", raw.replace("Z", "+00:00")))
            if dt.tzinfo is None:  # pack README: all timestamps are UTC
                dt = dt.replace(tzinfo=UTC)
    except (ValueError, OverflowError, OSError):
        return None
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def record_id(rec):
    key = "%s:%s" % (rec.get("source_file"), rec.get("source_line"))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def common(rec, source_type):
    timestamp = to_utc(rec.get("timestamp_raw"), rec.get("year_hint"))
    if timestamp is None:
        raise Quarantine("unparseable timestamp_raw: %r" % rec.get("timestamp_raw"))
    raw_ts = rec.get("timestamp_raw")
    return {
        "record_id": record_id(rec),
        "timestamp": timestamp,
        "timestamp_raw": raw_ts if isinstance(raw_ts, str) else str(raw_ts),
        "hostname": clean(rec.get("hostname")),
        "source_type": source_type,
        "source_origin": clean(rec.get("source_origin")),
        "source_file": clean(rec.get("source_file")),
        "raw_message": rec.get("raw_message"),
        "tags": [],
    }


# --- per-source mappings -----------------------------------------------------
def normalize_windows(rec):
    out = common(rec, "windows_json")
    ed = rec.get("event_data") if isinstance(rec.get("event_data"), dict) else {}
    event_id = to_int(rec.get("event_id"))
    channel = clean(rec.get("channel"))
    is_sysmon = isinstance(channel, str) and "sysmon" in channel.lower()
    table = SYSMON_EVENTS if is_sysmon else WINDOWS_EVENTS
    category, action, outcome, severity = table.get(
        event_id, ("other", "event_%s" % event_id, None, "info"))
    if is_sysmon and event_id == 10 and (basename(ed.get("TargetImage")) or "").lower() == "lsass.exe":
        severity = "high"  # LSASS memory access: credential theft indicator

    subject = split_user(ed.get("SubjectUserName"), ed.get("SubjectDomainName"))
    target = split_user(ed.get("TargetUserName"), ed.get("TargetDomainName"))
    target_user = None
    if event_id in ACTOR_TARGET_EVENTS:
        actor, target_user = subject, target[0]
    else:
        actor = next((u for u in (target, subject, split_user(ed.get("User")),
                                  split_user(ed.get("SourceUser")),
                                  split_user(ed.get("user"))) if u[0]), (None, None))

    fields = dict(ed)
    if clean(rec.get("provider")):
        fields.setdefault("Provider", rec.get("provider"))
    out.update({
        "event_category": category,
        "event_action": action,
        "event_outcome": outcome,
        "severity": severity,
        "event_id": event_id,
        "channel": channel,
        "user": actor[0],
        "user_domain": actor[1],
        "target_user": target_user,
        "logon_type": to_int(ed.get("LogonType")),
        "process_name": basename(first(ed, "Image", "SourceImage", "NewProcessName", "ProcessName")),
        "process_id": to_int(first(ed, "ProcessId", "SourceProcessId", "NewProcessId")),
        "parent_process_name": basename(first(ed, "ParentImage", "ParentProcessName")),
        "command_line": first(ed, "CommandLine", "ScriptBlockText", "command_line"),
        "file_path": first(ed, "TargetFilename", "ImageLoaded"),
        "src_ip": first(ed, "SourceIp", "IpAddress"),
        "src_port": to_int(first(ed, "SourcePort", "IpPort")),
        "dst_ip": first(ed, "DestinationIp"),
        "dst_port": to_int(first(ed, "DestinationPort")),
        "protocol": lower(ed.get("Protocol")),
        "signature": first(ed, "RuleName"),
        "source_fields": fields or None,
    })
    return out


def normalize_linux(rec):
    out = common(rec, "linux_text")
    pf = rec.get("parsed_fields") if isinstance(rec.get("parsed_fields"), dict) else {}
    program = clean(rec.get("program"))
    audit_type = clean(rec.get("audit_type"))
    outcome = None
    severity = "info"
    process_name = program
    command = clean(pf.get("command"))
    src_ip = first(pf, "src_ip", "SRC")
    src_port = to_int(first(pf, "src_port", "SPT"))
    dst_ip = first(pf, "DST")
    dst_port = to_int(first(pf, "DPT"))
    protocol = lower(pf.get("PROTO"))

    if out["source_origin"] == "student_telemetry":
        label = clean(pf.get("event_category"))
        category = STUDENT_LINUX_CATEGORIES.get(label, "other")
        action = label
        if command:
            process_name = basename(command.split()[0])
    elif audit_type:
        category, action = AUDIT_EVENTS.get(
            audit_type, ("audit", audit_type.lower()))
        result = lower(first(pf, "res", "success"))
        outcome = {"success": "success", "yes": "success",
                   "failed": "failure", "no": "failure"}.get(result)
        if outcome == "failure" or audit_type == "AVC":
            severity = "low"
        process_name = basename(first(pf, "exe", "comm"))
        src_ip = first(pf, "addr")
    elif pf.get("auth_result"):
        category, action = "authentication", "ssh_login"
        outcome = "success" if pf["auth_result"] == "Accepted" else "failure"
        severity = "low" if outcome == "failure" else "info"
    elif pf.get("session_action"):
        category, action, outcome = "session", "session_" + pf["session_action"], "success"
    elif pf.get("session_id"):
        category, action, outcome = "session", "session_created", "success"
    elif (program or "").lower() == "sudo" and command:
        category, action, outcome = "process", "sudo_command", "success"
    elif (program or "").lower() == "cron" and command:
        category, action = "scheduled_task", "cron_job_run"
    elif pf.get("ufw_action"):
        category = "network"
        action = "firewall_" + pf["ufw_action"].lower()
        outcome = "success" if pf["ufw_action"] == "ALLOW" else "failure"
        severity = "info" if outcome == "success" else "low"
    elif pf.get("service") == "imap":
        category, action, outcome = "authentication", "mail_login", "success"
    elif pf.get("smtp_action"):
        category, action = "network", "smtp_" + pf["smtp_action"]
        match = BRACKET_IP.search(pf.get("client") or "")
        src_ip = match.group(1) if match else None
    elif (program or "").lower() in SYSTEM_PROGRAMS:
        category, action = "system", (program or "").lower().replace("/", "_")
    else:
        category, action = "system", "log_message"

    out.update({
        "event_category": category,
        "event_action": action,
        "event_outcome": outcome,
        "severity": severity,
        "audit_type": audit_type,
        "user": clean(rec.get("user")),
        "target_user": clean(pf.get("target_user")),
        "process_name": process_name,
        "process_id": to_int(rec.get("pid")),
        "command_line": command,
        "file_path": first(pf, "name") if audit_type == "PATH" else None,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "source_fields": dict(pf) or None,
    })
    return out


# --- schema conformance ------------------------------------------------------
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
    """Return a record with exactly the schema fields, in schema order."""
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


def dump(record):
    return json.dumps(record, ensure_ascii=False, separators=(",", ":"))


SOURCES = (("windows_json", "windows_events.json", normalize_windows),
           ("linux_text", "linux_events.json", normalize_linux))
totals = [0, 0]
with open(norm_path, "w", encoding="utf-8") as norm, \
        open(quar_path, "w", encoding="utf-8") as quar:
    for source_type, filename, normalize in SOURCES:
        normalized = quarantined = 0
        with open(os.path.join(work_dir, filename), "rb") as fh:
            for line_no, raw in enumerate(fh, 1):
                if not raw.strip():
                    continue
                try:
                    rec = json.loads(raw)
                    if not isinstance(rec, dict):
                        raise ValueError("not a JSON object")
                except ValueError as exc:
                    rec = {"intermediate_file": filename, "intermediate_line": line_no,
                           "raw_line": raw.decode("utf-8", "replace").rstrip("\r\n")}
                    reason = "malformed intermediate JSON: %s" % exc
                else:
                    try:
                        norm.write(dump(conform(normalize(rec))) + "\n")
                        normalized += 1
                        continue
                    except Quarantine as exc:
                        reason = str(exc)
                quarantined += 1
                rec = dict(rec)
                rec["source_type"] = source_type
                rec["quarantine_reason"] = reason
                quar.write(dump(rec) + "\n")
        print("%-16s : normalized %7d  %5d quarantined"
              % (source_type, normalized, quarantined))
        totals[0] += normalized
        totals[1] += quarantined
print("%-16s : normalized %7d  %5d quarantined" % ("total", totals[0], totals[1]))
PY

chmod 644 "$TMP_NORMALIZED" "$TMP_QUARANTINE"
mv -f -- "$TMP_NORMALIZED" "$NORMALIZED"
mv -f -- "$TMP_QUARANTINE" "$QUARANTINE"
trap - EXIT
echo "normalized_events.json written"
echo "quarantine.json  written"
