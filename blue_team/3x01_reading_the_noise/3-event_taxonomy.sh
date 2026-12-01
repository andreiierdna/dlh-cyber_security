#!/bin/bash
# 3-event_taxonomy.sh - map every event to a canonical analytical label.
#
# Reads  $HANDOFF_DIR/data/enriched_events.json
#        $HANDOFF_DIR/context/asset_inventory.json, network_zones.json
# Writes $BASELINE_PKG/event_taxonomy.json  rules grouped per label, the
#                                           ordered rule list, the dataset
#                                           time range used by later tasks
#        $BASELINE_PKG/labeled_events.json  NDJSON = enriched record plus
#          canonical_label   first matching rule's label, or "unlabeled"
#          entity_host       hostname, else the inventory host owning src_ip,
#                            else the one owning dst_ip (network records
#                            carry no hostname)
#          entity_direction  outbound|inbound for network records relative to
#                            entity_host, null otherwise
#
# Rule grammar: {source_type, match: {field: condition}, label}. source_type
# "*" applies to every source. A condition is a literal (equality) or an
# object combining in, in_ci (case-insensitive), not_in, exists, regex
# (case-insensitive). Dotted field names reach into objects
# (source_fields.pam_service). Rules are tried in priority order; the first
# match wins.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
INPUT="$HANDOFF_DIR/data/enriched_events.json"
# Sensitive path prefixes (keep in sync with 7-baseline_file.sh).
SENSITIVE_PATHS=(
    '/etc/shadow' '/etc/gshadow' '/etc/sudoers' '/etc/ssh/' '/etc/passwd' '/etc/group'
    '/var/log/audit/' "C:\\Windows\\System32\\config\\"
    '/opt/meddefense/' '/etc/meddefense/' '/var/lib/meddefense/'
    "C:\\Program Files\\MedDefense\\" "C:\\ProgramData\\MedDefense\\"
)

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in "$INPUT" "$HANDOFF_DIR/context/asset_inventory.json" "$HANDOFF_DIR/context/network_zones.json"; do
    [[ -f $f ]] || { echo "error: not found: $f" >&2; exit 1; }
done
mkdir -p "$BASELINE_PKG"

python3 -W error - "$HANDOFF_DIR" "$BASELINE_PKG" "${SENSITIVE_PATHS[@]}" << 'PY'
import ipaddress
import json
import os
import re
import sys
import tempfile
from collections import Counter

handoff, pkg = sys.argv[1:3]
SENSITIVE = sys.argv[3:]
SRC = os.path.join(handoff, "data", "enriched_events.json")

with open(os.path.join(handoff, "context", "asset_inventory.json"), encoding="utf-8") as fh:
    ASSETS = json.load(fh).get("assets", [])
with open(os.path.join(handoff, "context", "network_zones.json"), encoding="utf-8") as fh:
    ZONES = json.load(fh).get("zones", [])
IP_TO_HOST = {a["ip"]: a["hostname"].lower() for a in ASSETS if a.get("ip") and a.get("hostname")}
HOST_TO_IP = {h: ip for ip, h in IP_TO_HOST.items()}
# Zones covering the whole address space (0.0.0.0/0) are external, plus the
# enrichment fallback "unknown".
EXTERNAL = sorted({z["zone_id"] for z in ZONES
                   if any(ipaddress.ip_network(c, strict=False).prefixlen == 0
                          for c in z.get("cidrs", []))} | {"unknown"})
NETWORK_CATEGORIES = ["network", "network_flow"]
SHELL_PARENTS = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                 "mshta.exe", "rundll32.exe", "regsvr32.exe", "winword.exe", "excel.exe",
                 "outlook.exe", "bash", "sh", "python", "python3", "perl"]

P = "(?:%s)" % "|".join(re.escape(p) for p in SENSITIVE)
LEAD = r"^\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*[\\/])?"
PERM_RE = LEAD + r"(?:chmod|chown|chgrp|setfacl|chattr|icacls|takeown|attrib)(?:\.exe)?\b.*" + P
COPY_TO_RE = (LEAD + r"(?:cp|mv|rsync|scp|install|copy|copy-item|move-item|xcopy|robocopy)(?:\.exe)?\b"
              r".*\s['\"]?" + P + r"\S*\s*$")
WRITE_RE = ("(?:" + LEAD + r"(?:vi|vim|nano|emacs|tee|truncate|rm|visudo|sed\s+-i|set-content|"
            r"add-content|out-file|remove-item|del|echo|printf)(?:\.exe)?\b.*" + P + r")|>>?\s*['\"]?" + P)
READ_RE = (LEAD + r"(?:cat|less|more|head|tail|grep|egrep|zgrep|strings|base64|xxd|od|md5sum|"
           r"sha1sum|sha256sum|tar|zip|scp|rsync|cp|mv|get-content|gc|type|copy-item|copy|findstr)"
           r"(?:\.exe)?\b.*" + P)
PATH_RE = "^" + P


def rule(label, source_type, match):
    return {"label": label, "source_type": source_type, "match": match}


SYSMON = {"regex": "sysmon"}
RULES = [
    # authentication (Windows Security)
    rule("login_success", "windows_json", {"event_id": 4624}),
    rule("login_failure", "windows_json", {"event_id": 4625}),
    rule("logout", "windows_json", {"event_id": {"in": [4634, 4647]}}),
    rule("account_lockout", "windows_json", {"event_id": 4740}),
    rule("privilege_escalation", "windows_json", {"event_id": {"in": [4672, 4648]}}),
    rule("account_change", "windows_json", {"event_id": {"in": [4720, 4722, 4724, 4725, 4726, 4728, 4732, 4756]}}),
    rule("audit_log_cleared", "windows_json", {"event_id": 1102}),
    # authentication (Linux)
    rule("login_success", "linux_text", {"event_action": {"in": ["ssh_login", "mail_login", "user_login"]},
                                         "event_outcome": "success"}),
    rule("login_failure", "linux_text", {"event_action": {"in": ["ssh_login", "user_login", "pam_authentication"]},
                                         "event_outcome": "failure"}),
    rule("logout", "linux_text", {"event_action": {"in": ["session_closed", "session_end", "user_logout"]}}),
    rule("privilege_escalation", "linux_text", {"event_action": "sudo_command"}),
    rule("privilege_escalation", "linux_text", {"event_action": "session_opened",
                                                "source_fields.pam_service": {"in": ["su", "sudo"]}}),
    rule("session_start", "linux_text", {"event_action": {"in": ["session_opened", "session_created", "session_start"]}}),
    # sensitive file access, from command lines (any source) and file paths
    rule("file_permission_change", "*", {"command_line": {"regex": PERM_RE}}),
    rule("file_write_sensitive", "*", {"command_line": {"regex": COPY_TO_RE}}),
    rule("file_write_sensitive", "*", {"command_line": {"regex": WRITE_RE}}),
    rule("file_read_sensitive", "*", {"command_line": {"regex": READ_RE}}),
    rule("file_write_sensitive", "windows_json", {"channel": SYSMON, "event_id": {"in": [2, 11, 15, 23]},
                                                  "file_path": {"regex": PATH_RE}}),
    rule("file_read_sensitive", "linux_text", {"audit_type": "PATH", "file_path": {"regex": PATH_RE}}),
    # processes
    rule("child_process_spawn", "windows_json", {"channel": SYSMON, "event_id": 1,
                                                 "parent_process_name": {"in_ci": SHELL_PARENTS}}),
    rule("process_start", "windows_json", {"channel": SYSMON, "event_id": 1}),
    rule("process_start", "windows_json", {"event_id": 4688}),
    rule("process_stop", "windows_json", {"channel": SYSMON, "event_id": 5}),
    rule("process_stop", "windows_json", {"event_id": 4689}),
    rule("process_access", "windows_json", {"channel": SYSMON, "event_id": {"in": [8, 10]}}),
    rule("image_load", "windows_json", {"channel": SYSMON, "event_id": 7}),
    rule("registry_change", "windows_json", {"channel": SYSMON, "event_id": {"in": [12, 13, 14]}}),
    rule("dns_query", "windows_json", {"channel": SYSMON, "event_id": 22}),
    rule("file_activity", "windows_json", {"channel": SYSMON, "event_id": {"in": [2, 11, 15, 23]}}),
    rule("script_execution", "windows_json", {"event_id": 4104}),
    rule("scheduled_task_change", "windows_json", {"event_id": {"in": [4698, 4699, 4702]}}),
    rule("service_install", "windows_json", {"event_id": {"in": [7045, 4697]}}),
    rule("share_access", "windows_json", {"event_id": {"in": [5140, 5145]}}),
    # Linux operations
    rule("scheduled_job_run", "linux_text", {"event_action": {"in": ["cron_job_run", "cron_test"]}}),
    rule("account_change", "linux_text", {"event_action": {"in": ["user_creation", "user_created", "user_deleted", "group_created"]}}),
    rule("service_change", "linux_text", {"event_category": "service"}),
    rule("network_check", "linux_text", {"event_action": "network_test"}),
    rule("audit_query", "linux_text", {"event_action": "auditd_test"}),
    rule("file_activity", "linux_text", {"event_category": "file"}),
    rule("access_denied", "linux_text", {"audit_type": "AVC"}),
    rule("auth_check", "linux_text", {"event_category": "authentication"}),
    rule("syscall_audit", "linux_text", {"audit_type": {"in": ["SYSCALL", "EXECVE", "PROCTITLE"]}}),
    # network
    rule("network_blocked", "*", {"event_action": {"in": ["firewall_block", "connection_blocked"]}}),
    rule("network_alert", "suricata", {"event_category": "network_alert"}),
    rule("network_connection_outbound", "*", {"event_category": {"in": NETWORK_CATEGORIES},
                                              "src_zone": {"exists": True, "not_in": EXTERNAL},
                                              "dst_zone": {"in": EXTERNAL}}),
    rule("network_connection_inbound", "*", {"event_category": {"in": NETWORK_CATEGORIES},
                                             "src_zone": {"in": EXTERNAL},
                                             "dst_zone": {"exists": True, "not_in": EXTERNAL}}),
    rule("network_connection_internal", "*", {"event_category": {"in": NETWORK_CATEGORIES},
                                              "src_zone": {"exists": True, "not_in": EXTERNAL},
                                              "dst_zone": {"exists": True, "not_in": EXTERNAL}}),
    rule("network_transit", "*", {"event_category": {"in": NETWORK_CATEGORIES},
                                  "src_zone": {"in": EXTERNAL}, "dst_zone": {"in": EXTERNAL}}),
    rule("network_connection_inbound", "linux_text", {"event_action": {"in": ["smtp_connect", "smtp_disconnect"]}}),
    rule("network_connection_unclassified", "*", {"event_category": {"in": NETWORK_CATEGORIES}}),
    rule("system_log", "linux_text", {"event_category": "system"}),
]
for priority, r in enumerate(RULES, 1):
    r["priority"] = priority

REQUIRED_LABELS = ["login_success", "login_failure", "logout", "account_lockout", "privilege_escalation",
                   "process_start", "process_stop", "child_process_spawn",
                   "file_read_sensitive", "file_write_sensitive", "file_permission_change",
                   "network_connection_outbound", "network_connection_inbound", "network_alert",
                   "network_blocked"]
missing = [label for label in REQUIRED_LABELS if label not in {r["label"] for r in RULES}]
if missing:
    sys.exit("error: taxonomy misses required labels: " + ", ".join(missing))


def compile_condition(cond):
    if not isinstance(cond, dict):
        return lambda v: v == cond
    checks = []
    for op, arg in cond.items():
        if op == "in":
            values = set(arg)
            checks.append(lambda v, s=values: v in s)
        elif op == "in_ci":
            values = {a.lower() for a in arg}
            checks.append(lambda v, s=values: isinstance(v, str) and v.lower() in s)
        elif op == "not_in":
            values = set(arg)
            checks.append(lambda v, s=values: v not in s)
        elif op == "exists":
            checks.append(lambda v, want=arg: (v is not None) == want)
        elif op == "regex":
            rx = re.compile(arg, re.IGNORECASE)
            checks.append(lambda v, r=rx: isinstance(v, str) and r.search(v) is not None)
        else:
            sys.exit("error: unknown condition operator: " + op)
    return lambda v: all(check(v) for check in checks)


def getter(path):
    parts = path.split(".")
    if len(parts) == 1:
        return lambda rec, k=path: rec.get(k)

    def get(rec):
        value = rec
        for part in parts:
            if not isinstance(value, dict):
                return None
            value = value.get(part)
        return value
    return get


COMPILED = {}
for r in RULES:
    tests = [(getter(f), compile_condition(c)) for f, c in r["match"].items()]
    COMPILED.setdefault(r["source_type"], []).append((r["priority"], r["label"], tests))
ORDERED = {}


def rules_for(source_type):
    if source_type not in ORDERED:
        merged = COMPILED.get(source_type, []) + (COMPILED.get("*", []) if source_type != "*" else [])
        ORDERED[source_type] = sorted(merged, key=lambda item: item[0])
    return ORDERED[source_type]


def label_of(rec):
    for _, label, tests in rules_for(rec.get("source_type")):
        if all(check(get(rec)) for get, check in tests):
            return label
    return "unlabeled"


def entity(rec):
    host = rec.get("hostname")
    src, dst = rec.get("src_ip"), rec.get("dst_ip")
    is_network = rec.get("event_category") in ("network", "network_alert", "network_flow")
    if host:
        host = host.lower()
        if not is_network:
            return host, None
        own_ip = HOST_TO_IP.get(host)
        return host, "inbound" if own_ip and dst == own_ip and src != own_ip else "outbound"
    if src in IP_TO_HOST:
        return IP_TO_HOST[src], "outbound" if is_network else None
    if dst in IP_TO_HOST:
        return IP_TO_HOST[dst], "inbound" if is_network else None
    return None, None


counts = Counter()
first = last = None
total = 0
out_path = os.path.join(pkg, "labeled_events.json")
fd, tmp = tempfile.mkstemp(prefix="labeled_events.json.", dir=os.path.abspath(pkg))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as out, open(SRC, "rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            rec = json.loads(raw)
            total += 1
            label = label_of(rec)
            counts[label] += 1
            rec["canonical_label"] = label
            rec["entity_host"], rec["entity_direction"] = entity(rec)
            ts = rec.get("timestamp")
            if isinstance(ts, str):
                first = ts if first is None or ts < first else first
                last = ts if last is None or ts > last else last
            out.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, out_path)
except BaseException:
    os.unlink(tmp)
    raise

labels = {}
for r in RULES:
    labels.setdefault(r["label"], {"rules": []})["rules"].append(
        {"priority": r["priority"], "source_type": r["source_type"], "match": r["match"], "label": r["label"]})
taxonomy = {
    "version": "1.0",
    "evaluation": "rules are evaluated in ascending priority; the first matching rule sets canonical_label; "
                  "records matching no rule are labeled unlabeled",
    "rule_grammar": {
        "source_type": "exact source_type, or * for any source",
        "match": "field -> literal (equality) or condition object; all fields must match",
        "operators": {"in": "value in list", "in_ci": "case-insensitive in", "not_in": "value not in list",
                      "exists": "true if value is not null", "regex": "case-insensitive regex search"},
        "fields": "dotted paths reach into objects, e.g. source_fields.pam_service",
    },
    "sensitive_path_prefixes": SENSITIVE,
    "external_zones": EXTERNAL,
    "dataset": {"source": "data/enriched_events.json", "records": total,
                "first_event": first, "last_event": last},
    "required_labels": REQUIRED_LABELS,
    "labels": labels,
    "rules": [{"priority": r["priority"], "source_type": r["source_type"], "match": r["match"],
               "label": r["label"]} for r in RULES],
    "label_counts": dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))),
}
tax_path = os.path.join(pkg, "event_taxonomy.json")
fd, tmp = tempfile.mkstemp(prefix="event_taxonomy.json.", dir=os.path.abspath(pkg))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(taxonomy, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, tax_path)

print("taxonomy rules         : %d" % len(RULES))
print("records labeled        : %d" % (total - counts["unlabeled"]))
print("records unlabeled      : %d" % counts["unlabeled"])
print("canonical label distribution (top 10):")
for label, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]:
    print("  %-26s %d" % (label, n))
print("event_taxonomy.json written")
print("labeled_events.json written")
PY
