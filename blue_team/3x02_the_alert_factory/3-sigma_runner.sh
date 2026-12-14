#!/bin/bash
# 3-sigma_runner.sh - execute a Sigma rule against a flat NDJSON evidence file.
#
# Usage:
#   3-sigma_runner.sh RULE.yml [EVIDENCE.json] [options]
#   3-sigma_runner.sh --ground-truth
# Options:
#   --dry-run              validate the rule only; prints VALID or the error (exit 1)
#   --count-only           print only the match count
#   --window START,END     evaluate events with START <= timestamp < END (ISO 8601
#                          UTC; plain dates allowed)
#   --preprocess           load correlation primitives (correlation_primitives.json,
#                          built by 8-correlation_primitives.py when missing) so
#                          rules can select on correlation_primitive
#   --fields F1,F2         add these event fields to every match
#   --ground-truth         print the 3x01 ground truth (event_ref -> category) built
#                          from ranked_anomalies.json and labeled_events.json
# Output (default): one JSON object with rule_id, rule_title, level,
#   evidence_path, window, match_count, matches[{timestamp, hostname, event_ref,
#   evidence_hash, ...}], aggregation, unmapped_logsource, execution_time_ms.
#
# Evidence: $HANDOFF_DIR/data/normalized_events.json by default. Records that
# lack canonical_label are joined by record_id with
# $BASELINE_PKG/taxonomy/labeled_events.json, which adds canonical_label,
# entity_host, entity_direction, zones and the cleaned hostname. Original
# source fields (source_fields: Image, LogonType, TargetUserName, ...) are
# flattened to top level so rules can use native Windows names. The joined
# slim copy is cached in $RUNNER_CACHE_DIR (default ~/.cache/meddefense_sigma),
# keyed by file path, size and mtime.
#
# Field resolution: event field, else alias (Computer->hostname,
# EventID->event_id, LogonType->logon_type, TargetUserName/SubjectUserName->user,
# CommandLine->command_line, ParentImage->parent_process_name, Image->process_name,
# SourceIp->src_ip, DestinationIp->dst_ip, DestinationPort->dst_port).
# Runner-computed fields (evaluated only when a rule references them):
#   hour_of_day                 UTC hour of the event
#   baseline_seen               process ran on this host in baseline_process.json
#   baseline_known_destination  dst_ip in the host's baseline destinations
#   baseline_known_port         dst_port in the host's baseline ports
#   shift_hour_match            hour is in the account's privileged-activity hours
#                               observed in the baseline window
#   lateral_movement_allowlist  account listed in risk_register.json
#   clinical_access_whitelist   account listed in risk_register.json
#   correlation_primitive       primitive types the event belongs to (--preprocess)
# Logsource mapping: product windows/linux -> source_type; service security /
# sysmon / powershell -> channel; service auth / auditd / syslog -> linux file;
# category process_creation -> process_start / child_process_spawn labels and
# Linux command records; network_connection -> network categories; firewall;
# registry_set / registry_event -> Sysmon 12-14; file_access -> file labels,
# 4663 and auditd PATH. Unknown keys are reported in unmapped_logsource.
# Detection: maps, lists of maps, keyword lists; modifiers contains, startswith,
# endswith, all, re, cidr, exists, lt, lte, gt, gte; wildcards * and ?; string
# matching is case-insensitive. Condition: and/or/not, parentheses, "1 of X*",
# "all of X*", "them", plus an aggregation "| count([distinct] F) [by G] OP N"
# evaluated over sliding windows of detection.timeframe (or the whole set).
set -euo pipefail
export LC_ALL=C

export HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
export BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
export ASSETS_DIR="${ASSETS_DIR:-$HOME/3x02_assets}"
export RUNNER_CACHE_DIR="${RUNNER_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/meddefense_sigma}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }

python3 -W error - "$SCRIPT_DIR" "$@" << 'PY'
import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import yaml

STARTED = time.monotonic()
SCRIPT_DIR = sys.argv[1]
HANDOFF = os.environ["HANDOFF_DIR"]
PKG = os.environ["BASELINE_PKG"]
ASSETS = os.environ["ASSETS_DIR"]
CACHE_DIR = os.environ["RUNNER_CACHE_DIR"]
CACHE_VERSION = "3"
FMT = "%Y-%m-%dT%H:%M:%SZ"
LEVELS = ("informational", "low", "medium", "high", "critical")
REQUIRED = ("title", "id", "status", "description", "logsource", "detection", "falsepositives",
            "level", "tags")
NAME_RE = re.compile(r"^\d{3}_[a-z0-9_]+\.yml$")
TAG_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
SCHEMA_KEEP = ("record_id", "hostname", "source_type", "source_origin", "source_file", "event_category",
               "event_action", "event_outcome", "action", "severity", "event_id", "channel", "audit_type",
               "user", "user_domain", "target_user", "logon_type", "process_name", "process_id",
               "parent_process_name", "command_line", "file_path", "src_ip", "src_port", "dst_ip",
               "dst_port", "protocol", "bytes_out", "bytes_total", "rule_id", "signature", "src_zone",
               "dst_zone", "canonical_label", "entity_host", "entity_direction")
SKIP_SOURCE_FIELDS = {"message", "UtcTime"}
MAX_TEXT = 2000
ALIASES = {"computer": "hostname", "eventid": "event_id", "logontype": "logon_type",
           "targetusername": "user", "subjectusername": "user", "commandline": "command_line",
           "parentimage": "parent_process_name", "image": "process_name", "sourceip": "src_ip",
           "destinationip": "dst_ip", "destinationport": "dst_port", "user": "user"}
EXEC_LABELS = {"process_start", "child_process_spawn"}
NETWORK_CATEGORIES = {"network", "network_alert", "network_flow"}
FILE_LABELS = {"file_read_sensitive", "file_write_sensitive", "file_permission_change", "file_activity"}


class RuleError(Exception):
    pass


def pkg_file(name, subdir):
    for path in (os.path.join(PKG, subdir, name), os.path.join(PKG, name)):
        if os.path.isfile(path):
            return path
    return None


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def norm_ts(text):
    text = text.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return text + "T00:00:00Z"
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime(FMT)


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


def write_atomic(path, writer):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            writer(out)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# --- evidence cache ------------------------------------------------------------
def labeled_path():
    return pkg_file("labeled_events.json", "taxonomy")


def needs_join(evidence):
    with open(evidence, "rb") as fh:
        for raw in fh:
            if raw.strip():
                return b'"canonical_label"' not in raw
    return False


def cache_file(evidence):
    st = os.stat(evidence)
    parts = [CACHE_VERSION, os.path.realpath(evidence), st.st_size, st.st_mtime_ns]
    lab = labeled_path()
    if lab and needs_join(evidence):
        lst = os.stat(lab)
        parts += [os.path.realpath(lab), lst.st_size, lst.st_mtime_ns]
    key = hashlib.sha1(json.dumps(parts).encode()).hexdigest()[:20]
    return os.path.join(CACHE_DIR, "evidence_%s.ndjson" % key)


def clip(value):
    return value[:MAX_TEXT] if isinstance(value, str) and len(value) > MAX_TEXT else value


def build_cache(evidence, path):
    labels = {}
    lab = labeled_path()
    if lab and needs_join(evidence):
        with open(lab, "rb") as fh:
            for raw in fh:
                if not raw.strip():
                    continue
                rec = json.loads(raw)
                labels[rec["record_id"]] = (rec.get("canonical_label"), rec.get("entity_host"),
                                            rec.get("entity_direction"), rec.get("src_zone"),
                                            rec.get("dst_zone"), rec.get("hostname"))

    def writer(out):
        with open(evidence, "rb") as fh:
            for raw in fh:
                raw = raw.rstrip(b"\r\n")
                if not raw.strip():
                    continue
                rec = json.loads(raw)
                slim = {"timestamp": rec.get("timestamp")}
                for key in SCHEMA_KEEP:
                    value = rec.get(key)
                    if value not in (None, "", [], {}):
                        slim[key] = clip(value)
                extra = rec.get("source_fields")
                if isinstance(extra, dict):
                    for key, value in extra.items():
                        if key in slim or key in SKIP_SOURCE_FIELDS or value in (None, ""):
                            continue
                        if isinstance(value, (dict, list)):
                            continue
                        slim[key] = clip(value)
                joined = labels.get(rec.get("record_id"))
                if joined:
                    label, host, direction, src_zone, dst_zone, hostname = joined
                    for key, value in (("canonical_label", label), ("entity_host", host),
                                       ("entity_direction", direction), ("src_zone", src_zone),
                                       ("dst_zone", dst_zone), ("hostname", hostname)):
                        if value is not None:
                            slim[key] = value
                slim["evidence_hash"] = hashlib.sha256(raw).hexdigest()
                out.write(json.dumps(slim, ensure_ascii=False, separators=(",", ":")) + "\n")
    write_atomic(path, writer)


def iter_events(evidence, start=None, end=None):
    path = cache_file(evidence)
    if not os.path.isfile(path):
        build_cache(evidence, path)
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            ts = line[14:34]
            if (start and ts < start) or (end and ts >= end):
                continue
            yield json.loads(line)


# --- baseline context ----------------------------------------------------------
class Context:
    def __init__(self, evidence, preprocess):
        self.evidence = evidence
        self.preprocess = preprocess
        self._cache = {}

    def lazy(self, key, loader):
        if key not in self._cache:
            self._cache[key] = loader()
        return self._cache[key]

    def summary(self):
        def load():
            path = pkg_file("baseline_summary.json", "baselines")
            if not path:
                raise RuleError("baseline_summary.json not found under $BASELINE_PKG")
            return load_json(path)
        return self.lazy("summary", load)

    def process_baseline(self):
        def load():
            path = pkg_file("baseline_process.json", "baselines")
            data = load_json(path) if path else self.summary()["process"]
            return {h: {p["process"].lower() for p in procs} for h, procs in data["per_host"].items()}
        return self.lazy("process", load)

    def network_baseline(self):
        def load():
            path = pkg_file("baseline_network.json", "baselines")
            data = load_json(path) if path else self.summary()["network"]
            return ({h: set(d) for h, d in data["per_host_destinations"].items()},
                    {h: set(p) for h, p in data["per_host_ports"].items()})
        return self.lazy("network", load)

    def register(self):
        def load():
            path = os.path.join(ASSETS, "risk_register.json")
            if not os.path.isfile(path):
                raise RuleError("risk_register.json not found in $ASSETS_DIR")
            data = load_json(path)
            short = lambda name: name.split("\\")[-1].lower()  # noqa: E731
            return ({short(u) for u in data.get("lateral_movement_allowlist", [])},
                    {short(u) for u in data.get("clinical_access_whitelist", [])})
        return self.lazy("register", load)

    def shifts(self):
        """Hours each account had privileged activity in the baseline window."""
        def load():
            window = self.summary()["baseline_window"]
            key = hashlib.sha1(json.dumps([cache_file(self.evidence), window]).encode()).hexdigest()[:20]
            path = os.path.join(CACHE_DIR, "shifts_%s.json" % key)
            if os.path.isfile(path):
                return {u: set(h) for u, h in load_json(path).items()}
            hours = defaultdict(set)
            for rec in iter_events(self.evidence, window["start"], window["end"]):
                if rec.get("canonical_label") == "privilege_escalation" and rec.get("user"):
                    hours[rec["user"].lower()].add(int(rec["timestamp"][11:13]))
            write_atomic(path, lambda out: json.dump({u: sorted(h) for u, h in sorted(hours.items())}, out))
            return hours
        return self.lazy("shifts", load)

    def primitives(self):
        def load():
            if not self.preprocess:
                return {}
            path = os.environ.get("CORRELATION_PRIMITIVES") or "correlation_primitives.json"
            if not os.path.isfile(path):
                alt = os.path.join(SCRIPT_DIR, "correlation_primitives.json")
                if os.path.isfile(alt):
                    path = alt
                else:
                    helper = os.path.join(SCRIPT_DIR, "8-correlation_primitives.py")
                    subprocess.run([sys.executable, helper, path], check=True, stdout=sys.stderr)
            data = load_json(path)
            return {ref: sorted(types) for ref, types in data.get("event_refs", {}).items()}
        return self.lazy("primitives", load)


def exec_name(rec):
    command = rec.get("command_line")
    if rec.get("source_type") == "linux_text" and isinstance(command, str):
        tokens = command.split()
        while tokens and (tokens[0] == "sudo" or tokens[0].startswith("-") or "=" in tokens[0]):
            tokens.pop(0)
        if tokens:
            return re.split(r"[\\/]", tokens[0])[-1] or None
    return rec.get("process_name")


def host_of(rec):
    return rec.get("entity_host") or (rec.get("hostname") or "").lower() or None


def short_user(rec):
    user = rec.get("user")
    return user.split("\\")[-1].lower() if isinstance(user, str) else None


COMPUTED = {
    "hour_of_day": lambda rec, ctx: int(rec["timestamp"][11:13]),
    "baseline_seen": lambda rec, ctx: (exec_name(rec) or "").lower() in ctx.process_baseline().get(host_of(rec), ())
    if exec_name(rec) else None,
    "baseline_known_destination": lambda rec, ctx: rec["dst_ip"] in ctx.network_baseline()[0].get(host_of(rec), ())
    if rec.get("dst_ip") else None,
    "baseline_known_port": lambda rec, ctx: str(rec["dst_port"]) in ctx.network_baseline()[1].get(host_of(rec), ())
    if rec.get("dst_port") is not None else None,
    "shift_hour_match": lambda rec, ctx: int(rec["timestamp"][11:13]) in ctx.shifts().get(short_user(rec), ())
    if short_user(rec) else None,
    "lateral_movement_allowlist": lambda rec, ctx: short_user(rec) in ctx.register()[0],
    "clinical_access_whitelist": lambda rec, ctx: short_user(rec) in ctx.register()[1],
    "correlation_primitive": lambda rec, ctx: ctx.primitives().get(rec.get("record_id")),
    "exec_name": lambda rec, ctx: exec_name(rec),
}


def make_getter(name, ctx):
    if name in COMPUTED:
        fn = COMPUTED[name]
        return lambda rec: fn(rec, ctx)
    alias = ALIASES.get(name.lower())

    def get(rec):
        value = rec.get(name)
        if value is None and alias:
            value = rec.get(alias)
        return value
    return get


# --- detection compiler --------------------------------------------------------
def glob_regex(text, mode):
    out, i = [], 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(re.escape(text[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    body = "".join(out)
    if mode in ("contains", "endswith"):
        body = ".*" + body
    if mode in ("contains", "startswith"):
        body = body + ".*"
    return re.compile(body, re.IGNORECASE | re.DOTALL)


def to_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def compile_value(value, mods):
    if "exists" in mods:
        return lambda fv: (fv is not None) == bool(value)
    if value is None:
        return lambda fv: fv is None or fv == ""
    if isinstance(value, bool):
        return lambda fv: to_bool(fv) is value
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)

        def cidr(fv):
            try:
                return fv is not None and ipaddress.ip_address(str(fv)) in net
            except ValueError:
                return False
        return cidr
    for op, fn in (("lt", lambda a, b: a < b), ("lte", lambda a, b: a <= b),
                   ("gt", lambda a, b: a > b), ("gte", lambda a, b: a >= b)):
        if op in mods:
            limit = float(value)

            def compare(fv, fn=fn, limit=limit):
                try:
                    return fv is not None and fn(float(fv), limit)
                except (TypeError, ValueError):
                    return False
            return compare
    if "re" in mods:
        rx = re.compile(str(value))
        return lambda fv: fv is not None and rx.search(str(fv)) is not None
    mode = next((m for m in ("contains", "startswith", "endswith") if m in mods), "equals")
    rx = glob_regex(str(value), mode)

    def match(fv):
        if fv is None:
            return False
        if isinstance(fv, list):
            return any(rx.fullmatch(str(v)) for v in fv)
        if isinstance(fv, bool):
            fv = "true" if fv else "false"
        return rx.fullmatch(str(fv)) is not None
    return match


KNOWN_MODS = {"contains", "startswith", "endswith", "all", "re", "cidr", "exists", "lt", "lte", "gt", "gte"}


def compile_field(key, value, ctx, fields):
    name, *mods = key.split("|")
    unknown = set(mods) - KNOWN_MODS
    if unknown:
        raise RuleError("unsupported modifier(s) %s on %s" % (sorted(unknown), name))
    fields.add(name)
    get = make_getter(name, ctx)
    values = value if isinstance(value, list) else [value]
    if not values:
        raise RuleError("empty value list for %s" % name)
    matchers = [compile_value(v, mods) for v in values]
    combine = all if "all" in mods else any
    return lambda rec: combine(m(get(rec)) for m in matchers)


KEYWORD_FIELDS = ("command_line", "signature", "file_path", "process_name")


def compile_selection(name, sel, ctx, fields):
    if isinstance(sel, dict):
        tests = [compile_field(k, v, ctx, fields) for k, v in sel.items()]
        return lambda rec: all(t(rec) for t in tests)
    if isinstance(sel, list) and sel and all(isinstance(x, dict) for x in sel):
        parts = [compile_selection(name, x, ctx, fields) for x in sel]
        return lambda rec: any(p(rec) for p in parts)
    if isinstance(sel, list) and sel and all(isinstance(x, (str, int)) for x in sel):
        rxs = [glob_regex(str(x), "contains") for x in sel]
        return lambda rec: any(rx.fullmatch(str(rec.get(f) or "")) for rx in rxs for f in KEYWORD_FIELDS)
    raise RuleError("selection %s must be a map, a list of maps or a keyword list" % name)


TOKEN_RE = re.compile(r"\(|\)|[A-Za-z_*][A-Za-z0-9_*]*|\d+")


def compile_condition(text, selections):
    tokens = TOKEN_RE.findall(text)
    if "".join(tokens).replace(" ", "") != re.sub(r"\s+", "", text):
        raise RuleError("cannot parse condition: %r" % text)
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take(expected=None):
        tok = peek()
        if tok is None or (expected and tok != expected):
            raise RuleError("condition %r: expected %s, got %s" % (text, expected or "token", tok))
        pos[0] += 1
        return tok

    def names_for(pattern):
        if pattern == "them":
            found = [n for n in selections if not n.startswith("_")]
        else:
            rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
            found = [n for n in selections if rx.match(n)]
        if not found:
            raise RuleError("condition %r: no selection matches %s" % (text, pattern))
        return found

    def factor():
        tok = peek()
        if tok == "not":
            take()
            inner = factor()
            return lambda rec: not inner(rec)
        if tok == "(":
            take()
            inner = expr()
            take(")")
            return inner
        if tok in ("1", "all") and pos[0] + 1 < len(tokens) and tokens[pos[0] + 1] == "of":
            quant = take()
            take("of")
            parts = [selections[n] for n in names_for(take())]
            if quant == "1":
                return lambda rec: any(p(rec) for p in parts)
            return lambda rec: all(p(rec) for p in parts)
        name = take()
        if name not in selections:
            raise RuleError("condition %r references undefined selection %s" % (text, name))
        return selections[name]

    def term():
        left = factor()
        while peek() == "and":
            take()
            right = factor()
            left = (lambda a, b: lambda rec: a(rec) and b(rec))(left, right)
        return left

    def expr():
        left = term()
        while peek() == "or":
            take()
            right = term()
            left = (lambda a, b: lambda rec: a(rec) or b(rec))(left, right)
        return left

    result = expr()
    if peek() is not None:
        raise RuleError("condition %r: unexpected %s" % (text, peek()))
    return result


AGG_RE = re.compile(r"^\s*count\(\s*(?:distinct\s+)?([\w.]*)\s*\)\s*(?:by\s+([\w.]+)\s*)?(>=|<=|==|=|>|<)\s*(\d+)\s*$")
TIMEFRAME_RE = re.compile(r"^(\d+)([smhd])$")
OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b,
       "<=": lambda a, b: a <= b, "=": lambda a, b: a == b, "==": lambda a, b: a == b}


def parse_timeframe(text):
    match = TIMEFRAME_RE.match(str(text).strip())
    if not match:
        raise RuleError("invalid timeframe %r (use e.g. 120s, 5m, 1h)" % text)
    n, unit = int(match.group(1)), match.group(2)
    return timedelta(seconds=n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit])


class Rule:
    def __init__(self, path, ctx):
        self.path = path
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except (OSError, yaml.YAMLError) as exc:
            raise RuleError("YAML error: %s" % exc)
        if not isinstance(doc, dict):
            raise RuleError("rule is not a YAML mapping")
        self.doc = doc
        missing = [k for k in REQUIRED if k not in doc]
        detection = doc.get("detection") if isinstance(doc.get("detection"), dict) else {}
        if "condition" not in detection:
            missing.append("detection.condition")
        if missing:
            raise RuleError("missing required field(s): " + ", ".join(missing))
        try:
            if uuid.UUID(str(doc["id"])).version != 4:
                raise ValueError
        except ValueError:
            raise RuleError("id is not a UUID v4: %s" % doc["id"])
        if doc["level"] not in LEVELS:
            raise RuleError("level must be one of %s" % ", ".join(LEVELS))
        if not isinstance(doc["tags"], list) or not any(TAG_RE.match(str(t)) for t in doc["tags"]):
            raise RuleError("tags must include at least one attack.tXXXX technique tag")
        if not isinstance(doc["falsepositives"], list) or not doc["falsepositives"]:
            raise RuleError("falsepositives must be a non-empty list")
        if not isinstance(doc["logsource"], dict) or not doc["logsource"]:
            raise RuleError("logsource must be a non-empty mapping")
        if not NAME_RE.match(os.path.basename(path)):
            raise RuleError("file name must match NNN_short_name.yml")
        self.fields = set()
        selections = {name: compile_selection(name, sel, ctx, self.fields)
                      for name, sel in detection.items() if name not in ("condition", "timeframe")}
        conditions = detection["condition"]
        conditions = conditions if isinstance(conditions, list) else [conditions]
        self.predicates, self.aggregations = [], []
        for cond in conditions:
            base, _, agg = str(cond).partition("|")
            self.predicates.append(compile_condition(base, selections))
            self.aggregations.append(self.parse_aggregation(agg) if agg.strip() else None)
        self.timeframe = parse_timeframe(detection["timeframe"]) if "timeframe" in detection else None
        if any(self.aggregations) and len(conditions) > 1:
            raise RuleError("aggregation is only supported with a single condition")
        self.logsource = self.compile_logsource(doc["logsource"])

    def parse_aggregation(self, text):
        match = AGG_RE.match(text)
        if not match:
            raise RuleError("unsupported aggregation: %r" % text.strip())
        field, group, op, value = match.groups()
        return {"field": field or None, "by": group, "op": op, "value": int(value)}

    def compile_logsource(self, logsource):
        tests, self.unmapped = [], []
        product = str(logsource.get("product", "")).lower()
        service = str(logsource.get("service", "")).lower()
        category = str(logsource.get("category", "")).lower()
        # product meddefense / service correlation_primitives name the runner's
        # correlation stream: every event, filtered by the rule's selections.
        if product and product != "meddefense":
            source = {"windows": "windows_json", "linux": "linux_text"}.get(product)
            if source:
                tests.append(lambda r, s=source: r.get("source_type") == s)
            else:
                self.unmapped.append("product:" + product)
        if service and service != "correlation_primitives":
            channel = {"security": "security", "sysmon": "sysmon", "powershell": "powershell"}.get(service)
            files = {"auth": "linux/auth.log", "auditd": "linux/audit.log", "syslog": "linux/syslog"}.get(service)
            if channel:
                tests.append(lambda r, c=channel: c in str(r.get("channel") or "").lower())
            elif files:
                tests.append(lambda r, f=files: r.get("source_file") == f)
            else:
                self.unmapped.append("service:" + service)
        if category:
            cats = {
                "process_creation": lambda r: r.get("canonical_label") in EXEC_LABELS or
                (r.get("source_type") == "linux_text" and bool(r.get("command_line"))),
                "network_connection": lambda r: r.get("event_category") in NETWORK_CATEGORIES,
                "firewall": lambda r: r.get("source_type") == "firewall",
                "registry_set": lambda r: r.get("event_id") in (12, 13, 14) and "sysmon" in str(r.get("channel", "")).lower(),
                "registry_event": lambda r: r.get("event_id") in (12, 13, 14) and "sysmon" in str(r.get("channel", "")).lower(),
                "file_access": lambda r: r.get("canonical_label") in FILE_LABELS or r.get("event_id") == 4663 or
                r.get("audit_type") in ("PATH", "SYSCALL"),
            }
            if category in cats:
                tests.append(cats[category])
            else:
                self.unmapped.append("category:" + category)
        return lambda rec: all(t(rec) for t in tests)

    def matches(self, rec):
        return self.logsource(rec) and any(p(rec) for p in self.predicates)


def aggregate(events, agg, timeframe, ctx):
    group_get = make_getter(agg["by"], ctx) if agg["by"] else (lambda rec: None)
    field_get = make_getter(agg["field"], ctx) if agg["field"] else None
    groups = defaultdict(list)
    for rec in events:
        groups[group_get(rec)].append(rec)
    matched, hits = {}, []
    test = OPS[agg["op"]]
    for key in sorted(groups, key=lambda k: str(k)):
        evs = sorted(groups[key], key=lambda r: (r["timestamp"], r.get("record_id", "")))
        stamps = [parse_ts(r["timestamp"]) for r in evs]
        values = Counter()
        left, peak, fired = 0, 0, None
        for right, rec in enumerate(evs):
            if field_get:
                values[field_get(rec)] += 1
            while timeframe is not None and stamps[right] - stamps[left] > timeframe:
                if field_get:
                    old = field_get(evs[left])
                    values[old] -= 1
                    if not values[old]:
                        del values[old]
                left += 1
            metric = len([v for v in values if v is not None]) if field_get else right - left + 1
            if test(metric, agg["value"]):
                peak = max(peak, metric)
                fired = fired or evs[left]["timestamp"]
                for rec_in in evs[left:right + 1]:
                    matched[rec_in.get("record_id")] = rec_in
                last = rec["timestamp"]
        if timeframe is None and evs:
            metric = len({field_get(r) for r in evs} - {None}) if field_get else len(evs)
            if test(metric, agg["value"]):
                for rec_in in evs:
                    matched[rec_in.get("record_id")] = rec_in
                hits.append({"group": key, "metric": metric, "first": evs[0]["timestamp"],
                             "last": evs[-1]["timestamp"]})
            continue
        if fired:
            hits.append({"group": key, "metric": peak, "first": fired, "last": last})
    return list(matched.values()), hits


# --- ground truth --------------------------------------------------------------
def ground_truth(evidence):
    ranked_path = pkg_file("ranked_anomalies.json", "anomalies")
    if not ranked_path:
        raise RuleError("ranked_anomalies.json not found under $BASELINE_PKG")
    st = os.stat(ranked_path)
    key = hashlib.sha1(json.dumps([cache_file(evidence), os.path.realpath(ranked_path), st.st_size,
                                   st.st_mtime_ns]).encode()).hexdigest()[:20]
    path = os.path.join(CACHE_DIR, "ground_truth_%s.json" % key)
    if os.path.isfile(path):
        return load_json(path)
    ranked = load_json(ranked_path)["ranked"]
    refs, specs = {}, []
    for item in ranked:
        if item["item_kind"] != "anomaly":
            continue
        record = item["record"]
        for ref in record["event_refs"]:
            refs[ref] = item["source"]
        if record["event_count"] > len(record["event_refs"]):
            specs.append({"host": record["host"], "start": record["timestamp"], "end": record["last_timestamp"],
                          "category": item["source"], "known": set(record["event_refs"]),
                          "anomaly_id": record["anomaly_id"]})
    labels, candidates = {}, defaultdict(list)
    if specs:
        start = min(s["start"] for s in specs)
        end = max(s["end"] for s in specs)
        end = (parse_ts(end) + timedelta(seconds=1)).strftime(FMT)
        for rec in iter_events(evidence, start, end):
            rid = rec.get("record_id")
            if rid in refs:
                labels[rid] = rec.get("canonical_label")
            for i, spec in enumerate(specs):
                if host_of(rec) == spec["host"] and spec["start"] <= rec["timestamp"] <= spec["end"]:
                    candidates[i].append((rid, rec.get("canonical_label")))
    expanded = 0
    for i, spec in enumerate(specs):
        allowed = {labels.get(r) for r in spec["known"]} - {None}
        for rid, label in candidates[i]:
            if label in allowed and rid not in refs:
                refs[rid] = spec["category"]
                expanded += 1
    summary_path = pkg_file("baseline_summary.json", "baselines")
    doc = {
        "source": ["anomalies/ranked_anomalies.json", "taxonomy/labeled_events.json"],
        "method": "event_refs of every single-source anomaly; anomalies whose event_count exceeds their capped "
                  "event_refs are expanded with events on the same host, inside the anomaly time span, carrying "
                  "the same canonical labels as the referenced events",
        "evaluation_window": load_json(summary_path)["evaluation_window"] if summary_path else None,
        "expanded_refs": expanded,
        "total": len(refs),
        "per_category": dict(sorted(Counter(refs.values()).items())),
        "refs": dict(sorted(refs.items())),
    }
    write_atomic(path, lambda out: json.dump(doc, out))
    return doc


# --- main ----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(prog="3-sigma_runner.sh")
    parser.add_argument("rule", nargs="?")
    parser.add_argument("evidence", nargs="?")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--count-only", action="store_true")
    parser.add_argument("--window")
    parser.add_argument("--preprocess", action="store_true")
    parser.add_argument("--fields", default="")
    parser.add_argument("--ground-truth", action="store_true")
    args = parser.parse_args(sys.argv[2:])
    evidence = args.evidence or os.path.join(HANDOFF, "data", "normalized_events.json")

    if args.ground_truth:
        json.dump(ground_truth(evidence), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    if not args.rule:
        parser.error("a rule file is required")
    ctx = Context(evidence, args.preprocess)
    try:
        rule = Rule(args.rule, ctx)
    except RuleError as exc:
        if args.dry_run:
            print("INVALID: %s" % exc)
            return 1
        raise
    if args.dry_run:
        print("VALID")
        return 0
    if not os.path.isfile(evidence):
        raise RuleError("evidence file not found: %s" % evidence)

    start = end = None
    if args.window:
        try:
            start, end = (norm_ts(p) for p in args.window.split(","))
        except ValueError:
            raise RuleError("--window must be START,END in ISO 8601")
    base = [rec for rec in iter_events(evidence, start, end) if rule.matches(rec)]
    agg = rule.aggregations[0]
    hits = []
    if agg:
        matched, hits = aggregate(base, agg, rule.timeframe, ctx)
    else:
        matched = base
    matched.sort(key=lambda r: (r["timestamp"], r.get("record_id", "")))
    if args.count_only:
        print(len(matched))
        return 0
    extra = [f for f in args.fields.split(",") if f]
    getters = {f: make_getter(f, ctx) for f in extra}
    out = {
        "rule_id": str(rule.doc["id"]),
        "rule_title": rule.doc["title"],
        "rule_file": os.path.basename(args.rule),
        "level": rule.doc["level"],
        "evidence_path": evidence,
        "window": {"start": start, "end": end} if args.window else None,
        "preprocess": args.preprocess,
        "candidate_events": len(base),
        "match_count": len(matched),
        "matches": [dict({"timestamp": r["timestamp"], "hostname": r.get("hostname") or r.get("entity_host"),
                          "event_ref": r.get("record_id"), "evidence_hash": r.get("evidence_hash")},
                         **{f: getters[f](r) for f in extra}) for r in matched],
        "aggregation": {"condition": agg, "timeframe_seconds": rule.timeframe.total_seconds()
                        if rule.timeframe else None, "groups_fired": hits} if agg else None,
        "unmapped_logsource": rule.unmapped,
        "execution_time_ms": int((time.monotonic() - STARTED) * 1000),
    }
    json.dump(out, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


try:
    sys.exit(main())
except RuleError as exc:
    print("error: %s" % exc, file=sys.stderr)
    sys.exit(1)
PY
