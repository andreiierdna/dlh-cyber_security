#!/bin/bash
# 10-anomalies_auth.sh - authentication anomalies in the evaluation window.
#
# Usage: ./10-anomalies_auth.sh [output_file]
#   output_file  default: $BASELINE_PKG/anomalies_auth.json
# Reads  $BASELINE_PKG/baseline_summary.json, labeled_events.json
#        $HANDOFF_DIR/context/asset_inventory.json (asset criticality)
# Environment:
#   EVAL_START / EVAL_END  override the evaluation window (ISO 8601 UTC,
#                          end exclusive); 15-baseline_validation.sh uses
#                          them to replay the baseline window
#
# Detectors (thresholds come from baseline_summary.json thresholds):
#   unknown_account            user absent from auth.known_accounts
#   failure_rate_burst         failures from one src_ip in a sliding hour >
#                              max_failures_1h_window x failure_rate_multiplier
#   host_failure_burst         failures against one host in a sliding hour >
#                              that host's baseline peak x failure_rate_multiplier
#                              (catches attacks spread over many source IPs)
#   offhours_login             off-hours login_success by a user whose baseline
#                              logins were all in business hours
#   unusual_logon_source       login_success from a src_zone never seen logging
#                              in to that host in the baseline
#   privilege_escalation_surge > privilege_escalation_surge_min escalations on a
#                              host with zero in the baseline
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
BASELINE_PKG="${BASELINE_PKG:-$HOME/3x01_package/baseline_package}"
OUTPUT="${1:-$BASELINE_PKG/anomalies_auth.json}"

# Severity rubric: base severity per anomaly type. Escalated one level when
# the asset is CRITICAL, and for unknown_account when the account logged in.
SEVERITY_RUBRIC='{"unknown_account": "medium", "failure_rate_burst": "high", "host_failure_burst": "high",
 "offhours_login": "medium", "unusual_logon_source": "medium", "privilege_escalation_surge": "high"}'

command -v python3 > /dev/null || { echo "error: python3 not found" >&2; exit 1; }
for f in baseline_summary.json labeled_events.json; do
    [[ -f $BASELINE_PKG/$f ]] || { echo "error: missing $BASELINE_PKG/$f" >&2; exit 1; }
done

python3 -W error - "$BASELINE_PKG" "$HANDOFF_DIR/context/asset_inventory.json" "$OUTPUT" "$SEVERITY_RUBRIC" << 'PY'
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

pkg, inventory_path, out_path = sys.argv[1:4]
RUBRIC = json.loads(sys.argv[4])
FMT = "%Y-%m-%dT%H:%M:%SZ"
TS_RE = re.compile(rb'"timestamp":"([^"]+)"')
LEVELS = ["low", "medium", "high", "critical"]
AUTH_LABELS = {"login_success", "login_failure", "logout", "account_lockout", "privilege_escalation"}
REF_CAP = 25

with open(os.path.join(pkg, "baseline_summary.json"), encoding="utf-8") as fh:
    SUMMARY = json.load(fh)
TH = {k: v["value"] for k, v in SUMMARY["thresholds"].items()}
AUTH = SUMMARY["auth"]
CRITICALITY = {h["hostname"]: h["criticality"] for h in SUMMARY["host_inventory"]}
if os.path.isfile(inventory_path):
    with open(inventory_path, encoding="utf-8") as fh:
        for asset in json.load(fh).get("assets", []):
            CRITICALITY.setdefault(asset["hostname"].lower(), asset.get("criticality"))
START = os.environ.get("EVAL_START") or SUMMARY["evaluation_window"]["start"]
END = os.environ.get("EVAL_END") or SUMMARY["evaluation_window"]["end"]


def parse_ts(text):
    return datetime.strptime(text, FMT).replace(tzinfo=timezone.utc)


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


def severity(kind, host, extra_steps=0):
    steps = extra_steps + (1 if CRITICALITY.get(host) == "CRITICAL" else 0)
    return LEVELS[min(len(LEVELS) - 1, LEVELS.index(RUBRIC[kind]) + steps)]


def most_common(values):
    counts = Counter(v for v in values if v)
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0] if counts else None


def anomaly(kind, host, key, events, baseline_value, observed_value, extra_steps=0, details=None):
    events = sorted(events, key=lambda e: (e["ts"], e["id"]))
    return {
        "anomaly_id": "AUTH-" + hashlib.sha1(("%s|%s|%s" % (kind, host, key)).encode()).hexdigest()[:10],
        "timestamp": events[0]["ts"],
        "last_timestamp": events[-1]["ts"],
        "host": host,
        "user": most_common(e["user"] for e in events),
        "src_ip": most_common(e["src_ip"] for e in events),
        "anomaly_type": kind,
        "baseline_value": baseline_value,
        "observed_value": observed_value,
        "severity": severity(kind, host, extra_steps),
        "asset_criticality": CRITICALITY.get(host),
        "event_count": len(events),
        "event_refs": [e["id"] for e in events[:REF_CAP]],
        "details": details or {},
    }


def sliding_peak(events):
    """(count, first_index, last_index) of the busiest 1-hour window."""
    events.sort(key=lambda e: (e["ts"], e["id"]))
    stamps = [parse_ts(e["ts"]) for e in events]
    best, j = (0, 0, -1), 0
    for i, ts in enumerate(stamps):
        while ts - stamps[j] >= timedelta(hours=1):
            j += 1
        if i - j + 1 > best[0]:
            best = (i - j + 1, j, i)
    return best


events = []
for rec in iter_window(START, END):
    if rec.get("canonical_label") in AUTH_LABELS:
        events.append({"ts": rec["timestamp"], "id": rec["record_id"], "label": rec["canonical_label"],
                       "host": rec.get("entity_host") or "unattributed", "user": rec.get("user"),
                       "src_ip": rec.get("src_ip"), "src_zone": rec.get("src_zone")})

known = {u.lower() for u in AUTH["known_accounts"]}
per_user = {u["user"].lower(): u for u in AUTH["per_user"]}
bh_start, bh_end = TH["business_hours"]
anomalies = []

# unknown_account
groups = defaultdict(list)
for e in events:
    if e["user"] and e["user"].lower() not in known:
        groups[(e["host"], e["user"])].append(e)
for (host, user), evs in sorted(groups.items()):
    succeeded = any(e["label"] == "login_success" for e in evs)
    anomalies.append(anomaly("unknown_account", host, user, evs,
                             "absent from %d baseline known_accounts" % len(known), len(evs),
                             extra_steps=1 if succeeded else 0,
                             details={"labels": dict(Counter(e["label"] for e in evs)),
                                      "login_succeeded": succeeded}))

# failure_rate_burst (per src_ip) and host_failure_burst (per target host)
failures = [e for e in events if e["label"] == "login_failure"]
ip_limit = TH["max_failures_1h_window"] * TH["failure_rate_multiplier"]
by_ip = defaultdict(list)
for e in failures:
    if e["src_ip"]:
        by_ip[e["src_ip"]].append(e)
for ip, evs in sorted(by_ip.items()):
    count, i, j = sliding_peak(evs)
    if count > ip_limit:
        window = evs[i:j + 1]
        anomalies.append(anomaly("failure_rate_burst", most_common(e["host"] for e in window), ip, window,
                                 ip_limit, count, details={"window_start": window[0]["ts"],
                                                           "window_end": window[-1]["ts"]}))
by_host = defaultdict(list)
for e in failures:
    by_host[e["host"]].append(e)
for host, evs in sorted(by_host.items()):
    peak = AUTH["per_host_max_failures_1h"].get(host, TH["host_failure_default_peak"])
    limit = peak * TH["failure_rate_multiplier"]
    count, i, j = sliding_peak(evs)
    if count > limit:
        window = evs[i:j + 1]
        sources = sorted({e["src_ip"] for e in window if e["src_ip"]})
        anomalies.append(anomaly("host_failure_burst", host, window[0]["ts"], window, limit, count,
                                 details={"baseline_host_peak_1h": peak, "distinct_src_ips": len(sources),
                                          "src_ips": sources[:20], "window_start": window[0]["ts"],
                                          "window_end": window[-1]["ts"]}))

# offhours_login
groups = defaultdict(list)
for e in events:
    if e["label"] != "login_success" or not e["user"]:
        continue
    if bh_start <= int(e["ts"][11:13]) < bh_end:
        continue
    profile = per_user.get(e["user"].lower())
    if profile and profile["business_hours_logins"] > 0 and profile["offhours_logins"] == 0:
        groups[(e["host"], e["user"])].append(e)
for (host, user), evs in sorted(groups.items()):
    anomalies.append(anomaly("offhours_login", host, user, evs, "0 off-hours logins in baseline", len(evs)))

# unusual_logon_source
zones = AUTH["per_host_logon_source_zones"]
groups = defaultdict(list)
for e in events:
    if e["label"] == "login_success" and e["src_zone"] and e["src_zone"] not in zones.get(e["host"], {}):
        groups[(e["host"], e["src_zone"])].append(e)
for (host, zone), evs in sorted(groups.items()):
    anomalies.append(anomaly("unusual_logon_source", host, zone, evs,
                             sorted(zones.get(host, {})), zone, details={"src_zone": zone}))

# privilege_escalation_surge
groups = defaultdict(list)
for e in events:
    if e["label"] == "privilege_escalation":
        groups[e["host"]].append(e)
for host, evs in sorted(groups.items()):
    if AUTH["per_host"].get(host, {}).get("privilege_escalation", 0) == 0 and \
            len(evs) > TH["privilege_escalation_surge_min"]:
        anomalies.append(anomaly("privilege_escalation_surge", host, "surge", evs, 0, len(evs)))

anomalies.sort(key=lambda a: (-LEVELS.index(a["severity"]), -a["event_count"], a["timestamp"], a["anomaly_id"]))
ORDER = ["unknown_account", "failure_rate_burst", "offhours_login", "privilege_escalation_surge",
         "host_failure_burst", "unusual_logon_source"]
counts = Counter(a["anomaly_type"] for a in anomalies)
doc = {
    "generated_by": "10-anomalies_auth.sh",
    "category": "auth",
    "evaluation_window": {"start": START, "end": END, "end_exclusive": True},
    "baseline_version": SUMMARY["version"],
    "thresholds_used": {k: TH[k] for k in ("max_failures_1h_window", "failure_rate_multiplier",
                                           "host_failure_default_peak", "privilege_escalation_surge_min",
                                           "business_hours")},
    "severity_rubric": RUBRIC,
    "counts": {k: counts[k] for k in ORDER},
    "total": len(anomalies),
    "anomalies": anomalies,
}
os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=os.path.basename(out_path) + ".", dir=os.path.dirname(os.path.abspath(out_path)))
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, out_path)

print("evaluation window  : %s -> %s" % (START, END))
for kind in ORDER:
    print("%-26s: %d" % (kind, counts[kind]))
print("total anomalies           : %d" % len(anomalies))
print("%s written" % os.path.basename(out_path))
PY
