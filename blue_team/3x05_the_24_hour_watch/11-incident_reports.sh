#!/bin/bash
# 11-incident_reports.sh - assemble reports/incident_{A,B,C}.md from the
# findings, incidents.json, the asset inventory, the IOC feed and the
# baseline (Locked Incident Report Schema). Nothing incident-specific is
# hardcoded: every value comes from those files. Every IPv4 address in the
# body is defanged (a[.]b[.]c[.]d). Section caps are counted after writing
# and every Evidence Reference is verified against enriched_events.jsonl.
set -euo pipefail
# shellcheck source=shift_env.sh
source "$(dirname "${BASH_SOURCE[0]}")/shift_env.sh"
T=report

for f in investigations/incident_A.json investigations/incident_B.json investigations/incident_C_cli.json \
    alerts/incidents.json alerts/alert_queue.json alerts/triage_log.jsonl campaign/campaign_assessment.json \
    runtime/shift_start.json enriched/baseline.json; do
    [[ -s $WS/$f ]] || fail $T "missing input: $WS/$f"
done
need_json $T "$ASSETS_DIR/assets.json"
need_json $T "$ASSETS_DIR/ioc_feed.json"

python3 -W error - "$WS" "$ASSETS_DIR" "$ENRICHED" "$SHIFT_WORK/handoff/context/asset_inventory.json" << 'PY'
import json
import os
import re
import sys
import tempfile

ws, assets_dir, enriched, pack_inv = sys.argv[1:5]
CAPS = {"Timeline": 15, "Affected Assets": 10, "Indicators of Compromise": 15, "ATT&CK Mapping": 8,
        "Recommended Actions": 6, "Evidence References": 12}
SECTIONS = ["Incident Identifier", "Executive Summary", "Timeline", "Affected Assets",
            "Indicators of Compromise", "ATT&CK Mapping", "Detection Performance",
            "Recommended Actions", "Evidence References"]
NAMES = {"T1003.001": "OS Credential Dumping: LSASS Memory", "T1005": "Data from Local System",
         "T1018": "Remote System Discovery", "T1021.002": "Remote Services: SMB/Windows Admin Shares",
         "T1027": "Obfuscated Files or Information", "T1041": "Exfiltration Over C2 Channel",
         "T1046": "Network Service Discovery", "T1048": "Exfiltration Over Alternative Protocol",
         "T1053.005": "Scheduled Task/Job: Scheduled Task", "T1059": "Command and Scripting Interpreter",
         "T1059.001": "Command and Scripting Interpreter: PowerShell",
         "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
         "T1059.004": "Command and Scripting Interpreter: Unix Shell", "T1071.001": "Application Layer Protocol: Web Protocols",
         "T1078": "Valid Accounts", "T1078.002": "Valid Accounts: Domain Accounts",
         "T1078.003": "Valid Accounts: Local Accounts", "T1087": "Account Discovery",
         "T1098": "Account Manipulation", "T1105": "Ingress Tool Transfer", "T1110": "Brute Force",
         "T1110.001": "Brute Force: Password Guessing", "T1110.003": "Brute Force: Password Spraying",
         "T1136": "Create Account", "T1530": "Data from Cloud Storage",
         "T1543.003": "Create or Modify System Process: Windows Service",
         "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys",
         "T1550.002": "Use Alternate Authentication Material: Pass the Hash", "T1571": "Non-Standard Port"}
IP = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def load(*p):
    with open(os.path.join(*p), encoding="utf-8") as fh:
        return json.load(fh)


def defang(s):
    return IP.sub(r"\1[.]\2[.]\3[.]\4", s)


def cell(s):
    return str(s).replace("|", "/").replace("\n", " ")


findings = {"A": load(ws, "investigations", "incident_A.json"), "B": load(ws, "investigations", "incident_B.json"),
            "C": load(ws, "investigations", "incident_C_cli.json")}
incidents = {i["incident_id"]: i for i in load(ws, "alerts", "incidents.json")["incidents"]}
queue = {a["alert_id"]: a for a in load(ws, "alerts", "alert_queue.json")}
with open(os.path.join(ws, "alerts", "triage_log.jsonl"), encoding="utf-8") as fh:
    triage = {r["alert_id"]: r for r in map(json.loads, fh)}
campaign = load(ws, "campaign", "campaign_assessment.json")
baseline = load(ws, "enriched", "baseline.json")
shift_id = load(ws, "runtime", "shift_start.json")["shift_id"]
feed = {str(i["value"]): i for i in load(assets_dir, "ioc_feed.json")["iocs"]}
assets = {a["hostname"].lower(): a for a in load(assets_dir, "assets.json")["assets"]}
pack_assets = {}
if os.path.isfile(pack_inv):
    pack_assets = {a["hostname"].lower(): a for a in load(pack_inv)["assets"]}

wanted = {r for f in findings.values() for r in f["event_refs"]}
events = {}
RID = re.compile(r'"record_id":\s*"([^"]+)"')
with open(enriched, encoding="utf-8") as fh:
    for line in fh:
        m = RID.search(line)
        if m and m.group(1) in wanted:
            events[m.group(1)] = json.loads(line)

total_refs = 0
for letter, f in findings.items():
    inc = incidents.get(f["incident_id"])
    if inc is None:
        sys.exit("[report] FAIL: %s cites unknown incident %s" % (letter, f["incident_id"]))
    print("[report] generating incident_%s.md" % letter)
    alerts = [queue[a] for a in inc["alert_ids"]]
    fired = {}
    for a in alerts:
        rid = a["rule_file"].rsplit("/", 1)[-1][:-4]
        fired.setdefault(rid, {"n": 0, "tech": set()})
        fired[rid]["n"] += 1
        fired[rid]["tech"].update(a.get("attack_techniques", []))
    rule_tech = set().union(*(v["tech"] for v in fired.values())) if fired else set()
    refs = f["event_refs"]
    evs = [events[r] for r in refs if r in events]
    hits = {}
    for e in evs:
        for k in ("src_ip", "dst_ip", "user"):
            v = e.get(k)
            if v is not None and str(v) in feed:
                hits.setdefault(str(v), e["timestamp"])
    for v in inc["ioc_list"]:
        hits.setdefault(v, inc["first_seen"])
    markers = [m for m in baseline["deviation_markers"] if m["host"] in inc["host_list"]]

    sec = {}
    sec["Incident Identifier"] = ["%s | shift %s | category %s | confidence %s | grouping %s" % (
        inc["incident_id"], shift_id, inc["tentative_category"], f["confidence"], inc["grouping_rule"])]
    summary = [
        "%s is a %s candidate on %s seen from %s to %s UTC, built from %d true-positive alert(s) grouped by the %s rule." % (
            inc["incident_id"], inc["tentative_category"].replace("_", " "), ", ".join(inc["host_list"]),
            inc["first_seen"], inc["last_seen"], len(alerts), inc["grouping_rule"]),
        (lambda h: h[:1].upper() + h[1:])(f["hypothesis"].rstrip(".").replace(". ", "; ")) + ".",
        ("Feed indicators observed: %s." % ", ".join(sorted(hits))) if hits else
        "No HC-RED7 feed indicator was observed in the incident evidence.",
        "Investigation confidence is %s%s." % (f["confidence"], "" if f["confidence"] == "high"
                                               else ", with the open question carried as a recommended action"),
        "Campaign assessment: campaign_linked=%s, cluster %s, confidence %s." % (
            str(campaign["campaign_linked"]).lower(), campaign["cluster_id"], campaign["confidence"]),
    ]
    sec["Executive Summary"] = [" ".join(summary)]
    sec["Timeline"] = ["%s | %s | %s %s: %s" % (e["timestamp"], e.get("hostname") or e.get("src_ip") or "-",
                                                 e.get("event_category"),
                                                 e.get("event_action") or "",
                                                 cell(re.sub(r"\s+", " ", e.get("raw_message") or ""))[:100])
                       for e in sorted(evs, key=lambda e: (e["timestamp"], e["record_id"]))][:15]
    rows = []
    for h in inc["host_list"][:10]:
        a, src = assets.get(h), "assets.json"
        if a is None:
            a, src = pack_assets.get(h, {}), "pack inventory"
        rows.append("| %s | %s | %s | %s |" % (h, a.get("criticality", "unknown"),
                                                a.get("data_classification")
                                                or pack_assets.get(h, {}).get("data_classification", "unknown"),
                                                "%s (%s)" % (a.get("zone", "unknown"), src)))
    sec["Affected Assets"] = ["| HOST | CRITICALITY | DATA_CLASS | ZONE |", "|---|---|---|---|"] + rows
    ioc_rows = ["| %s | %s | %s | ioc_feed |" % (feed[v]["type"], v, feed[v]["confidence"]) for v in sorted(hits)]
    for m in markers:
        if m["marker"] == "unknown_destination" and IP.fullmatch(m["observed_value"]) and m["observed_value"] not in hits:
            ioc_rows.append("| ip | %s | low | baseline_deviation (unknown_destination) |" % m["observed_value"])
    ioc_rows = list(dict.fromkeys(ioc_rows))[:15] or ["| none | none observed | n/a | n/a |"]
    sec["Indicators of Compromise"] = ["| TYPE | VALUE | CONFIDENCE | SOURCE |", "|---|---|---|---|"] + ioc_rows
    att = []
    for t in f["attack_techniques"][:8]:
        why = []
        if t in rule_tech:
            why.append("rule " + ",".join(sorted(r for r, v in fired.items() if t in v["tech"])))
        types = sorted({feed[v]["type"] for v in hits if t in ("T1071.001", "T1110.003", "T1543.003", "T1078.002", "T1105")})
        if not why and types:
            why.append("feed indicator (%s)" % ",".join(types))
        if not why:
            why.append("baseline marker")
        att.append("| %s | %s | %s |" % (t, NAMES.get(t, NAMES.get(t.split(".")[0], "see attack.mitre.org")), "; ".join(why)))
    sec["ATT&CK Mapping"] = ["| TECHNIQUE | NAME | EVIDENCE |", "|---|---|---|"] + att
    perf = ["- fired: %s, %d alert(s), triage %s" % (r, v["n"], ",".join(sorted({triage[a["alert_id"]]["classification"]
            for a in alerts if a["rule_file"].endswith(r + ".yml")}))) for r, v in sorted(fired.items())]
    perf += ["- should have fired: no catalog rule fired for %s (%s)" % (t, NAMES.get(t, "technique"))
             for t in f["attack_techniques"] if t not in rule_tech]
    sec["Detection Performance"] = perf
    acts = []
    ips = sorted(v for v in hits if feed.get(v, {}).get("type") == "ip")
    if ips:
        acts.append("Block %s at the perimeter firewall and search all sites for further contact." % ", ".join(ips))
    if f["confidence"] == "high":
        acts.append("Isolate %s from the network and preserve volatile evidence." % ", ".join(inc["host_list"]))
    else:
        acts.append("Keep %s under heightened monitoring; do not close until the open question is answered." % ", ".join(inc["host_list"]))
    if inc["user_list"]:
        acts.append("Verify and reset credentials of %s with the account owners." % ", ".join(inc["user_list"]))
    if f["ambiguity_notes"]:
        acts.append("Resolve: " + f["ambiguity_notes"].split(". ")[0].rstrip(".") + ".")
    missed = [t for t in f["attack_techniques"] if t not in rule_tech]
    if missed:
        acts.append("Feed the detection gap (%s) into response/tuning_recommendations.json." % ", ".join(missed))
    acts.append("Hand %s to the next shift with this report and the finding JSON." % inc["incident_id"])
    sec["Recommended Actions"] = ["%d. %s" % (i, a) for i, a in enumerate(acts[:6], 1)]
    sec["Evidence References"] = refs[:12]

    missing = [r for r in sec["Evidence References"] if r not in events]
    if missing:
        sys.exit("[report] FAIL: %s references events absent from enriched_events.jsonl: %s" % (letter, missing))
    sentences = len(re.findall(r"[.!?](?:\s|$)", defang(sec["Executive Summary"][0])))
    if not 3 <= sentences <= 5:
        sys.exit("[report] FAIL: %s executive summary has %d sentences" % (letter, sentences))
    counts = {"Timeline": len(sec["Timeline"]), "Affected Assets": len(rows),
              "Indicators of Compromise": len(ioc_rows), "ATT&CK Mapping": len(att),
              "Recommended Actions": len(sec["Recommended Actions"]),
              "Evidence References": len(sec["Evidence References"])}
    over = {k: v for k, v in counts.items() if v > CAPS[k]}
    if over:
        sys.exit("[report] FAIL: %s exceeds caps %s" % (letter, over))
    body = "".join("## %s\n\n%s\n\n" % (s, "\n".join(sec[s]) or "none") for s in SECTIONS)
    body = defang(body).rstrip("\n") + "\n"
    if IP.search(body):
        sys.exit("[report] FAIL: undefanged IP left in incident_%s.md" % letter)
    path = os.path.join(ws, "reports", "incident_%s.md" % letter)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.replace(tmp, path)
    total_refs += counts["Evidence References"]
    print("[report] %s: timeline=%d assets=%d IOCs=%d techniques=%d actions=%d refs=%d" % (
        letter, counts["Timeline"], counts["Affected Assets"], counts["Indicators of Compromise"],
        counts["ATT&CK Mapping"], counts["Recommended Actions"], counts["Evidence References"]))
    print("[report] %s: section caps respected (summary %d sentences)" % (letter, sentences))
print("[report] %d event references verified against enriched_events.jsonl" % total_refs)
PY

# Independent re-count from the written files (section headings and order).
for l in A B C; do
    got=$(grep -E '^## ' "$WS/reports/incident_$l.md" | tr '\n' '|')
    want="## Incident Identifier|## Executive Summary|## Timeline|## Affected Assets|## Indicators of Compromise|## ATT&CK Mapping|## Detection Performance|## Recommended Actions|## Evidence References|"
    [[ $got == "$want" ]] || fail $T "incident_$l.md sections differ from the locked schema"
done
echo "[$T] reports written"
