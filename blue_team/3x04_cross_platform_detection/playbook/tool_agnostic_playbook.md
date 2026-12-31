# MedDefense Tool-Agnostic Investigation Playbook v1

## Purpose

This playbook is the investigation workflow a Tier 1 analyst runs on any SIEM, from an alert or a lead to a finding in the locked schema. It gives a CLI path and a dashboard or export path for every step, so a platform change does not change the method.

## Scope

Covered: single-incident investigations of authentication abuse, process execution, lateral movement and network egress, on Windows, Linux and network telemetry already normalized by the 3x00 pipeline.

Not covered: live response on endpoints, malware reverse engineering, multi-day threat hunting, and rule authoring (see detection_spec.md).

## Inputs

1. `enriched_events.json` from the 3x00 evidence handoff.
2. `asset_inventory.json` (criticality, data_classification, zone).
3. The 3x01 baseline package (`baseline_summary.json`).
4. The 3x02 detection catalog (Sigma rules, alert queue).
5. The 3x03 triage package (tickets, incidents).
6. `ioc_context.json` (indicator reputation).

An investigation missing any input records which one in its finding.

## Workflow Steps

| # | Step | CLI action | Export / dashboard action |
|---|------|------------|---------------------------|
| 1 | Frame the question | Read the alert or manifest with `jq`: host, window, IPs, techniques | Open the alert; note host, window, KQL from the trace |
| 2 | Scope the evidence | `grep -F` the host or IP, then `jq select()` on window and fields | Set the time picker, type the KQL, sort `@timestamp` ascending |
| 3 | Count and bound | `jq -s 'length'`, first and last timestamp | Read hits_total; expand first and last hit |
| 4 | Build the chain | Filter the event IDs of the technique, order by time, link by process or user | Expand each document of the chain; pivot on `process.name`, `user.name` |
| 5 | Join context | `jq` lookups in asset inventory, zone CIDRs, IOC feed | Read `agent.labels`, `source.zone`; open the inventory when a label is missing |
| 6 | Test the hypothesis | Re-query for the disconfirming event (success after failures, connection after dump) | Same query plus the extra filter; check the field is populated, not null |
| 7 | Map techniques | Keep only techniques the events support | Same; drop trace mappings without evidence |
| 8 | Write the finding | Script writes the schema JSON with actions and event refs | Record the click path as actions, `_id` values as event refs |

## Field Name Translation Table

| Normalized schema | Wazuh field |
|---|---|
| hostname | agent.name |
| src_ip | source.ip |
| dst_ip | destination.ip |
| timestamp | @timestamp |
| event_id | winlog.event_id |
| user | user.name |
| event_ref | _id |
| process_name | process.name |
| raw_message | full_log |
| src_zone | source.zone |

Windows detail fields (Image, TargetImage, GrantedAccess, DestinationIp, PrivilegeList) live under `event_data.*` in the export and under `source_fields.*` in the normalized schema.

## Query Decomposition Rule

Every investigative query is three parts: a filter, an aggregation and a time window. Write them down separately before writing any syntax.

| Part | jq | Sigma | KQL | Lucene |
|---|---|---|---|---|
| Filter | `select(.event_id == 4672 and .hostname == "x")` | `selection:` map, `condition:` | `winlog.event_id:4672 AND agent.name:"x"` | `winlog.event_id:4672 AND agent.name:x` |
| Aggregation | `jq -s 'group_by(.src_ip) \| map(length)'` | `\| count() by src_ip > 5` | Visualization or Discover field count | `aggs` in the `_search` body |
| Time window | `.timestamp >= $s and .timestamp <= $e` | `timeframe:` (aggregation) or runner `--window` | Time picker or `@timestamp >= "..."` | `@timestamp:[s TO e]` |

Hour-of-day filters have no KQL or Lucene operator: spell them as one `@timestamp` range per day.

## Finding Schema

finding_id (scenario_id + "_" + interface), scenario_id, interface (cli or wazuh_export), investigation_start, investigation_end, time_to_first_answer_seconds, actions (ordered, max 20), fields_touched, event_refs, attack_techniques, hypothesis (max 2 sentences), confidence (low, medium or high), created_at. All times ISO 8601 UTC.

## Exit Criteria

An investigation is complete when all of these hold:

1. The scope query, its count and its first and last event are recorded.
2. Every step of the hypothesis cites at least one event ref.
3. The disconfirming query was run and its result is recorded.
4. Asset criticality and data classification of every affected host are known.
5. Each ATT&CK technique is supported by an event, not only by a manifest or trace.
6. Confidence is set, and medium or low confidence names the missing evidence.

## Known Pitfalls

1. A KQL filter on `destination.ip` silently drops auth.log records, which carry no destination, so the anchor export showed 47 flows and no login outcome.
2. Sysmon 10 and 3 documents leave `process.name` or `destination.ip` null; the values sit in `event_data.SourceImage` and `event_data.DestinationIp`.
3. `agent.labels` carries criticality but not data_classification, so PHI status needs an inventory lookup.
4. Exported hits are not in time order; sort before taking first and last.
5. Dashboard traces can contradict their own documents: 48 claimed against 47 returned, and "increasing" bytes_out that actually fell from 31 KB to 8 KB.
6. A brute force spread over 28 minutes never reached 6 failures per source in 120 seconds, so rule 001 and its Wazuh translation both stayed silent.
7. jq 1.6 reserves `$end` and `@tsv` doubles Windows backslashes; use other variable names and `-r` per field.
