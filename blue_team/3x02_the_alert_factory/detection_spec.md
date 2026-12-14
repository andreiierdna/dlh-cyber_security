# MedDefense Detection Engineering Specification

## Purpose

This document is the contract of the MedDefense detection layer: how rules are written, executed, measured, tuned and ranked. A new detection engineer must be able to add, validate and ship a rule from this page alone.

## Inputs

| Input | Resolved by | Default |
|---|---|---|
| `data/normalized_events.json` (evidence), `context/asset_inventory.json`, `data/enriched_events.json`, `schema/event_schema.json` | `HANDOFF_DIR` | `~/3x00_handoff/evidence_handoff` |
| `baselines/*.json`, `taxonomy/labeled_events.json`, `anomalies/ranked_anomalies.json` | `BASELINE_PKG` | `~/3x01_package/baseline_package` |
| `risk_register.json`, `attack_taxonomy.json` | `ASSETS_DIR` | `~/3x02_assets` |
| Catalog output | `CATALOG_DIR` | `~/3x02_package/detection_catalog` |

## Rule Authoring Standard

- One Sigma YAML rule per file, `rules/sigma/NNN_short_name.yml`, NNN a three-digit incrementing number.
- Required keys: `title`, `id` (UUID v4, never reused), `status`, `description` (threat, data source, response), `logsource`, `detection` with `condition`, `falsepositives` (MedDefense-specific), `level` (informational to critical), `tags`.
- Tags: at least one `attack.tNNNN[.NNN]` technique plus its tactic tag.
- Field names are schema fields (`user`, `src_zone`) or native Windows names (`Image`, `LogonType`); runner-computed fields must be named in the description.

## Execution Model

`3-sigma_runner.sh RULE [EVIDENCE]` interprets the rule directly against NDJSON; no SIEM is involved. It joins each record with its 3x01 label (`canonical_label`, `entity_host`, zones), caches a slim copy, applies the logsource mapping, evaluates selections, modifiers and the condition, then aggregations (`count([distinct] F) by G > N` over a sliding `timeframe`). Baseline-dependent fields (`baseline_seen`, `baseline_known_destination`, `baseline_known_port`, `shift_hour_match`, `hour_of_day`, allowlists) are computed at run time. `--preprocess` loads `correlation_primitives.json` from `8-correlation_primitives.py`, exposing chains as `correlation_primitive`. Windows come from `baseline_summary.json`: days 1-7 baseline, day 8 evaluation, end exclusive (`--window START,END`).

## Quality Thresholds

- Measured per rule: `fp_count` (baseline window plus evaluation matches outside ground truth), `tp_count`, `precision`, `recall`, `f1`.
- Ground truth: event refs of the 3x01 single-source anomalies, expanded over each anomaly's time span.
- Gates: baseline fp ≤ 10 per 7 days (else tune); F1 ≥ 0.7 STRONG, < 0.3 WEAK. A WEAK rule ships only as `status: experimental` with a documented data gap.

## Tuning Protocol

`11-tune_rules.sh` takes every rule above the fp gate, collects user, zone, process, label and origin values of its baseline matches, and greedily excludes the values covering the most false positives until at most 10 remain. Never excluded: values of an evaluation true positive, a value leaving the rule no match in either window, the real `evidence_pack` origin, hosts and IPs. The variant (`rules/sigma/tuned/`, new id, `related: derived`) is accepted only if fp falls below half and tp does not drop; otherwise the original is withheld from the queue.

## Risk Ranking Model

`risk_score` = Σ likelihood × impact (low 1 … critical 4) of the risk register scenarios whose techniques match a rule technique, parent or sub-technique included. `priority_score` = `risk_score` × F1, floored at `risk_score` × 0.1 when F1 is 0. Rules with `risk_score` 0 are ORPHAN: they detect nothing MedDefense ranks as a risk.

## Outputs

`alert_queue.json` is a JSON array, one alert per evaluation-window match of the active rule set (accepted tuned variant, else the original within the fp gate; noisy rules are withheld): `alert_id` (uuid5 of rule id and event ref), `queue_rank`, `generated_at`, `rule_id`, `rule_title`, `rule_level`, `priority_score`, `event_ref`, `event_summary`, `asset_context`, `attack_techniques`, `status: new`, `evidence_hash` (sha256 of the raw record). Same rule, host and user within 60 s merge into one alert. Order: priority desc, timestamp asc. `alert_queue_schema.json` (schema 1.0, locked) is the 3x03 contract: fields may be added in a new version, never renamed or removed.

## Failure Modes

- **Stale cache or package:** the cache is keyed by file size and mtime; copying files with preserved mtimes can serve old events. Symptom: counts unchanged after a new drop. Fix: clear `~/.cache/meddefense_sigma`.
- **Missing label join:** evidence without a 3x01 `labeled_events.json` loses `canonical_label` and zones. Symptom: 0 matches on label or zone rules.
- **Threshold above attacker tempo:** a slow brute force (4 failures per IP per 120 s) never crosses `count() > 5`. Symptom: TP 0 while 3x01 flags the host.
- **Logging gap:** events lack the field a rule needs (Sysmon 13 without `TargetObject`, 4698 without task name). Symptom: 0 matches, or noise that cannot be tuned.
- **Schema drift:** a renamed field silently matches nothing. Symptom: `unmapped_logsource` or a sudden drop to 0.

## Reviewer Checklist

- [ ] `3-sigma_runner.sh RULE --dry-run` prints VALID.
- [ ] File name, UUID v4, technique tag, MedDefense false positives present.
- [ ] Baseline fp measured and ≤ 10, or tuned variant accepted.
- [ ] Evaluation run reviewed: true positives match the intended behavior.
- [ ] Runner-computed fields named in the description.
- [ ] Rule maps to a risk register scenario, or is justified as ORPHAN.
- [ ] Tasks 10-16 rerun, catalog rebuilt, sanity check ok.
