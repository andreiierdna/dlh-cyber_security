# MedDefense SOC Triage Methodology

## Classification Taxonomy

- **true_positive**: the rule fired on malicious or policy-violating activity (012 medical_segment_egress to a malicious C2 IP).
- **false_positive**: the rule fired on authorized activity it should not match (007 on an approved update CDN).
- **benign**: the behavior happened but carries no security meaning; patterns: single_fail_then_success, dhcp_renewal, ntp_drift_under_threshold (< 500 ms), perimeter_smb_block, low_priority_isolated (002 logon with no other alert on the host).
- **escalated**: handed to Tier 2 before a verdict is possible because the evidence lives outside the shift's files (010 credential chain on an account Tier 1 cannot verify).

## Priority Ordering Rule

Work the highest `priority_score` first; ties by oldest `event_summary.timestamp`. Overrides jump the queue: asset `criticality` CRITICAL with PHI/PCI data, any malicious `ioc_hits`, any alert grouped with a true positive. A low-band alert grouped with other alerts is never closed alone.

## Evidence Requirement

- true_positive: `event_ref` plus the violating field (`dst_ip`, `process_name`, `src_zone`) and its baseline or IOC fact.
- false_positive: `event_ref` plus the matched signature field (`user`, `src_ip`, `process_name`) and `fp_reason`.
- benign: `event_ref` plus the benign pattern and its field (`event_action`, `event_outcome`).
- escalated: every `event_ref` reviewed and the missing context.

## Escalation Criteria

- `ioc_hits[].reputation == malicious`
- `priority_band in (critical, high) and baseline_deviation.violated`
- `asset.criticality == CRITICAL and asset.data_classification in (PHI, PCI)`
- `incident confidence == high_confidence and asset.criticality in (CRITICAL, HIGH)`
- `incident rule categories >= 2 and asset.data_classification in (PHI, PCI)`
- unknown `src_ip` on a CRITICAL/HIGH host the account never used

## SLA

- critical: 15 minutes
- high: 30 minutes
- medium: 60 minutes
- low: 24 hours (same day)

## Documentation Standard

- [ ] ticket_id (deterministic from alert_id)
- [ ] alert_id
- [ ] classification
- [ ] justification naming field and value
- [ ] evidence_refs (at least one enriched event)
- [ ] ioc_hits
- [ ] attack_techniques from the rule
- [ ] recommended_action (close, escalate_tier2, monitor, tune_rule)
- [ ] analyst_time_seconds
- [ ] created_at (ISO 8601 UTC)
