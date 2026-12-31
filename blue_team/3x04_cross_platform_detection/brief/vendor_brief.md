# MedDefense SIEM Interface Evaluation Brief

## Purpose

This brief tells Dr. Morales which investigation interface MedDefense should adopt as the primary analyst surface, based on incidents investigated on our own network. Every figure comes from `comparison/workflow_comparison.json` and `comparison/tradeoff_table.json` in this package.

## Evaluation Methodology

Four incidents from the primary evidence pack were each investigated twice: a known anchor (SSH brute force on db-patient-01) and three scenarios (credential theft on clin-ws-12, off-hours privileged logon on clin-ws-07, medical IoT egress from med-mri-02). One pass used the CLI pipeline, the other the Wazuh export, giving eight findings in one locked schema.

Each script recorded wall-clock time to the first answer, every command or click step as an action, the fields touched and the event references. Export time covers reading exported results, not browser clicking, which the traces estimate at 225 seconds per scenario. Three Sigma rules were translated to Wazuh XML, and four questions were expressed in jq, Sigma, KQL and Lucene.

## Findings Summary

| Metric (4 findings each) | CLI | Wazuh export |
|---|---|---|
| Time to first answer, total | 16 s | 5 s |
| Time to first answer, median | 4 s | 1 s |
| Actions, total | 28 | 38 |
| Fields touched, total | 48 | 47 |
| Event references, total | 110 | 62 |
| Confidence high / medium | 3 / 1 | 2 / 2 |

The export answered first in three scenarios (anchor -6 s, A -3 s, B -2 s), tied in C, and needed 2 to 3 more actions in every scenario. The trade-off table counts 4 export advantages and 8 CLI advantages. All three translated rules are well formed and reproduce the Sigma counts, and all four query comparisons agree.

## Strengths and Weaknesses per Interface

**Wazuh export.** Its strength is speed to a pre-filtered hit set: TA-01, TA-04 and TA-06 (filter_bar_efficiency) give it the first answer in three of four scenarios. Context it indexes is free: in scenario C, `source.zone` arrived in the document while the CLI joined zone CIDRs (TA-11, native_field_surface). Its weakness is that it only shows what the query selected and the indexer populated. The anchor KQL on `destination.ip` dropped every auth.log record, so the export could not confirm the root login (TA-02). `process.name` and `destination.ip` were null in Sysmon documents (TA-05, TA-07). Data classification needed an inventory fallback (TA-08). Three of four traces contradicted their own documents (TA-03, TA-09, TA-12).

**CLI pipeline.** Its strength is reach and reproducibility. One jq scope reached firewall flows and auth.log together and confirmed the anchor compromise with high confidence (TA-02). The normalized schema carried fields the export left empty (TA-05, TA-07). Asset and IOC context joined in one command (TA-08, TA-10). Every result is recomputed from evidence, which caught all three trace discrepancies (TA-03, TA-09, TA-12). Its weaknesses are a slower first answer, from scanning a 400 MB file (+2 to +6 s), and dependence on analysts who can write jq.

## Recommendation

MedDefense should adopt the CLI pipeline as the primary analyst surface, because it produced the higher-confidence answer whenever the two interfaces disagreed. The Wazuh dashboard or export should be used as the secondary surface for first-look triage of single-host alerts whose context fields are indexed, and for analysts without CLI training.

## Operational Risks of Being Wrong

Estimates assume 30 investigations per week, with the observed rate of each problem across our four scenarios.

1. **Scoped queries drop evidence.** The anchor export lost its login outcome (1 of 4). At 15 minutes of rework each: about 1.9 analyst hours per week.
2. **Missing context fields.** Two of four export investigations needed context the documents lacked. At 5 minutes per lookup: about 1.3 hours per week.
3. **Trace drift.** Three of four traces contradicted their documents. Verification at 5 minutes each: about 1.9 hours per week, or an unverified error reaching compliance.
4. **CLI-only staffing.** If the script maintainers leave, upkeep and training cost about 4 hours per week until a second analyst is fluent.
5. **Interface-independent gap.** Rule 001 and its Wazuh translation both missed the slow anchor brute force (at most 4 failures per source in 120 seconds, threshold 6).

## Security+ 4.7 Considerations

Scripted automation gives the CLI efficiency and repeatable scaling across 339,882 events at no licence cost, while a dashboard lowers training complexity for occasional users. Both carry technical debt: the CLI in fourteen maintained scripts, the dashboard in index mappings that silently leave fields null, so the recommendation keeps the debt where it can be tested.

## Next Steps

1. Detection engineering: replace rule 001's 6-in-120-seconds threshold with a per-target count over 30 minutes, retest on the anchor, and load the three Wazuh XML rules into wazuh-logtest on a manager.
2. Detection engineering: index `data_classification` into `agent.labels` and map Sysmon `SourceImage` and `DestinationIp` into `process.name` and `destination.ip`.
3. Compliance: file this package with MANIFEST.json hashes in the audit folder and cite the eight findings as the evaluation evidence.
4. SOC manager: train a second analyst on the CLI pipeline and the playbook before the audit.
5. SOC manager: require any dashboard trace cited in a report to be checked against its documents first.
