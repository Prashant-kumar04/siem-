# Controls Rubric

Rubric version: `2026.07`

Scores are grouped into four categories. Each control has a weight, check method, and remediation statement stored in backend seed data.

## Prevent

| Code | Control | Weight | Method |
|---|---:|---:|---|
| PREV-01 | Multi-factor authentication | 5 | questionnaire + scan |
| PREV-02 | Patch management cadence | 5 | questionnaire + scan |
| PREV-03 | Endpoint protection | 4 | questionnaire + scan |
| PREV-04 | Firewall baseline | 3 | questionnaire + scan |
| PREV-05 | Least privilege | 4 | questionnaire |
| PREV-06 | Security awareness | 2 | questionnaire |

## Detect

| Code | Control | Weight | Method |
|---|---:|---:|---|
| DET-01 | EDR telemetry monitored | 5 | questionnaire + scan |
| DET-02 | Centralized logging | 4 | questionnaire |
| DET-03 | Ransomware-specific detections | 4 | questionnaire |
| DET-04 | Backup monitoring | 3 | questionnaire + scan |
| DET-05 | Alert triage ownership | 3 | questionnaire |
| DET-06 | Threat intelligence updates | 2 | questionnaire |

## Respond

| Code | Control | Weight | Method |
|---|---:|---:|---|
| RESP-01 | Incident response plan | 5 | questionnaire |
| RESP-02 | Ransomware playbooks | 5 | questionnaire |
| RESP-03 | Communication plan | 3 | questionnaire |
| RESP-04 | External response contacts | 3 | questionnaire |
| RESP-05 | Tabletop exercises | 4 | questionnaire |
| RESP-06 | Endpoint isolation | 4 | questionnaire |

## Recover

| Code | Control | Weight | Method |
|---|---:|---:|---|
| REC-01 | Immutable or offline backups | 5 | questionnaire + scan |
| REC-02 | Restore testing | 5 | questionnaire |
| REC-03 | Recovery objectives | 4 | questionnaire |
| REC-04 | Critical asset inventory | 4 | questionnaire |
| REC-05 | Recovery runbooks | 4 | questionnaire |
| REC-06 | Post-incident improvement | 2 | questionnaire |

## Versioning

Do not mutate historical scores when the rubric changes. Add a new `rubric_version`, seed a new control set, and keep old assessments tied to their original version.

