# AttackForge field mapping and quality contract

This is the inherited local import profile. Original tenant templates and sample
imports have not been reverified for this review revision; confirm compatibility
with the intended AttackForge instance before import.

| AttackForge field | Rule |
|---|---|
| `title` | Human-readable source check, rule, or issue name |
| `affected_asset` | All grouped asset names, newline separated |
| `priority` | `Critical`, `High`, `Medium`, `Low`, or `Informational` |
| `severity` | Independent impact rating from 1–10; never a duplicate CVSS score |
| `likelihood_of_exploitation` | Independent likelihood rating from 1–10 |
| `description` | Finding background/details only; scanner bookkeeping is excluded |
| `attack_scenario` | Source risk/impact where available, otherwise a source-aware scenario |
| `remediation_recommendation` | Source remediation only; reference lists are removed |
| `proof_of_concept` | Source evidence, reproduction detail, status detail, or validation steps |
| `cvss_v3.1_vector` | Native PingCastle/Prowler/graph/BloodBash: unassessed (empty). SpiderFoot: empty unless justified by cvss_rationale. Burp and optional legacy flat inputs retain prior inference. Supplied 3.0 base vectors normalize to 3.1 |
| `custom_fields.references` | Supplied URL references preserved; defaults fill missing references under the exact tenant field key `references` |
| `affected_assets[].custom_fields.finding_types` | Exact tenant option value supplied by `--testing-type`; Burp defaults to `web_application` |
| `import_source` | Source module name |
| `import_source_id` | Stable source check/rule/plugin identifier when available |

## Module coverage

| Format | Title | Asset | Source detail retained | Testing type |
|---|---|---|---|---|
| Burp | Issue name | Application host; endpoint locations become asset components | confidence, issue type, instance detail, HTTP evidence, source CVSS, source references | `web_application` |
| SpiderFoot | Correlation rule | Explicit or linked-event assets; noted target/unresolved fallback | full raw rows, linked events scoped to scan, risk, logic, row/rule/scan IDs | use `--testing-type` if applicable |
| Prowler | Check title/ID | resource UID/ARN/account | risk, remediation, evidence/status, account, region, service | use configured cloud option via `--testing-type` |
| PingCastle | Rule name/ID | domain/forest/computer | rationale, recommendation, score, domain | use configured internal/AD option via `--testing-type` |
| BloodHound | Finding/query/relationship | target/principal/object | description, evidence, object ID, domain | use configured internal/AD option via `--testing-type` |
| AzureHound | Finding/relationship/kind | display name/object/tenant | description, evidence, object ID, tenant | use configured cloud option via `--testing-type` |

Testing-type values are tenant-defined select values. The converter does not
invent values for non-Burp modules; pass the exact configured value.

## Native readers added after 1.3.0

PingCastle groups positive-point XML rules by RiskId and uses DomainFQDN as the
asset. Prowler groups failures by native check ID. SharpHound and AzureHound
emit selected informational observations with complete source evidence.
BloodBash groups analyzed findings by category and prefers findings_raw over
collapsed summaries. Its score maps to priority (9–10 Critical, 7–<9 High,
4–<7 Medium, >0–<4 Low, 0 Informational), never CVSS. Native BloodBash reports
lack structured affected-object identifiers: unresolved labels are excluded from
assets_count. assessment_target is an optional user-supplied scope label.
See [native coverage](native-formats.md) for exact boundaries.
