# Native format correction and verification

The latest published package is 1.3.0. Native readers and BloodBash integration
are prepared in source as 1.3.1.dev0; the published tag and release assets are
unchanged. No new release or AttackForge import is performed by this work.

## Why this correction is needed

The cached framework archives used generic flat finding adapters for Prowler,
PingCastle, BloodHound and AzureHound. Earlier standalone converter discussions
described direct PingCastle XML and nested Prowler JSON. Those native paths
were not carried into the framework, and documenting manual normalization
did not meet the intended workflow. Original standalone generated scripts were
not recoverable locally; these readers were implemented against inspected
upstream structures, not assumed to be the original implementation.

## Direct input coverage

| Source | Native input | Result semantics |
| --- | --- | --- |
| PingCastle | HealthcheckData XML, namespaces accepted | Positive-point rules grouped by RiskId; domain asset; full rule XML evidence |
| Prowler | OCSF/ASFF JSON and native CSV | Failed checks only; stable check ID grouping, nested resources/remediation/references |
| BloodHound | SharpHound schema 5/6 JSON or ZIP | Selected property, ACL, delegation, session and local-access observations |
| AzureHound | Azure schema 5 JSON and kind/data JSONL | Known relationship wrappers; empty arrays and inventory do not become findings |
| BloodBash | Findings JSON/CSV or SARIF 2.1.0 | Prefer findings_raw, retain evidence, flag missing structured asset identities |
| Burp | Issue XML | Existing direct parser and sanitized HTTP evidence |
| SpiderFoot | Correlation JSON/CSV or SQLite | Existing validated native correlation workflow |

Legacy flat finding JSON/CSV is optional compatibility for the original four
adapters. No external flattening converter is required for the native formats
above. HTML presentation reports, arbitrary graph query exports and OpenGraph
are not silently accepted. Collector ZIPs are read without extraction.

## What is and is not assessed

Native PingCastle, Prowler, SharpHound, AzureHound and BloodBash readers do not
infer CVSS. PingCastle points and BloodBash scores are source heuristics, not
CVSS. Prowler retains reported severity as priority; PingCastle/collector
observations start Informational. Priority is a reporting starting point that
requires assessment, not a verified impact rating.

Collector ingestion is deliberately separate from full graph analysis.
SharpHound observations cover the documented flags and selected edges; it does
not implement DCSync combinations, all ADCS rules or every multi-hop path.
AzureHound imports known relationship records, retaining actors, target IDs,
role definitions and scope as evidence. Legitimate permissions can be present.
Inventory/empty collector output returns unknown rather than a clean result.
BloodBash is an optional external analyzer with a separate importer; it is
neither bundled nor run implicitly.

BloodBash native findings lack structured affected-object identifiers. The
importer retains every raw detail and reports unresolved assets, excluded from
assets_count. An optional assessment_target supplies a scope label only.
High-value inventory is never automatically assigned to all findings.
Its JSON/CSV export code builds reports from global findings; do not assume
that console suppressions or baseline filtering were applied to JSON/CSV.
SARIF entries carrying suppressions are excluded.

## Verified upstream structures

Inspected on 2026-12-08; links pin the inspected revision.

- [PingCastle HealthcheckData and HealthcheckRiskRule](https://github.com/netwrix/pingcastle/blob/e6c076111ec388483434a6eaeab006a26c0f9229/PingCastleCommon/Data/HealthcheckData.cs): DomainFQDN, RiskRules, Points, RiskId, Rationale, Details and ExtraDetails.
- [Prowler OCSF writer](https://github.com/prowler-cloud/prowler/blob/4756a6f43e0c8410a5a4ca2d937c37e180e7cf52/prowler/lib/outputs/ocsf/ocsf.py), [CSV writer](https://github.com/prowler-cloud/prowler/blob/4756a6f43e0c8410a5a4ca2d937c37e180e7cf52/prowler/lib/outputs/csv/csv.py), [ASFF writer](https://github.com/prowler-cloud/prowler/blob/4756a6f43e0c8410a5a4ca2d937c37e180e7cf52/prowler/lib/outputs/asff/asff.py): actual output nesting, semicolon delimiter and check statuses.
- [BloodHound version-6 collector fixtures](https://github.com/SpecterOps/BloodHound/tree/835f62f2546d0f12b43eaf23409192bd458e3ee6/cmd/api/src/services/graphify/fixtures/Version6JSON/raw): Properties, ObjectIdentifier, Aces, delegation and collected result structures; version-5 fixtures inspected as well.
- [AzureHound wrapper](https://github.com/SpecterOps/AzureHound/blob/7f690c644869165cbd120d76194ac34d6656bb5c/cmd/utils.go), [file sink](https://github.com/SpecterOps/AzureHound/blob/7f690c644869165cbd120d76194ac34d6656bb5c/sinks/file.go), [record kinds](https://github.com/SpecterOps/AzureHound/blob/7f690c644869165cbd120d76194ac34d6656bb5c/enums/kind.go): native data/meta envelope, schema 5, kind/data wrappers and nested relationship models.
- [BloodBash report writer](https://github.com/SquidSec/BloodBash/blob/0a7339b6171d9fa4a8150a67dbe3f40195c79894/BloodBash.py#L13469-L13500), [SARIF writer](https://github.com/SquidSec/BloodBash/blob/0a7339b6171d9fa4a8150a67dbe3f40195c79894/BloodBash.py#L13833): findings_raw vs collapsed findings, score/category/details and suppression markers.
- [OCSF lifecycle status definitions](https://github.com/ocsf/ocsf-schema/blob/main/events/findings/finding.json): status_id is not check PASS/FAIL.

No upstream implementation is vendored. Fixtures in this repository are
synthetic; no private report is committed.

## Validation and remaining limits

The original privately supplied PingCastle XML was read locally: 66 rules,
45 positive-point findings, 21 zero-point rules skipped. Only aggregate results
are recorded here; domain identities and source content are not published.
The original standalone source code was not available to prove byte-for-byte
behavioral parity or restore its custom finding narratives.

Unit/integration coverage includes native input structure, namespace handling,
zero findings, incomplete assessment, filtering, stable grouping, complete
evidence, unknown schemas, unsafe ZIPs, source-size bounds, output preservation,
CLI/API/MCP parity and heuristic scores without CVSS inference. Seven CLI demos
use synthetic native files and replay actual local output. No scanners,
collectors, BloodBash analysis run or live AttackForge import were performed.

Current upstream schemas were inspected, but all tool versions, plugin output,
graph inference parity and AttackForge tenant template compatibility remain
unverified. Check the per-format guide for the accepted schema/version range.

