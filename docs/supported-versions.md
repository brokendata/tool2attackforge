# Supported inputs and validation

## ðŸ§© Tool versions and test coverage

Verified on **2026-12-08**. These are the versions and input contracts checked
for **tool2attackforge 1.3.1**. Native-reader additions require this release or
newer; they are not included in the 1.3.0 packages.

| Tool | Application version evidence | Export versions / validation |
| --- | --- | --- |
| SpiderFoot | **4.0.0** source reviewed | Correlation files, SQLite and native CLI/import contract tested with fixtures/mocks; no live installation run |
| Burp Suite | **No numbered release validated** | Unversioned synthetic issue XML; HTTP evidence and endpoint grouping tested |
| Prowler | **5.55.0** source reviewed | Native OCSF/ASFF JSON and CSV fixture tests; no live scan/export run |
| PingCastle | **3.4.1.38** real report converted; **4.1.2.0** source reviewed | HealthcheckData XML; 66 real-report rules read, 45 exported, 21 zero-point rules skipped |
| BloodHound / SharpHound | **Collector/application release unverified** | SharpHound export schemas **5 and 6**, JSON/ZIP fixtures; no graph-analysis parity claim |
| AzureHound | **Collector release unverified**; pinned source revision reviewed | Azure export schema **5** and native JSONL wrapper fixtures |
| BloodBash | **1.6.0** export code reviewed | Findings JSON/CSV and SARIF **2.1.0** fixtures; no analyzer run |

Schema **5/6** and SARIF **2.1.0** are format versions, not tool application
versions. Source inspection, fixture tests and real-report conversion are
distinct validation levels. Other application releases are unverified; each
[format walkthrough](../README.md#-choose-a-walkthrough) lists its exact coverage and limits.
The AttackForge tenant/server version and live import compatibility have not
been validated against a numbered release.
