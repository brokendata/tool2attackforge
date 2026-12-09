<p align="center">
  <a href="../../../README.md"><img src="../../branding/tool2attackforge-logo.png" alt="tool2attackforge" width="240"></a>
</p>

# 🦑 BloodBash → AttackForge

[Back to tool2attackforge](../../../README.md)

[BloodBash](https://github.com/SquidSec/BloodBash), by SquidSec, is an offline
SharpHound/AzureHound analyzer. It builds a graph and reports heuristic AD/Entra
findings and attack paths without requiring a BloodHound server.

## 🧩 Version support and testing

Verified on **2026-12-08** for **tool2attackforge 1.3.1**.

| Item | Supported or verified scope |
| --- | --- |
| Tool version reviewed | **1.6.0** ([package version](https://github.com/SquidSec/BloodBash/blob/0a7339b6171d9fa4a8150a67dbe3f40195c79894/pyproject.toml)) |
| Input contract tested | Native findings JSON (`findings_raw` preferred), CSV and SARIF **2.1.0** |
| Validation performed | Synthetic export fixtures for raw/collapsed rows, source priority, unresolved assets, SARIF suppression and CLI/API/MCP equivalence |
| Live-version status | BloodBash 1.6.0 export code inspected; its analyzer was not executed. Other releases are unverified; SARIF 2.1.0 is a format version |

Application release numbers, export schema numbers and fixture coverage are
listed separately. A parser test does not certify every release producing a
similar format. See the [project version matrix](../../../README.md#-tool-versions-and-test-coverage)
and [native verification record](../../native-formats.md).

## 🎬 Watch a conversion

![BloodBash native findings conversion](../../media/bloodbash.gif)

Actual converter output with synthetic native-export data.
[Static view](../../media/bloodbash.png) · [Transcript](../../media/bloodbash.txt).

## 📥 Export findings from BloodBash

Use the tool's own JSON export, which includes complete `findings_raw` rows:

```sh
bloodbash /path/to/collector.zip --all --export json
```

This writes `bloodbash.json` in the current directory. It works with supported
SharpHound or AzureHound collections. Follow the upstream installation and
analysis instructions; tool2attackforge reads the result and does not execute
or bundle BloodBash. Selected checks, `--fast`, collector coverage and upstream
heuristics determine what the report contains.

## 🔁 Convert the native export

```sh
python3 bloodbash2attackforge.py bloodbash.json -o review.json --json-result
```

Native findings **JSON, CSV and SARIF 2.1.0** are accepted. JSON `findings_raw`
is preferred over the collapsed `findings` table. CSV and older JSON reports
without raw findings produce a warning about lost per-instance detail. SARIF
imports retain ATT&CK references and exclude suppressed results. This importer
accepts findings reports, not `--export-bh` graph exports or arbitrary task CSVs.

BloodBash's score maps to priority: 9–10 Critical, 7–<9 High, 4–<7 Medium,
>0–<4 Low, 0 Informational. **It is not a CVSS score.** CVSS remains unassessed.
Grouping uses the category, with every original detail row retained as evidence.
Use `--no-group` for one output finding per source row.

## 🎯 Resolve affected assets

The verified native report contains category, score and narrative details;
it does not supply structured affected-principal/resource IDs. The importer
preserves this evidence and uses an explicit unresolved-asset label, excluded
from `assets_count`. It does not extract identities by guessing from prose or
assign every high-value target to every finding.

Optionally name the assessed scope explicitly:

```sh
python3 bloodbash2attackforge.py bloodbash.json -o review.json \
  --assessment-target example.test --json-result
```

This records your domain/tenant/scope label. It does not claim that BloodBash
identified that scope as each finding's affected object. Resolve the actual
principals/resources from the evidence before importing into AttackForge.

## 🧪 Try the included sample

From the repository root with [Python 3.15 or newer](../../../README.md#-install):

```sh
python3 bloodbash2attackforge.py \
  examples/bloodbash/report.json -o work/demo/bloodbash.json
```

Expected: **one grouped finding, two evidence rows, zero resolved assets**.
The equivalent shared command is `python3 tool2attackforge.py --format bloodbash`.
The Python/MCP request uses `source: "bloodbash"`, `input` and optional
`assessment_target`. [Synthetic report](../../../examples/bloodbash/report.json).

## 🔎 Review and import

Review heuristic results against the collection and environment, including
suppression/baseline behavior in the upstream version. The report does not
attest which checks completed: an empty report returns `unknown`. No findings
are uploaded automatically. Confirm affected objects, priorities, evidence and
unassessed CVSS against your [AttackForge](https://attackforge.com/) template.

[Native coverage and source verification](../../native-formats.md) ·
[Direct BloodHound collector import](../bloodhound/README.md) ·
[Direct AzureHound collector import](../azurehound/README.md).
