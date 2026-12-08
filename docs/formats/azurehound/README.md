# 🔷 AzureHound → AttackForge

[Back to tool2attackforge](../../../README.md)

[AzureHound](https://github.com/SpecterOps/AzureHound) collects Microsoft Entra ID and Azure relationship data for analysis in BloodHound.
This page covers conversion of existing findings, not tool installation or scanning.

## Watch a conversion

![Animated AzureHound sample conversion](../../media/azurehound.gif)

The replay uses real converter output and synthetic examples, not a live assessment.
[Static view](../../media/azurehound.png) · [Text transcript](../../media/azurehound.txt).

## 1. Prepare the input

Use flattened, analyst-reviewed findings or relationship records in JSON or CSV. The converter does **not** analyze a raw AzureHound collection or infer vulnerabilities from a cloud graph.

Review the collected permissions and relationships in the appropriate analysis workflow, then prepare one finding record per affected cloud object. Retain tenant context, original object IDs and evidence. No collector execution or graph query is performed here.

| Field aliases | Purpose |
| --- | --- |
| `Name / Title / Finding / Relationship` | Finding title and grouping key |
| `DisplayName / ObjectId` | Affected object label |
| `TenantId` | Tenant context in notes |
| `Severity` | Analyst-reviewed priority |
| `Description / Details` | Finding background |
| `Recommendation / Remediation` | Remediation text |
| `Evidence / proof_of_concept` | Role/permission/relationship evidence |
| `Id / ObjectId` | Original source identifier |
| `References` | Reference URL list |

See the complete [sample JSON](../../../examples/azurehound/findings.json).
The sample has two affected assets under the same finding title. All identifiers
and evidence are synthetic.

## 2. Convert the sample

Run from the repository root with Python 3.15 or newer.
[Install instructions](../../../README.md#-install).

```sh
python3 azurehound2attackforge.py \
  examples/azurehound/findings.json -o work/demo/azurehound.json
```

Expected result: **one grouped finding, two assets**. To convert your normalized
file, replace the sample path. The shared command is equivalent:

```sh
python3 tool2attackforge.py --format azurehound \
  examples/azurehound/findings.json -o work/demo/azurehound.json --json-result
```

`--json-result` prints a separate result envelope; the output file stays an
AttackForge document. Source records are grouped by title unless `--no-group`
is supplied. CSV accepts the same aliases; use JSON for nested text, URL lists
and detailed evidence.

## 3. Review the output

```sh
python3 -m json.tool work/demo/azurehound.json
```

Check tenant and object IDs, effective role scope and the principal involved. The current mapping prefers DisplayName for asset labels: make labels unambiguous across objects and tenants. Confirm that grouped records describe the same condition.

This converter retains legacy source-priority-to-CVSS defaults and emits a
warning. Review the vector and demonstrated impact before importing. An explicit
source vector is syntactically validated; that does not verify its correctness.
References are retained, with generic source defaults where needed.

## 4. Import into AttackForge

Use the vulnerability JSON import supported by your [AttackForge](https://attackforge.com/)
instance. Validate a sample against its current template, including grouped
assets, reference custom fields and CVSS. Conversion prepares the file but does
not upload it. See the [field mapping](../../FIELD_MAPPING.md).

## Troubleshooting

Do not pass a raw collector graph and assume its records are findings. Prepare the flattened records first; resolve duplicate display names before import.

An empty input list yields `no_findings`; it does not mean the environment is
secure. Invalid records or output errors return an error and preserve an existing
output file. Review sensitive source evidence before sharing exports.
