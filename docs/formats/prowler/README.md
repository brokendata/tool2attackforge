# ☁️ Prowler → AttackForge

[Back to tool2attackforge](../../../README.md)

[Prowler](https://github.com/prowler-cloud/prowler) checks cloud environments for security and compliance issues.
This page covers conversion of existing findings, not tool installation or scanning.

## Watch a conversion

![Animated Prowler sample conversion](../../media/prowler.gif)

The replay uses real converter output and synthetic examples, not a live assessment.
[Static view](../../media/prowler.png) · [Text transcript](../../media/prowler.txt).

## 1. Prepare the input

Use flattened finding JSON or CSV. The converter recognizes common check, resource, risk, evidence and remediation fields. It is not a universal parser for nested vendor or OCSF exports.

Select the findings you intend to report and flatten them into one object per affected resource. Filter passed, informational or suppressed checks according to your assessment: the current converter does **not** filter records by PASS/FAIL status.

| Field aliases | Purpose |
| --- | --- |
| `CheckTitle` | Finding title and grouping key |
| `ResourceUid / ResourceArn / ResourceId` | Affected resource |
| `Severity` | Source priority |
| `Risk / Description` | Finding description |
| `Remediation / Recommendation` | Remediation text |
| `Evidence / StatusExtended` | Supporting detail |
| `CheckID / FindingUniqueId` | Source identifier |
| `References` | Reference URL list |

See the complete [sample JSON](../../../examples/prowler/findings.json).
The sample has two affected assets under the same finding title. All identifiers
and evidence are synthetic.

## 2. Convert the sample

Run from the repository root with Python 3.15 or newer.
[Install instructions](../../../README.md#-install).

```sh
python3 prowler2attackforge.py \
  examples/prowler/findings.json -o work/demo/prowler.json
```

Expected result: **one grouped finding, two assets**. To convert your normalized
file, replace the sample path. The shared command is equivalent:

```sh
python3 tool2attackforge.py --format prowler \
  examples/prowler/findings.json -o work/demo/prowler.json --json-result
```

`--json-result` prints a separate result envelope; the output file stays an
AttackForge document. Source records are grouped by title unless `--no-group`
is supplied. CSV accepts the same aliases; use JSON for nested text, URL lists
and detailed evidence.

## 3. Review the output

```sh
python3 -m json.tool work/demo/prowler.json
```

Confirm that only intended findings were included, that each resource identifier is correct, and that account/region context and per-resource evidence were retained. Findings with the same title are grouped; use --no-group to separate records.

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

If an export produces generic titles or Unknown asset, normalize its field names to the table above. A valid JSON document alone does not prove that its vendor-specific shape was understood.

An empty input list yields `no_findings`; it does not mean the environment is
secure. Invalid records or output errors return an error and preserve an existing
output file. Review sensitive source evidence before sharing exports.
