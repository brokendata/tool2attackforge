# 🩸 BloodHound → AttackForge

[Back to tool2attackforge](../../../README.md)

[BloodHound](https://github.com/SpecterOps/BloodHound) models identity relationships and attack paths so analysts can investigate access and privilege.
This page covers conversion of existing findings, not tool installation or scanning.

## Watch a conversion

![Animated BloodHound sample conversion](../../media/bloodhound.gif)

The replay uses real converter output and synthetic examples, not a live assessment.
[Static view](../../media/bloodhound.png) · [Text transcript](../../media/bloodhound.txt).

## 1. Prepare the input

Use flattened, analyst-reviewed finding/query/relationship records in JSON or CSV. Raw collector ZIPs, graph node dumps and edge collections are **not** automatically turned into vulnerability findings.

Review the relationship or path in BloodHound, confirm its context, and prepare one finding record per affected object. Preserve the relevant relationship/path evidence and source IDs in the fields below. The converter does not run Cypher queries or assess path exploitability.

| Field aliases | Purpose |
| --- | --- |
| `Name / Title / Query / Finding` | Finding title and grouping key |
| `ObjectName / Target / Principal / Computer` | Affected object |
| `Severity` | Analyst-reviewed priority |
| `Description / Details` | Finding background |
| `Recommendation / Remediation` | Remediation text |
| `Evidence / proof_of_concept` | Relationship or path evidence |
| `Id / ObjectId` | Original finding/object identifier |
| `References` | Reference URL list |

See the complete [sample JSON](../../../examples/bloodhound/findings.json).
The sample has two affected assets under the same finding title. All identifiers
and evidence are synthetic.

## 2. Convert the sample

Run from the repository root with Python 3.15 or newer.
[Install instructions](../../../README.md#-install).

```sh
python3 bloodhound2attackforge.py \
  examples/bloodhound/findings.json -o work/demo/bloodhound.json
```

Expected result: **one grouped finding, two assets**. To convert your normalized
file, replace the sample path. The shared command is equivalent:

```sh
python3 tool2attackforge.py --format bloodhound \
  examples/bloodhound/findings.json -o work/demo/bloodhound.json --json-result
```

`--json-result` prints a separate result envelope; the output file stays an
AttackForge document. Source records are grouped by title unless `--no-group`
is supplied. CSV accepts the same aliases; use JSON for nested text, URL lists
and detailed evidence.

## 3. Review the output

```sh
python3 -m json.tool work/demo/bloodhound.json
```

Verify principal and target identity, relationship direction, scope and business requirements. Graph reachability does not establish a confirmed exploit. Same-titled findings are grouped, with each instance's proof of concept retained.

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

A raw graph export may be valid JSON yet use an unsupported structure. Normalize reviewed findings to the fields above rather than assuming every node or edge is a vulnerability.

An empty input list yields `no_findings`; it does not mean the environment is
secure. Invalid records or output errors return an error and preserve an existing
output file. Review sensitive source evidence before sharing exports.
