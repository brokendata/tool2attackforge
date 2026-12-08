# 🏰 PingCastle → AttackForge

[Back to tool2attackforge](../../../README.md)

[PingCastle](https://github.com/netwrix/pingcastle) assesses Active Directory security posture and highlights configuration risks.
This page covers conversion of existing findings, not tool installation or scanning.

## Watch a conversion

![Animated PingCastle sample conversion](../../media/pingcastle.gif)

The replay uses real converter output and synthetic examples, not a live assessment.
[Static view](../../media/pingcastle.png) · [Text transcript](../../media/pingcastle.txt).

## 1. Prepare the input

Use a flattened JSON or CSV finding list. Native PingCastle XML/HTML reports are **not** parsed directly.

Review the source report, select the rules you want to report, and prepare one record per affected domain or asset using the fields below. This is an analyst normalization step; no XML-to-JSON extraction helper is included.

| Field aliases | Purpose |
| --- | --- |
| `RuleName / rule_name` | Finding title and grouping key |
| `Domain / Forest / Computer / Host` | Affected domain or asset |
| `Severity` | Analyst-reviewed priority |
| `Description / Rationale / Details` | Finding background |
| `Recommendation / Remediation` | Remediation text |
| `Evidence / proof_of_concept` | Source report detail |
| `RuleId / rule_id` | Original rule identifier |
| `References` | Reference URL list |

See the complete [sample JSON](../../../examples/pingcastle/findings.json).
The sample has two affected assets under the same finding title. All identifiers
and evidence are synthetic.

## 2. Convert the sample

Run from the repository root with Python 3.15 or newer.
[Install instructions](../../../README.md#-install).

```sh
python3 pingcastle2attackforge.py \
  examples/pingcastle/findings.json -o work/demo/pingcastle.json
```

Expected result: **one grouped finding, two assets**. To convert your normalized
file, replace the sample path. The shared command is equivalent:

```sh
python3 tool2attackforge.py --format pingcastle \
  examples/pingcastle/findings.json -o work/demo/pingcastle.json --json-result
```

`--json-result` prints a separate result envelope; the output file stays an
AttackForge document. Source records are grouped by title unless `--no-group`
is supplied. CSV accepts the same aliases; use JSON for nested text, URL lists
and detailed evidence.

## 3. Review the output

```sh
python3 -m json.tool work/demo/pingcastle.json
```

Cross-check rule IDs and affected domains against the original report. PingCastle points are not CVSS scores. Prefer an explicit reviewed Severity field over inferring impact from points. Same-titled rules are grouped, so check that they describe the same condition.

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

Do not rename an XML report to .json. Create a flattened finding list first. Keep unrelated same-titled rules separate with --no-group if necessary.

An empty input list yields `no_findings`; it does not mean the environment is
secure. Invalid records or output errors return an error and preserve an existing
output file. Review sensitive source evidence before sharing exports.
