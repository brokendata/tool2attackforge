<p align="center">
  <a href="../../../README.md"><img src="../../branding/tool2attackforge-logo.png" alt="tool2attackforge" width="240"></a>
</p>

# ☁️ Prowler → AttackForge

[Back to tool2attackforge](../../../README.md)

[Prowler](https://github.com/prowler-cloud/prowler) checks cloud environments for security and compliance issues.

## 🧩 Version support and testing

Verified on **2026-12-08** for **tool2attackforge 1.3.1**.

| Item | Supported or verified scope |
| --- | --- |
| Tool version reviewed | **5.55.0** ([package version](https://github.com/prowler-cloud/prowler/blob/4756a6f43e0c8410a5a4ca2d937c37e180e7cf52/pyproject.toml)) |
| Input contract tested | Native OCSF JSON, ASFF JSON and CSV as defined by the inspected output writers |
| Validation performed | Synthetic native-shape fixtures covering nested fields, PASS/FAIL, manual checks, muted/suppressed rows and grouping |
| Live-version status | Prowler 5.55.0 source inspected; no Prowler scan/export run performed. Other releases are unverified |

Application release numbers, export schema numbers and fixture coverage are
listed separately. A parser test does not certify every release producing a
similar format. See the [project version matrix](../../../README.md#-tool-versions-and-test-coverage)
and [native verification record](../../native-formats.md).

## 🎬 Watch a native-file conversion

![Animated Prowler sample conversion](../../media/prowler.gif)

Actual converter output using synthetic native-format data; no live scan or import.
[Static view](../../media/prowler.png) · [Text transcript](../../media/prowler.txt).

## 📥 Convert the native output

Use the original **OCSF JSON**, **ASFF JSON**, or native **CSV** export. Native CSV uses semicolons; comma-delimited exports are also accepted. No flattening step is needed.

```sh
python3 prowler2attackforge.py /path/to/prowler-output.ocsf.json -o review.json --json-result
```

OCSF reads `finding_info`, `status_code`, `status_detail`, `risk_details`, `resources`, `remediation` and `unmapped`. ASFF reads `GeneratorId`, `Compliance`, `Resources`, `Severity` and `Remediation`. CSV reads its native uppercase column names.

Only failed checks are exported. PASS, MANUAL and muted/suppressed rows are skipped; manual checks generate an unassessed-coverage warning. OCSF `status_id` represents finding lifecycle, so it is not used as a PASS/FAIL substitute. Suppressed OCSF findings and suppressed/archived ASFF findings are excluded.

Grouping uses the stable check ID. Titles append `(failed check)` because source check titles can state the desired secure condition. Native descriptions, resource IDs, account/region context, failure evidence, remediation and references are preserved. Prowler severity supplies priority; **CVSS stays unassessed**. An unrecognized check status or missing identity fails rather than creating an Unknown asset finding.

## 🧪 Try the included sample

With [Python 3.15 or newer installed](../../../README.md#-install), run from the repository root:

```sh
python3 prowler2attackforge.py \
  examples/prowler/ocsf.json -o work/demo/prowler.json
```

Expected: **one grouped finding, two resources; one passed check skipped**. [Inspect the synthetic input](../../../examples/prowler/ocsf.json).
The shared command is equivalent:

```sh
python3 tool2attackforge.py --format prowler \
  examples/prowler/ocsf.json -o work/demo/prowler.json --json-result
```

The output file is the AttackForge document. `--json-result` prints a separate
status envelope with detected input format, counts, warnings and errors.
Use `--no-group` to retain individual source instances.

## 🔎 Review and import

```sh
python3 -m json.tool work/demo/prowler.json
```

Review affected assets, complete evidence, priority and references against the
original report. Import using the vulnerability JSON template for your
[AttackForge](https://attackforge.com/) instance; validate its handling of grouped
assets and unassessed CVSS. Conversion does not upload results.
[Field mapping](../../FIELD_MAPPING.md) · [Native coverage and verification](../../native-formats.md).

Legacy flat JSON/CSV finding records remain available for compatibility, with a
warning. They are optional and are not required for native input. Invalid input
returns an error and preserves an existing output file. A zero converted count
never establishes that an environment is secure.
