<p align="center">
  <a href="../../../README.md"><img src="../../branding/tool2attackforge-logo.png" alt="tool2attackforge" width="240"></a>
</p>

# 🏰 PingCastle → AttackForge

[Back to tool2attackforge](../../../README.md)

[PingCastle](https://github.com/netwrix/pingcastle) assesses Active Directory security posture and reports risk rules.

## 🧩 Version support and testing

Verified on **2026-12-08** for **tool2attackforge 1.3.1**.

| Item | Supported or verified scope |
| --- | --- |
| Real report version tested | **3.4.1.38**, from the original report's `EngineVersion` |
| Additional source reviewed | **4.1.2.0** ([assembly version](https://github.com/netwrix/pingcastle/blob/e6c076111ec388483434a6eaeab006a26c0f9229/CommonFiles/CommonAssemblyInfo.cs)); source inspection only |
| Input contract tested | Native `HealthcheckData` XML, including namespace-qualified and empty-rule fixtures |
| Validation performed | The 3.4.1.38 report converted 66 rules into 45 positive-point findings; 21 zero-point rules skipped. Synthetic fixtures cover invalid XML and zero findings |
| Live-version status | Report conversion tested; PingCastle was not executed. A real 4.1.2.0 report and other releases remain unverified |

Application release numbers, export schema numbers and fixture coverage are
listed separately. A parser test does not certify every release producing a
similar format. See the [project version matrix](../../../README.md#-tool-versions-and-test-coverage)
and [native verification record](../../native-formats.md).

## 🎬 Watch a native-file conversion

![Animated PingCastle sample conversion](../../media/pingcastle.gif)

Actual converter output using synthetic native-format data; no live scan or import.
[Static view](../../media/pingcastle.png) · [Text transcript](../../media/pingcastle.txt).

## 📥 Convert the native output

Use the original **HealthcheckData XML** report produced by PingCastle. No intermediate JSON conversion is needed. HTML reports are presentation files and are not accepted.

```sh
python3 pingcastle2attackforge.py /path/to/ad_hc_example.test.xml -o review.json --json-result
```

The reader validates the report root, domain, rule IDs and risk points. It reads `RiskRules/HealthcheckRiskRule`, keeps positive-point rules, and groups by `RiskId`. Zero-point rules are skipped. The domain FQDN is the affected asset; complete rule XML, rationale, category/model, engine version and report date remain in evidence.

PingCastle points express its own posture model, **not CVSS**. Native findings start as Informational with CVSS unassessed. Review priority, impact and remediation against the rule and environment before importing. Rules without a descriptive source title use their stable RiskId. Namespace-qualified XML is supported; malformed XML and DTD/entity declarations fail.

## 🧪 Try the included sample

With [Python 3.15 or newer installed](../../../README.md#-install), run from the repository root:

```sh
python3 pingcastle2attackforge.py \
  examples/pingcastle/report.xml -o work/demo/pingcastle.json
```

Expected: **one finding, one domain**. [Inspect the synthetic input](../../../examples/pingcastle/report.xml).
The shared command is equivalent:

```sh
python3 tool2attackforge.py --format pingcastle \
  examples/pingcastle/report.xml -o work/demo/pingcastle.json --json-result
```

The output file is the AttackForge document. `--json-result` prints a separate
status envelope with detected input format, counts, warnings and errors.
Use `--no-group` to retain individual source instances.

## 🔎 Review and import

```sh
python3 -m json.tool work/demo/pingcastle.json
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
