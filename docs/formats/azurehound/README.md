<p align="center">
  <a href="../../../README.md"><img src="../../branding/tool2attackforge-logo.png" alt="tool2attackforge" width="240"></a>
</p>

# 🔷 AzureHound → AttackForge

[Back to tool2attackforge](../../../README.md)

[AzureHound](https://github.com/SpecterOps/AzureHound) collects Microsoft Entra ID and Azure relationship data for BloodHound analysis.

## 🧩 Version support and testing

Verified on **2026-12-08** for **tool2attackforge 1.3.1**.

| Item | Supported or verified scope |
| --- | --- |
| Export schema version tested | **Azure schema 5**, plus native `kind`/`data` JSONL wrappers |
| Tool release tested | **Not established**; schema 5 is not the AzureHound application version |
| Source reference | [Pinned AzureHound revision `7f690c6`](https://github.com/SpecterOps/AzureHound/tree/7f690c644869165cbd120d76194ac34d6656bb5c); its application version is injected at build time |
| Validation performed | Synthetic native-shape fixtures for ownership/role records, inventory, empty arrays, malformed wrappers and unsupported kinds |
| Live-version status | No AzureHound collection was run. Other envelope schema versions are rejected; unversioned JSONL is validated by record structure |

Application release numbers, export schema numbers and fixture coverage are
listed separately. A parser test does not certify every release producing a
similar format. See the [project version matrix](../../../README.md#-tool-versions-and-test-coverage)
and [native verification record](../../native-formats.md).

## 🎬 Watch a native-file conversion

![Animated AzureHound sample conversion](../../media/azurehound.gif)

Actual converter output using synthetic native-format data; no live scan or import.
[Static view](../../media/azurehound.png) · [Text transcript](../../media/azurehound.txt).

## 📥 Convert the native output

Use the original **AzureHound JSON** output (`data` and `meta`, type `azure`, schema version 5), or the native **JSONL** wrapper stream containing `kind` and `data`. No manual normalization is needed.

```sh
python3 azurehound2attackforge.py /path/to/azurehound-output.json -o review.json --json-result
```

The reader separates AZ object inventory from relationship records. Known native owner, membership, access-policy, contributor and role-assignment kinds are preserved as **Informational relationship observations**. Empty relationship arrays do not become findings. When available, inventory display names supplement the original target IDs. Principal IDs, role definitions, scope and complete nested payloads stay in evidence.

CVSS remains unassessed. A permission can be legitimate: review the actor, effective scope and business need before assigning risk. This reader does not infer Azure attack paths or reproduce BloodHound analytics. Inventory-only or empty collections return `unknown`, not a clean assessment. Unsupported kinds, malformed wrappers, missing target identities and unsupported schema versions fail explicitly.

For analyzed AD/Entra findings, use [BloodBash → AttackForge](../bloodbash/README.md).

## 🧪 Try the included sample

With [Python 3.15 or newer installed](../../../README.md#-install), run from the repository root:

```sh
python3 azurehound2attackforge.py \
  examples/azurehound/collection.json -o work/demo/azurehound.json
```

Expected: **one grouped ownership observation, two groups**. [Inspect the synthetic input](../../../examples/azurehound/collection.json).
The shared command is equivalent:

```sh
python3 tool2attackforge.py --format azurehound \
  examples/azurehound/collection.json -o work/demo/azurehound.json --json-result
```

The output file is the AttackForge document. `--json-result` prints a separate
status envelope with detected input format, counts, warnings and errors.
Use `--no-group` to retain individual source instances.

## 🔎 Review and import

```sh
python3 -m json.tool work/demo/azurehound.json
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
