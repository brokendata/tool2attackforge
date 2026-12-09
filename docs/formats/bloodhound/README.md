<p align="center">
  <a href="../../../README.md"><img src="../../branding/tool2attackforge-logo.png" alt="tool2attackforge" width="240"></a>
</p>

# 🩸 BloodHound → AttackForge

[Back to tool2attackforge](../../../README.md)

[BloodHound](https://github.com/SpecterOps/BloodHound) models identity relationships and attack paths for access and privilege analysis.

## 🧩 Version support and testing

Verified on **2026-12-08** for **tool2attackforge 1.3.1**.

| Item | Supported or verified scope |
| --- | --- |
| Export schema versions tested | **SharpHound JSON schema 5 and 6**, including collector ZIP input |
| Tool release tested | **Not established**; schema 5/6 are export schema numbers, not SharpHound or BloodHound application releases |
| Source reference | [Pinned BloodHound collector fixtures](https://github.com/SpecterOps/BloodHound/tree/835f62f2546d0f12b43eaf23409192bd458e3ee6/cmd/api/src/services/graphify/fixtures) |
| Validation performed | Synthetic native-shape fixtures for flags, ACLs, delegation, sessions, ZIP handling and incomplete collection |
| Live-version status | No live SharpHound collection or BloodHound analysis parity run; schemas other than 5/6 are rejected |

Application release numbers, export schema numbers and fixture coverage are
listed separately. A parser test does not certify every release producing a
similar format. See the [project version matrix](../../../README.md#-tool-versions-and-test-coverage)
and [native verification record](../../native-formats.md).

## 🎬 Watch a native-file conversion

![Animated BloodHound sample conversion](../../media/bloodhound.gif)

Actual converter output using synthetic native-format data; no live scan or import.
[Static view](../../media/bloodhound.png) · [Text transcript](../../media/bloodhound.txt).

## 📥 Convert the native output

Use original **SharpHound JSON** files or the collector **ZIP**, using native schema version 5 or 6. The ZIP is read internally; no extraction or intermediate converter is required.

```sh
python3 bloodhound2attackforge.py /path/to/collection.zip -o review.json --json-result
```

The reader accepts AD node collections (users, computers, groups, domains, GPOs, OUs, containers and ADCS object types) and standalone sessions. It resolves node names from ObjectIdentifier/Properties and preserves source identities and relationship direction in evidence.

Current observations cover disabled Kerberos preauthentication, password-not-required, non-DC unconstrained delegation, selected control ACLs, constrained/resource-based delegation, sessions, local group membership and local/remote access results. Disabled accounts are excluded from property checks. Failed collection methods are reported as warnings.

These are **Informational observations with CVSS unassessed**, requiring assessment of privilege, scope and legitimate administration. The importer does not recreate BloodHound's full query engine, ADCS analysis, DCSync combination logic or multi-hop attack-path analysis. Plain inventory and unsupported versions are not treated as clean assessments. Empty observation output has status `unknown`.

For analyzed findings from either AD or Azure collections, use [BloodBash → AttackForge](../bloodbash/README.md). OpenGraph/custom query formats are not yet supported by this native collector reader. ZIPs are limited to 512 JSON members and 256 MiB expanded input; unsafe member paths are rejected.

## 🧪 Try the included sample

With [Python 3.15 or newer installed](../../../README.md#-install), run from the repository root:

```sh
python3 bloodhound2attackforge.py \
  examples/bloodhound/users.json -o work/demo/bloodhound.json
```

Expected: **one grouped property observation, two users**. [Inspect the synthetic input](../../../examples/bloodhound/users.json).
The shared command is equivalent:

```sh
python3 tool2attackforge.py --format bloodhound \
  examples/bloodhound/users.json -o work/demo/bloodhound.json --json-result
```

The output file is the AttackForge document. `--json-result` prints a separate
status envelope with detected input format, counts, warnings and errors.
Use `--no-group` to retain individual source instances.

## 🔎 Review and import

```sh
python3 -m json.tool work/demo/bloodhound.json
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
