---
name: bloodhound2attackforge
description: Convert native SharpHound JSON or ZIP into reviewable AttackForge observations. Use for BloodHound / SharpHound report-to-AttackForge conversion, not scanning or importing findings into a tenant.
---

# BloodHound / SharpHound to AttackForge

Use tool2attackforge **1.3.1 or newer** on Python 3.15 or newer. The installed `attackforge_converters` package owns parsing and grouping; do not duplicate it in this skill or an MCP transport.

## Native input and assessment rules

Accept original SharpHound JSON or a collector ZIP using export schema 5 or 6. Supply the ZIP file directly; the core reads it without extraction. These are export schema versions, not verified SharpHound/BloodHound application releases. ZIP members must be JSON; unsafe paths, unsupported schemas and expanded-size/member limits fail explicitly.

The reader reports selected native flags, control ACLs, delegation, sessions and local-access observations. It preserves principal/target identities and direction as evidence. Expected administration can be legitimate. Keep observations Informational and CVSS unassessed until reviewed; this is not full graph, DCSync-combination, ADCS or multi-hop analysis.

Inventory-only or empty observations return unknown. Review incomplete-collection warnings rather than calling the environment clean. OpenGraph/custom-query outputs are not accepted by this native reader. For analyzed AD or Entra findings, use BloodBash's native findings export with source bloodbash; do not relabel a collector file as analyzed findings.

## Convert using the shared core

Replace the sample with the user's existing export. From a source checkout:

```sh
python3 bloodhound2attackforge.py examples/bloodhound/users.json -o review.json --json-result
```

Installed CLI: `bloodhound2attackforge INPUT -o review.json --json-result`.
`tool2attackforge --format bloodhound` is equivalent.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "bloodhound",
    "input": "/approved/report-file",
    "include_structured_assets": True,
})
envelope = result.to_dict()
```

For MCP, call the host's **tool2attackforge** tool with the same request object and source `bloodhound`. A named skill does not imply a separately registered `bloodhound2attackforge` MCP tool. Inputs must be files within host-approved roots. The Python/MCP call returns an in-memory document; the CLI writes the AttackForge file and prints a separate result envelope.

## Review the result

Inspect status, errors, warnings, metadata, findings_count and assets_count before using document. Stop on error; preserve input and any existing export. Unknown and zero findings do not prove a secure environment. Review grouped assets, complete evidence, priority, CVSS and references against the target AttackForge template. `affected_assets` is an optional extension; tenant handling of newline-separated affected_asset and blank CVSS needs validation.

Conversion does not upload to AttackForge. Follow the user's actual authorization for any separate import/publication workflow. Detailed source versions and input limits: framework `docs/formats/bloodhound/README.md`; shared contracts: `schemas/conversion-request.schema.json`, `schemas/conversion-result.schema.json` and `docs/agent-interfaces.md`.
