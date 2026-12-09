---
name: azurehound2attackforge
description: Convert native AzureHound JSON/JSONL into reviewable AttackForge relationship observations. Use for AzureHound report-to-AttackForge conversion, not scanning or importing findings into a tenant.
---

# AzureHound to AttackForge

Use tool2attackforge **1.3.1 or newer** on Python 3.15 or newer. The installed `attackforge_converters` package owns parsing and grouping; do not duplicate it in this skill or an MCP transport.

## Native input and assessment rules

Accept the original data/meta JSON envelope (type azure, export schema 5) or native kind/data JSONL stream. Schema 5 is not an AzureHound application release; the inspected source revision is 7f690c6 and its application version is injected at build time. No collector release was exercised live.

The core separates inventory from known owner, membership, contributor, access-policy and role-assignment wrappers. Empty relationship arrays do not become findings. Preserve principal IDs, target IDs, role definitions, scope and complete nested evidence. Display names supplement original identities where available; do not replace IDs with ambiguous labels.

These are Informational observations with CVSS unassessed, not automatic vulnerability or attack-path conclusions. Review legitimate permissions and effective scope. Inventory-only/empty input returns unknown. Unknown kinds, missing target identities and unsupported envelope versions fail. For analyzed AD/Entra findings, use the separate bloodbash source.

## Convert using the shared core

Replace the sample with the user's existing export. From a source checkout:

```sh
python3 azurehound2attackforge.py examples/azurehound/collection.json -o review.json --json-result
```

Installed CLI: `azurehound2attackforge INPUT -o review.json --json-result`.
`tool2attackforge --format azurehound` is equivalent.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "azurehound",
    "input": "/approved/report-file",
    "include_structured_assets": True,
})
envelope = result.to_dict()
```

For MCP, call the host's **tool2attackforge** tool with the same request object and source `azurehound`. A named skill does not imply a separately registered `azurehound2attackforge` MCP tool. Inputs must be files within host-approved roots. The Python/MCP call returns an in-memory document; the CLI writes the AttackForge file and prints a separate result envelope.

## Review the result

Inspect status, errors, warnings, metadata, findings_count and assets_count before using document. Stop on error; preserve input and any existing export. Unknown and zero findings do not prove a secure environment. Review grouped assets, complete evidence, priority, CVSS and references against the target AttackForge template. `affected_assets` is an optional extension; tenant handling of newline-separated affected_asset and blank CVSS needs validation.

Conversion does not upload to AttackForge. Follow the user's actual authorization for any separate import/publication workflow. Detailed source versions and input limits: framework `docs/formats/azurehound/README.md`; shared contracts: `schemas/conversion-request.schema.json`, `schemas/conversion-result.schema.json` and `docs/agent-interfaces.md`.
