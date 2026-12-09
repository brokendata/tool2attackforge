---
name: bloodbash2attackforge
description: Convert native BloodBash findings JSON, CSV or SARIF into grouped AttackForge findings. Use for BloodBash report-to-AttackForge conversion, not scanning or importing findings into a tenant.
---

# BloodBash to AttackForge

Use tool2attackforge **1.3.1 or newer** on Python 3.15 or newer. The installed `attackforge_converters` package owns parsing and grouping; do not duplicate it in this skill or an MCP transport.

## Native input and assessment rules

Read BloodBash's native findings export, not its --export-bh graph or arbitrary task CSV. Prefer JSON findings_raw over collapsed findings; CSV/older JSON may omit per-instance detail and generate warnings. SARIF 2.1.0 results retain ATT&CK references and exclude suppression-marked rows. BloodBash 1.6.0 export writers were inspected and synthetic fixtures tested; the analyzer was not run.

BloodBash can analyze SharpHound and AzureHound collections upstream. This converter does not execute or bundle it. If analysis is needed, follow the user's authorized upstream workflow, then convert its native export; do not recreate detection logic inside the skill.

Native finding rows lack structured affected-object IDs. Preserve every detail and keep unresolved-asset warnings; do not guess IDs from prose or assign all high-value inventory to each finding. An optional assessment_target request field (CLI --assessment-target) records an explicit user-supplied domain/tenant/scope label only. It is not an extracted affected-object identity.

Source heuristic scores map to priority, never CVSS: 9–10 Critical, 7–<9 High, 4–<7 Medium, >0–<4 Low, 0 Informational. CVSS remains unassessed. Grouping is by category and retains all detail rows. Empty reports return unknown because exports do not attest which checks completed. JSON/CSV export code may not apply console baseline/suppression filtering; review upstream behavior.

## Convert using the shared core

Replace the sample with the user's existing export. From a source checkout:

```sh
python3 bloodbash2attackforge.py examples/bloodbash/report.json -o review.json --json-result
```

Installed CLI: `bloodbash2attackforge INPUT -o review.json --json-result`.
`tool2attackforge --format bloodbash` is equivalent.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "bloodbash",
    "input": "/approved/report-file",
    "include_structured_assets": True,
})
envelope = result.to_dict()
```

For MCP, call the host's **tool2attackforge** tool with the same request object and source `bloodbash`. A named skill does not imply a separately registered `bloodbash2attackforge` MCP tool. Inputs must be files within host-approved roots. The Python/MCP call returns an in-memory document; the CLI writes the AttackForge file and prints a separate result envelope.

## Review the result

Inspect status, errors, warnings, metadata, findings_count and assets_count before using document. Stop on error; preserve input and any existing export. Unknown and zero findings do not prove a secure environment. Review grouped assets, complete evidence, priority, CVSS and references against the target AttackForge template. `affected_assets` is an optional extension; tenant handling of newline-separated affected_asset and blank CVSS needs validation.

Conversion does not upload to AttackForge. Follow the user's actual authorization for any separate import/publication workflow. Detailed source versions and input limits: framework `docs/formats/bloodbash/README.md`; shared contracts: `schemas/conversion-request.schema.json`, `schemas/conversion-result.schema.json` and `docs/agent-interfaces.md`.
