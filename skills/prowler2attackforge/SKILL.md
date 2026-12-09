---
name: prowler2attackforge
description: Convert native Prowler OCSF/ASFF JSON or CSV into grouped AttackForge findings. Use for Prowler report-to-AttackForge conversion, not scanning or importing findings into a tenant.
---

# Prowler to AttackForge

Use tool2attackforge **1.3.1 or newer** on Python 3.15 or newer. The installed `attackforge_converters` package owns parsing and grouping; do not duplicate it in this skill or an MCP transport.

## Native input and assessment rules

Use the original OCSF JSON, ASFF JSON or native CSV (normally semicolon-delimited). No manual flattening is needed. The core reads nested resources, check metadata, risk, failure detail, remediation and references, and groups by check ID.

Only FAIL checks become findings. PASS, manual and muted/suppressed rows are skipped; manual checks retain an unassessed-coverage warning. OCSF status_id denotes lifecycle, not check PASS/FAIL. Do not prefilter by status_id or remove warnings. Check titles may describe the secure policy; `(failed check)` makes the result explicit.

Preserve resource IDs and account/region context in evidence. Source severity supplies priority; native CVSS remains unassessed. Prowler 5.55.0 writers were inspected and synthetic native-shape fixtures tested; no live Prowler run or broader release range is verified.

## Convert using the shared core

Replace the sample with the user's existing export. From a source checkout:

```sh
python3 prowler2attackforge.py examples/prowler/ocsf.json -o review.json --json-result
```

Installed CLI: `prowler2attackforge INPUT -o review.json --json-result`.
`tool2attackforge --format prowler` is equivalent.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "prowler",
    "input": "/approved/report-file",
    "include_structured_assets": True,
})
envelope = result.to_dict()
```

For MCP, call the host's **tool2attackforge** tool with the same request object and source `prowler`. A named skill does not imply a separately registered `prowler2attackforge` MCP tool. Inputs must be files within host-approved roots. The Python/MCP call returns an in-memory document; the CLI writes the AttackForge file and prints a separate result envelope.

## Review the result

Inspect status, errors, warnings, metadata, findings_count and assets_count before using document. Stop on error; preserve input and any existing export. Unknown and zero findings do not prove a secure environment. Review grouped assets, complete evidence, priority, CVSS and references against the target AttackForge template. `affected_assets` is an optional extension; tenant handling of newline-separated affected_asset and blank CVSS needs validation.

Conversion does not upload to AttackForge. Follow the user's actual authorization for any separate import/publication workflow. Detailed source versions and input limits: framework `docs/formats/prowler/README.md`; shared contracts: `schemas/conversion-request.schema.json`, `schemas/conversion-result.schema.json` and `docs/agent-interfaces.md`.
