---
name: pingcastle2attackforge
description: Convert native PingCastle HealthcheckData XML into grouped AttackForge findings. Use for PingCastle report-to-AttackForge conversion, not scanning or importing findings into a tenant.
---

# PingCastle to AttackForge

Use tool2attackforge **1.3.1 or newer** on Python 3.15 or newer. The installed `attackforge_converters` package owns parsing and grouping; do not duplicate it in this skill or an MCP transport.

## Native input and assessment rules

Pass the original HealthcheckData XML report directly; HTML is not supported. The core requires DomainFQDN and valid risk rules, retains positive-point rules, skips zero-point rules and groups by RiskId. The domain is the affected asset. Preserve full rule XML, rationale, Details/ExtraDetails, source points, engine version and report date.

PingCastle points are not CVSS. Native findings start Informational with CVSS unassessed; assess impact and remediation against the rule and environment. Do not turn posture points into a vulnerability score.

A real 3.4.1.38 report was converted (66 rules, 45 positive-point findings, 21 skipped). Version 4.1.2.0 source was inspected only. Do not describe that source inspection as a tested live 4.1.2.0 report or claim all releases are supported.

## Convert using the shared core

Replace the sample with the user's existing export. From a source checkout:

```sh
python3 pingcastle2attackforge.py examples/pingcastle/report.xml -o review.json --json-result
```

Installed CLI: `pingcastle2attackforge INPUT -o review.json --json-result`.
`tool2attackforge --format pingcastle` is equivalent.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "pingcastle",
    "input": "/approved/report-file",
    "include_structured_assets": True,
})
envelope = result.to_dict()
```

For MCP, call the host's **tool2attackforge** tool with the same request object and source `pingcastle`. A named skill does not imply a separately registered `pingcastle2attackforge` MCP tool. Inputs must be files within host-approved roots. The Python/MCP call returns an in-memory document; the CLI writes the AttackForge file and prints a separate result envelope.

## Review the result

Inspect status, errors, warnings, metadata, findings_count and assets_count before using document. Stop on error; preserve input and any existing export. Unknown and zero findings do not prove a secure environment. Review grouped assets, complete evidence, priority, CVSS and references against the target AttackForge template. `affected_assets` is an optional extension; tenant handling of newline-separated affected_asset and blank CVSS needs validation.

Conversion does not upload to AttackForge. Follow the user's actual authorization for any separate import/publication workflow. Detailed source versions and input limits: framework `docs/formats/pingcastle/README.md`; shared contracts: `schemas/conversion-request.schema.json`, `schemas/conversion-result.schema.json` and `docs/agent-interfaces.md`.
