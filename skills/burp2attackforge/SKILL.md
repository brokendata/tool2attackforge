---
name: burp2attackforge
description: Convert Burp issue XML into grouped AttackForge findings with endpoint and HTTP evidence. Use for Burp Suite report-to-AttackForge conversion, not scanning or importing findings into a tenant.
---

# Burp Suite to AttackForge

Use tool2attackforge **1.3.1 or newer** on Python 3.15 or newer. The installed `attackforge_converters` package owns parsing and grouping; do not duplicate it in this skill or an MCP transport.

## Native input and assessment rules

Use an issue XML export, not HTML. HTTP messages may be base64 encoded. The core groups related issues, uses the application host as the asset and preserves endpoints as components. Review confidence, source serials, references and per-instance evidence. XML without issues is an error.

For evidence cards, use the CLI with `--evidence-dir DIR --evidence-format html`; PNG requires Chrome/Chromium and supports `--evidence-timeout`. These options are not fields in the shared Python/MCP request. Cards remain separate files and are not uploaded. Redaction covers common secrets, not every response body: inspect before sharing.

Burp defaults to the tenant testing type `web_application`; override with the exact configured `--testing-type` value. Source CVSS vectors are retained; missing vectors may use legacy priority-based defaults and require assessment. No numbered Burp Suite release has been validated; testing uses synthetic issue XML.

## Convert using the shared core

Replace the sample with the user's existing export. From a source checkout:

```sh
python3 burp2attackforge.py examples/burp/issues.xml -o review.json --json-result
```

Installed CLI: `burp2attackforge INPUT -o review.json --json-result`.
`tool2attackforge --format burp` is equivalent.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "burp",
    "input": "/approved/report-file",
    "include_structured_assets": True,
})
envelope = result.to_dict()
```

For MCP, call the host's **tool2attackforge** tool with the same request object and source `burp`. A named skill does not imply a separately registered `burp2attackforge` MCP tool. Inputs must be files within host-approved roots. The Python/MCP call returns an in-memory document; the CLI writes the AttackForge file and prints a separate result envelope.

## Review the result

Inspect status, errors, warnings, metadata, findings_count and assets_count before using document. Stop on error; preserve input and any existing export. Unknown and zero findings do not prove a secure environment. Review grouped assets, complete evidence, priority, CVSS and references against the target AttackForge template. `affected_assets` is an optional extension; tenant handling of newline-separated affected_asset and blank CVSS needs validation.

Conversion does not upload to AttackForge. Follow the user's actual authorization for any separate import/publication workflow. Detailed source versions and input limits: framework `docs/formats/burp/README.md`; shared contracts: `schemas/conversion-request.schema.json`, `schemas/conversion-result.schema.json` and `docs/agent-interfaces.md`.
