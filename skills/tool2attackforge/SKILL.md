---
name: tool2attackforge
description: Convert supported security-tool exports into reviewable AttackForge JSON through the shared tool2attackforge Python or MCP interface. Supports SpiderFoot, Prowler, PingCastle, BloodHound, AzureHound and Burp exports; does not collect scans or publish results.
---

Use `attackforge_converters.service.convert_request(request)` for in-memory structured conversion. The package must be installed or available in the Python environment. CLI: `python -m attackforge_converters.tool2attackforge --format SOURCE INPUT --output REVIEW.json --json-result`. Use `<tool>2attackforge` names for source-specific workflows. Do not duplicate converter logic in skills or transport adapters.

Identify the source and export format before selecting a converter. Prowler, PingCastle, BloodHound and AzureHound currently accept flattened JSON/CSV finding records; they are not full raw collector or graph analyzers. Burp accepts issue XML. SpiderFoot accepts correlation JSON/CSV or an existing SQLite scan; use the SpiderFoot-specific workflow for native execution and scan validation.

Request schema: `schemas/conversion-request.schema.json`. Result schema: `schemas/conversion-result.schema.json`. The Python API returns a `ConversionResult`; `.to_dict()` creates the JSON envelope. Inspect `status`, `errors`, `warnings`, `metadata`, `findings_count`, and `assets_count` before using `document`. Stop on errors; preserve the original input. A zero count describes converted records, not proof of a secure environment. `unknown` is distinct from successful zero findings.

Review grouped assets, source evidence, references, and CVSS before import. Legacy non-SpiderFoot converters retain inferred severity-to-CVSS behavior and format limitations, reported as warnings. Do not treat that inference as a verified vulnerability assessment. Native SpiderFoot failures may leave partial database writes; do not automatically retry or fall back to read-only export.

MCP hosts register contracts from `attackforge_converters.adapters.mcp.tool_contracts()` and route calls to `Adapter.call_tool`. Hosts set approved input roots and trusted native settings. This is a transport adapter, not a separately implemented converter or an installed MCP server.

Output follows the framework's local AttackForge profile. Check the target instance's actual import template: grouped `affected_assets` is an optional extension, and newline-delimited `affected_asset` handling, custom-field references and unassessed CVSS need instance validation. Publishing, importing findings, pushing code, or deployment require separate authorization. See `docs/agent-interfaces.md` and `docs/review-summary.md` in the framework source for integration and known limits.
