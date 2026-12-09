---
name: spiderfoot2attackforge
description: Convert existing SpiderFoot SQLite scans or exported correlation records into grouped AttackForge findings, using native correlation when needed. Does not start reconnaissance scans or publish findings.
---

Use the installed `attackforge_converters` package from the tool2attackforge framework. Keep scanner execution, transformation, and transport separate; use its Python API or CLI rather than recreating correlation rules or writing SQL.

For database conversion, identify the database and exact scan ID (`latest` selects the newest scan by creation time, including unfinished scans). Only FINISHED scans are accepted. Native execution requires a trusted sf.py installation and its Python interpreter. Preserve the deployment environment and rules. If an explicit data directory is needed, pass `sf_data_path`; the native bridge rejects a database mismatch before opening it. Do not copy a database elsewhere and assume it remains the native deployment's database.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "spiderfoot", "db_path": "/approved/spiderfoot.db", "scan_id": "SCAN_ID",
    "sf_path": "/trusted/spiderfoot/sf.py", "sf_python": "/trusted/venv/bin/python",
    "sf_data_path": "/approved"
})
```

Default behavior uses existing rows or runs native correlation if missing, then opens a new read snapshot. `force_correlation` reruns even when rows exist; upstream native versions may append results. It does not delete or replace earlier rows. `skip_correlation` reads existing rows only. Force and skip are mutually exclusive. A native failure can leave partial rows; stop and inspect the database rather than retrying automatically or switching to skip.

Interpret the result before using `document`: `error` has no document; `unknown` means an empty table with correlation skipped; `no_findings` after `executed_zero_findings` confirms this invocation completed without observed native errors. Empty exported files cannot prove a clean scan. Existing rows also cannot prove a previous full rule run completed.

Group by rule ID and preserve linked events, correlation IDs, original risk, references and affected assets. A headline is not an asset. Unresolved assets and scan-target fallbacks require review. Keep reconnaissance informational with CVSS unassessed unless an explicit source vector has a `cvss_rationale`; analyst-supplied `assessed_priority` is independent. Never infer exploitable impact from native risk labels.

CLI equivalent: `python -m attackforge_converters.converters.spiderfoot2attackforge --db-path DB --scan-id ID --sf-path SF --sf-python PYTHON --sf-data-path DATA --output REVIEW.json --json-result`.

For MCP, use the host-provided `spiderfoot2attackforge` contract. Installation/interpreter settings belong to the host, not tool arguments. The adapter calls the same core API. Importing into AttackForge and publishing code are separate actions requiring user authorization. Consult the framework's `docs/agent-interfaces.md` for request/result schemas, deployment limits, and importer compatibility checks.


This is the SpiderFoot-specific workflow in the seven-converter toolset. Use the common tool2attackforge skill to select another source. Upstream SpiderFoot 4.0.0 interfaces were inspected and modeled in fixture/mocked subprocess tests; no live installed runtime was exercised. Read the framework's docs/formats/spiderfoot/README.md for version evidence and native deployment limits.
