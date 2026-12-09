# tool2attackforge agent interfaces

Release `1.3.1` includes the native reader corrections and BloodBash integration. It extends the existing `attackforge_converters` package; all user-facing converter names follow `<tool>2attackforge`.

## Layers and Python entry point

- `common/spiderfoot.py`: read-only SQLite snapshots, scan validation and subprocess orchestration.
- `common/spiderfoot_native.py`: child-process bridge that executes the installed sf.py correlation workflow. It does not implement rules or write SQL.
- `converters/spiderfoot2attackforge.py`: records to grouped `Finding` objects; preserves raw correlations and linked events in proof of concept.
- `service.py`: shared in-memory request/result API and authoritative schema constants.
- `adapters/mcp.py`: optional SDK-independent MCP contract/call adapter.
- `skills/*/SKILL.md`: workflow guidance. Skills call the API/CLI; core logic never imports skills or MCP.

```python
from attackforge_converters.service import convert_request
result = convert_request({
    "source": "spiderfoot",
    "db_path": "/data/spiderfoot.db",
    "scan_id": "SCAN_ID",
    "sf_path": "/opt/spiderfoot/sf.py",
    "sf_python": "/opt/spiderfoot/venv/bin/python",
    "sf_data_path": "/data",
    "include_structured_assets": True
})
if result.status == "error":
    raise RuntimeError(result.errors)
review_document = result.document
```

The example paths must be replaced with the actual deployment paths. The API returns a `ConversionResult`; `.to_dict()` provides its JSON envelope. It does not write output files, import findings, or publish anything. It can invoke native SpiderFoot, which writes its own database. API callers select trusted executable paths; do not accept those paths from untrusted external requests.

Schemas live in `schemas/conversion-request.schema.json` and `schemas/conversion-result.schema.json`. They mirror the constants in `service.py` and are checked by tests. The shared Python validator checks request types, allowed fields, source and option combinations without requiring a JSON Schema dependency. Install the test extra for full Draft 2020-12 schema validation.

## SpiderFoot behavior

| Input state | Action and result |
| --- | --- |
| Missing DB, unknown scan, unsupported schema | `error`, no document, no empty database created |
| Scan status other than FINISHED | `error`; including newest running scan when using `latest` |
| Existing correlations | Reuse rows; metadata `existing`. Presence alone does not prove a previous full run succeeded. |
| Missing correlations | Check installed sf.py help for `-C` and `--correlate`, then execute native correlation |
| Successful native execution, rows found | Reopen DB and validate status; metadata `executed` |
| Successful native execution, zero rows | `no_findings`, metadata `executed_zero_findings` |
| `force_correlation=true` | Rerun native rules even with existing rows; do not delete historical rows |
| `skip_correlation=true`, existing rows | Read only; metadata `skipped_existing` |
| `skip_correlation=true`, empty table | `unknown`, metadata `skipped_unknown`, warning; not a clean scan |
| Native failure, timeout, ERROR log, missing completion receipt | `error`; export not written. Native partial writes may remain. |
| Correlation JSON/CSV file | Convert without native execution; metadata `file_export_unverified` |

Force and skip are mutually exclusive. Database conversion requires an explicit scan ID; `latest` means newest scan by `tbl_scan_instance.created`, not newest correlation or newest completed scan. No scans are started or waited for by this implementation.

Upstream native `run_correlations()` appends results. Force means rerun, not replacement/regeneration. The converter groups by rule ID and deduplicates assets, preserving all row IDs and evidence, but does not remove stale native results or deduplicate the native DB. Back up the real deployment using its supported SQLite backup process before reviewing forced reruns. After failure, inspect partial results before retrying; a later default run could otherwise reuse those rows.

## Database, configuration and interpreter identity

The default child interpreter is `sys.executable`. `sf_python` explicitly selects the deployment's interpreter where the framework runs elsewhere. Both the capability check and the correlation run use that interpreter, the selected sf.py directory as working directory, and the inherited environment. `sf_data_path` changes only `SPIDERFOOT_DATA` when explicitly supplied. No database, rule, or configuration files are copied, rewritten or replaced.

The bridge imports the selected deployment's `spiderfoot`, guards `SpiderFootDb.__init__`, and compares the actual `config['__database']` file identity against the converter's selected database **before** the original DB initializer is called. It also guards the native correlator to require the same scan and FINISHED status immediately before execution. A mismatched path, incompatible native class API or absent completion receipt fails closed. After native completion, the converter opens a fresh read-only snapshot and validates scan status again.

This relies on the verified upstream class/API shape. A modified fork must be tested; CLI help alone does not establish compatibility. The native CLI retains its own configuration-loading behavior. The framework does not inject saved scan settings into it or promise replay of historical rules. Installed rules, local modifications and current native configuration determine the run. ERROR-level logging observed in the main native process prevents success; custom forks with silent internal failures cannot be fully diagnosed.

There is no atomic lock across the separate read and native subprocess phases. Avoid concurrent scan/status changes or correlation jobs against the same scan. Status checks detect ordinary changes, but do not provide a cross-process transaction. Timeout terminates the immediate subprocess; deployment-specific spawned descendants and their cleanup require live validation.

## Evidence, assets, references and CVSS

SpiderFoot groups by exact rule ID, falling back to rule name or a unique row key if absent. Same-titled different rules remain separate. `no_group=true` preserves one finding per correlation. All original rows, logic, IDs, source risks and directly linked event fields are serialized in proof of concept. Event joins are constrained to the selected scan to prevent cross-scan hash collisions. Evidence may contain sensitive source data; review before sharing.

Affected assets come from explicit asset fields and recognized linked event types. False-positive events remain in evidence but are excluded from asset extraction. Headlines are never treated as asset names. If no asset is identified, the scan target is used with a review note, or an unresolved placeholder is used for file exports. Unresolved placeholders do not count toward `assets_count`. Parent/entity graph traversal and every possible SpiderFoot event type are not implemented; review fallback assets.

Explicit reference URLs are preserved in the custom field without the former three-entry truncation. Source defaults fill missing entries. Raw rule YAML remains in evidence; it is not interpreted as a finding library or a reference URL mapping. The converter does not invent a rule URL from its ID. Generic references are identified in notes when no dedicated references are supplied.

Reconnaissance is Informational by default, with `cvss_v3.1_vector` empty and a not-assessed note. A source vector is adopted only with a nonempty `cvss_rationale`; syntactic validation does not establish the rationale's truth. Use analyst-supplied `assessed_priority` where justified. Conflicting justified vectors within one rule abort rather than silently choose a score. Other converters retain their previous priority-based default vectors; structured results warn about this. Shared grouping now retains each instance's proof of concept and additional source IDs.

## MCP integration

```python
from attackforge_converters.adapters.mcp import Adapter, tool_contracts
adapter = Adapter(
    input_roots=["/approved/exports", "/data"],
    native_config={
        "sf_path": "/opt/spiderfoot/sf.py",
        "sf_python": "/opt/spiderfoot/venv/bin/python",
        "sf_data_path": "/data"
    }
)
# Host tools/list handler:
tools = tool_contracts()
# Host tools/call handler:
response = adapter.call_tool("spiderfoot2attackforge", {
    "db_path": "/data/spiderfoot.db", "scan_id": "SCAN_ID"
})
```

Contracts are `tool2attackforge` (source required) and `spiderfoot2attackforge` (source defaults to SpiderFoot). Each has `inputSchema`, `outputSchema` and mutation annotations. Calls return `content`, `structuredContent`, and `isError`; conversion errors set `isError=true`. Tool callers cannot set native installation paths. Inputs are resolved, must be files, and must lie in host-approved roots; symlink escapes are rejected. Use a host permission model and restricted filesystem identity for multi-user deployments; resolution checks alone are not an operating-system security boundary against concurrent file replacement.

This is an adapter for registration in an existing MCP SDK server, not a deployed server or end-to-end MCP transport test. The host owns authentication, authorization, execution concurrency and transport. No AttackForge network/import tool is exposed. API/CLI logic has no dependency on an MCP SDK.

## CLI and validation

```sh
python -m attackforge_converters.converters.spiderfoot2attackforge \
  --db-path /data/spiderfoot.db --scan-id SCAN_ID \
  --sf-path /opt/spiderfoot/sf.py --sf-python /opt/spiderfoot/venv/bin/python \
  --sf-data-path /data --output review.json --json-result

python -m attackforge_converters.tool2attackforge \
  --format prowler exports.json --output review.json --json-result

python -m unittest discover -s tests -v
# With schemas included:
python -m pip install -e '.[test]'
python -m unittest discover -s tests -v
```

CLI conversion failure returns 1 and leaves an existing output untouched. Successful documents are validated, written to a temporary file, then atomically replaced. Output cannot overwrite the input database or source file. `--json-result` prints the envelope; the output file contains only the AttackForge document. An `unknown` skip result still returns 0 with a warning, so agents must inspect status. Existing `--validate-only` remains a document validation command, not a source conversion result endpoint.

The framework output schema is a **local profile**, not verified as the current schema of a particular AttackForge deployment. Newline-delimited `affected_asset`, optional `affected_assets`, reference custom fields, empty CVSS, wrapped documents, and `finding_types` values require a sample import against the actual template. Do not label local validation as a successful AttackForge import.

## Upstream verification sources (2026-12-08)

- [sf.py CLI and correlation dispatch](https://github.com/smicallef/spiderfoot/blob/master/sf.py): `-C` / `--correlate`, default DB configuration, native rule loading.
- [Database definitions and correlationResultCreate](https://github.com/smicallef/spiderfoot/blob/master/spiderfoot/db.py): scan/evidence tables and append behavior.
- [Native correlator](https://github.com/smicallef/spiderfoot/blob/master/spiderfoot/correlation.py): scan checks, processing and error paths.
- [Data path helper](https://github.com/smicallef/spiderfoot/blob/master/spiderfoot/helpers.py): `SPIDERFOOT_DATA` and default user data directory.

These links point to moving upstream master. No real installed deployment was available for verification in this workspace. Fixtures model the inspected interfaces; they do not replace live deployment validation.

## Native report requests

All native readers use the same input-path request, with source set to
pingcastle, prowler, bloodhound, azurehound or bloodbash. No intermediate finding
file is required. Collector ZIPs stay inside the core reader; MCP accepts the
ZIP file under an approved input root. The BloodBash source optionally accepts
assessment_target as an explicit scope label. It is rejected for other sources.
Native readers attach input_format, records_read, records_skipped and warnings.
Collector-only empty results and empty BloodBash reports are unknown because
analysis completeness is not attested. See [native formats](native-formats.md).

## Skill coverage for the complete toolset

The source tree supplies tool2attackforge plus seven source skills:
spiderfoot2attackforge, burp2attackforge, prowler2attackforge,
pingcastle2attackforge, bloodhound2attackforge, azurehound2attackforge and
bloodbash2attackforge. Release 1.3.2 supplies all eight definitions in its source archive and dedicated
skills ZIP. The wheel contains the converter package; install skill folders
separately. Published 1.3.1 artifacts remain unchanged. The common skill routes by
input format. Each source skill includes native input limits, version evidence,
CLI/Python/MCP examples, evidence review and result semantics.

All source skills call the existing tool2attackforge MCP contract with source
specified. The existing spiderfoot2attackforge alias remains available. No new
MCP registration is implied by a skill folder. Burp evidence cards require its
CLI; they are not exposed by the shared request schema. No skill embeds parser
logic, installs itself globally or uploads findings automatically.
