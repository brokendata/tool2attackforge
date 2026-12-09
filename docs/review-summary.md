# tool2attackforge review summary

Historical release review: `1.3.0`. For current native input corrections, see [native format review](native-formats.md). The maintainer approved GitHub merge and release publication on 2026-12-08. No PyPI publication, skill installation, MCP server registration or AttackForge import is performed.

## Located source and repository access

The baseline was recovered from an earlier local framework workspace.

Its `pyproject.toml` identified version 1.2.2. Earlier archived source packages and build copies were also present; they were not assumed to be current. The working source was inspected directly, along with the referenced conversation. The latest conversation contained proposals rather than implemented changes: SpiderFoot only read correlation rows, selected `latest` from the correlation table, used correlation headlines as assets, and performed no native execution or scan validation.

The recovered baseline was not a Git checkout. The GitHub review destination is now
`brokendata/tool2attackforge`. The deployment adds source on a review branch and
uses a pull request for review before the approved merge and GitHub release. Baseline
file hashes are recorded in `source-provenance.json`; local absolute paths are
omitted from the repository. Earlier local review archives remain separate from
the GitHub deployment.

No installed sf.py was found in the checked Documents, Downloads or Homebrew paths. No real SpiderFoot database, environment, custom ruleset, or target AttackForge template was supplied. Native compatibility was checked against upstream source and modeled in fixtures; installed-runtime and tenant-import validation remain open.

## SpiderFoot converter check

Implemented scan ID lookup, FINISHED-only status validation, deterministic `latest`, read-only SQLite snapshots, mandatory evidence-table checks, existing-row detection, default native correlation when missing, force rerun and skip modes, timeout/error handling, and a new read snapshot after native execution.

The native path checks installed `sf.py --help` for `-C` and `--correlate`. A child-process bridge runs the actual sf.py with `-C SCAN_ID`, guards the native DB initializer before opening a database, checks scan identity/status again, and requires a completion receipt. Both subprocesses use the same selected interpreter/environment/working directory. The framework's own database access is read-only; native SpiderFoot owns writes. Explicit `sf_data_path` selects SPIDERFOOT_DATA without rewriting configuration.

Zero rows after verified native completion are distinct from failure and from skipped/unknown execution. Errors do not produce or replace an export. A failure can still leave partial native database writes. Existing rows cannot prove a full previous run succeeded. Upstream force reruns can append: no historical rows are deleted, and stale rows are not automatically removed. These are documented operational limits, not hidden replacement semantics.

Grouping now uses rule ID, with evidence retaining all original correlation rows, IDs, rule logic and linked events. Event queries are scan-scoped. Assets come from explicit fields or recognized linked events; headline text remains evidence. Missing assets use a noted scan-target/unresolved fallback. References are retained without the former three-item cap. Unknown reference mappings are not fabricated.

SpiderFoot observations stay Informational with CVSS unassessed unless a source vector includes an explicit assessment rationale. Analyst-supplied priority is supported. Conflicting justified vectors abort. Syntactic validity does not prove an assessment is correct; analyst review remains necessary.

## Shared modules and other converter check

Inspected shared schema, assets, references, CVSS, validation, I/O, CLI, grouping, registry and all existing converter modules.

| Converter | Current coverage and material limits |
| --- | --- |
| Prowler | Flattened JSON/CSV findings and aliases; no new pass/fail filtering or raw format guarantees added |
| PingCastle | Flattened finding JSON/CSV; no full native XML report parser |
| BloodHound | Finding/query/relationship records; no raw collector graph analysis |
| AzureHound | Flattened finding/relationship records; no automatic graph-to-vulnerability analysis |
| Burp | Existing issue XML parser, asset components, HTTP redaction and optional evidence rendering retained |
| SpiderFoot | Correlation JSON/CSV and SQLite with guarded native correlation |

Other converters retain legacy title-based grouping and priority-to-CVSS inference. The structured interface warns callers. Shared grouping now preserves distinct proof-of-concept text and additional source IDs; it is not a redesign of generic severity or graph interpretation. Explicit references are no longer truncated. Malformed arrays containing non-object records now fail instead of silently yielding zero findings. CVSS scope/type validation was tightened. Database handles and Burp XML streams close deterministically.

The inherited `finding_library/` JSON files remain available but are not silently treated as an authoritative scoring library or automatically applied to native risk labels.

## Agent interface and skill check

`service.convert_request` is the common Python entry point for all registered converters. Its result includes status, counts, document, metadata, warnings and structured errors. Request/result JSON Schemas and saved MCP tool contracts are included. Existing converter list-returning entry points remain usable.

The CLI supports `--json-result`, validates before writing, protects input/database paths from overwrite, and atomically replaces output. Error returns preserve previous output. Skipped-empty results are explicit `unknown`; agents must inspect status even when CLI exit is zero.

The SDK-independent MCP adapter exposes `tool2attackforge` and `spiderfoot2attackforge`, calls the same core API, restricts input roots and reserves native executable configuration for the host. It is not a deployed MCP server. Skills under `skills/` contain guidance and call reusable Python/CLI entry points; they do not embed or duplicate core implementation. Both skills validate successfully and have not been globally installed.

## Test check

The complete suite contains **45 tests**. All pass on current stable Python 3.15 with the optional Draft 2020-12 schema validator. The deployment targets Python 3.15 or newer; historical older-version checks do not define its supported runtime. See `test-results.txt` for the final full run.

Coverage includes missing/invalid scans, non-FINISHED statuses, latest selection, existing/missing correlations, force/skip/conflict, successful zero findings, requery, native subprocess failures, ERROR logging despite native return, timeout, missing flags/completion receipt, wrong DB rejection before initialization, interpreter/environment consistency, malformed schema, grouped assets/evidence, cross-scan hash isolation, references, justified/conflicting CVSS, CLI output preservation, shared API/MCP equivalence, host configuration, path restrictions and JSON Schema contracts.

Native subprocess integration uses an explicitly labeled test double, not real SpiderFoot. Tests do not establish compatibility with a particular SpiderFoot fork, live configuration, MCP SDK transport, or AttackForge deployment.

## Review and live validation remaining

1. Review the code, patch, skills and native append/failure semantics.
2. Review the draft pull request and its CI results in `brokendata/tool2attackforge`; the maintainer has approved merge and release.
3. Test a representative finished scan in the real SpiderFoot deployment using its actual interpreter, rules and data directory. Confirm the native class guard supports that installed version, verify zero and finding-producing runs, and assess multiprocessing/timeout cleanup.
4. Validate a sample JSON import against the actual AttackForge template: newline-delimited singular asset, structured asset extension, reference custom field, blank CVSS, optional wrapper and exact testing-type values remain tenant assumptions.
5. GitHub merge and release are approved. PyPI publication remains outside this release task.

Upstream verification links and detailed interfaces are in [agent-interfaces.md](agent-interfaces.md).
