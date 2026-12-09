# Changelog

## [1.3.4] — 2026-12-09

- Compact release, Python, and CI info bar.
- Easier-to-find conversion walkthroughs and assistant setup.


## [1.3.3] — 2026-12-09

- Refresh all seven terminal animations, static views and transcripts with an explicit banner followed by the native sample conversion.

- Add the approved project logo to the main README and all format guides.
- Add a forge terminal banner and version display to every converter, with `--banner`, `--no-banner` and `NO_COLOR` support; structured and redirected runs suppress the automatic banner.

## [1.3.2] — 2026-12-09

- Package all eight workflows in a dedicated downloadable skills ZIP as well as the source archive.
- Add dedicated Burp, Prowler, PingCastle, BloodHound, AzureHound and BloodBash skills alongside SpiderFoot and the common workflow.
- Document per-source native formats, version evidence, CLI/Python/MCP use and assessment boundaries; validate skill coverage against all registered converters.

## [1.3.1] — 2026-12-08

- Document tool application versions, export schema versions and actual validation levels in the main README and all seven format guides.

- Restore native PingCastle HealthcheckData XML, Prowler OCSF/ASFF JSON and native CSV, SharpHound JSON/ZIP, and AzureHound JSON/JSONL readers.
- Add bloodbash2attackforge for native findings JSON/CSV/SARIF; prefer raw findings over collapsed summaries and flag unresolved assets.
- Keep native observations and heuristic scores separate from CVSS; report incomplete graph coverage and unsupported schemas explicitly.
- Replace manual-flattening walkthroughs and terminal demos with native-file examples; add regression tests.


### Added

- Dedicated SpiderFoot, Burp, Prowler, PingCastle, BloodHound and AzureHound walkthroughs with upstream links and explicit input limits.
- Seven synthetic sample inputs, verified terminal transcripts, animated demos and static views.
- Reusable scripts to record and render the sample conversions.

### Changed

- Main README introduces AttackForge and links to the individual format guides.

## [1.3.0] — 2026-12-08

### Added

- GitHub review-branch CI, source/wheel build checks, installation smoke tests and deployment validation guide. No release or publication workflow.
- Native SpiderFoot correlation orchestration, scan/status/schema checks, forced rerun and skip modes.
- Guarded native database identity and completion receipt, requery, and explicit unknown/zero/error states.
- In-memory conversion API, request/result JSON schemas, CLI JSON results, host-controlled MCP adapter and two workflow skills.
- Fixture, mock and subprocess tests for conversion and agent interfaces.

### Changed

- README setup and examples are clearer, with upstream/default and custom SpiderFoot data paths, emoji headings and a newest-first history. Removed the preview banner and version from the README.
- Converter requirements and CI target Python 3.15.
- SpiderFoot groups by rule ID, retains linked evidence, extracts assets from events, and leaves CVSS unassessed without a justified source vector.
- Explicit reference URLs are no longer truncated to three entries.
- Shared grouping preserves per-instance proof of concept and additional source IDs.
- CLI output is replaced atomically after validation and cannot overwrite its source.

### Fixed

- Malformed record arrays no longer silently become empty exports.
- Read-only SQLite handles and Burp XML streams close deterministically.
- CVSS validation rejects invalid scope values.

## [1.2.2] - 2026-08-21

### Added

- Configurable `--evidence-timeout` for Burp PNG rendering.
- Per-finding Burp evidence rendering progress logs.

### Changed

- Evidence cards now use a fully light theme with black text on white request and
  response panels.

### Fixed

- Chrome rendering can no longer block indefinitely after creating an evidence
  image. Timed-out or failed PNG renders fall back to HTML and conversion
  continues with the remaining findings.

## [1.2.1] - 2026-08-21

### Added

- Burp affected-asset component mapping. Application hosts become assets and
  affected endpoints become components beneath those assets.
- Component-local Burp issue detail, confidence, serial number, and sanitized
  HTTP evidence.
- `pipx` installation, upgrade, and removal guidance for macOS and Kali Linux.

### Changed

- Burp descriptions and remediation are now generic and reusable; instance
  details are stored on their affected components.
- Structured affected assets are enabled automatically when a converter supplies
  components or a Testing Type.
- Documentation consistently uses `python3` for direct execution.

### Fixed

- Removed reference labels such as “CVSS v4.0 vector (reference only...)” so the
  AttackForge references field contains URLs only.
- Removed CVSS labels, scores, vectors, affected-scope text, and scanner metadata
  from Burp narrative fields.
- Moved Burp references out of remediation and into the `references` custom field.

## [1.2.0] - 2026-08-21

### Added

- Validation against the supplied AttackForge JSON template, CSV template, and
  demo project export.
- Exact custom-field mappings for `references` and affected-asset
  `finding_types`.
- `--testing-type` for tenant-configured Testing Type values; Burp defaults to
  `web_application`.
- Cross-module field mapping and validation documentation.

### Changed

- `severity` now represents AttackForge's independent 1–10 impact rating rather
  than duplicating a CVSS base score.
- CVSS 3.0 base vectors are normalized into the template's CVSS 3.1 field.
- Useful source metadata and evidence are retained where available.

## [1.1.0] - 2026-08-21

### Added

- Burp Suite XML input module.
- Sanitized Burp request/response evidence cards in HTML or PNG format.
- Redaction for authorization headers, cookies, API keys, tokens, passwords, and
  secrets.

## [1.0.0] - 2026-08-05

### Added

- Modular `tool2attackforge` command and source-module registry.
- SpiderFoot, Prowler, PingCastle, BloodHound, and AzureHound input modules.
- Shared schema generation, CVSS handling, severity normalization, references,
  affected-asset grouping, validation, CLI conventions, and logging.
- Direct SpiderFoot JSON, CSV, and SQLite correlation conversion.
- Backward-compatible `<tool>2attackforge.py` launchers.
- Automated tests, finding libraries, schema, and migration documentation.
