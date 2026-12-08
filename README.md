# tool2attackforge

Convert security-tool findings into grouped, reviewable AttackForge JSON.

**Development preview — validation pending.** This revision is `1.3.0.dev0`.
The review branch and draft pull request are for testing the deployment,
converters, documentation and packaging. No release or package publication is
approved yet. Native SpiderFoot behavior and imports into your AttackForge
instance still require live validation.

## Supported inputs

| Command / format | Accepted input | Coverage |
| --- | --- | --- |
| `spiderfoot2attackforge` / `spiderfoot` | Correlation JSON/CSV or SQLite database | Scan validation, optional native correlation, grouped events and assets |
| `prowler2attackforge` / `prowler` | Flattened finding JSON/CSV | Common check, resource, evidence and remediation aliases |
| `pingcastle2attackforge` / `pingcastle` | Flattened finding JSON/CSV | Rule/domain records; no native XML report parser |
| `bloodhound2attackforge` / `bloodhound` | Flattened finding JSON/CSV | Finding/query/relationship records; no raw collector graph analysis |
| `azurehound2attackforge` / `azurehound` | Flattened finding JSON/CSV | Finding/relationship records; no automatic graph-to-vulnerability analysis |
| `burp2attackforge` / `burp` | Burp issue XML | Issue grouping, host assets, endpoint components and optional evidence cards |

The shared command is `tool2attackforge --format SOURCE`. Source-specific
commands use the `<tool>2attackforge` naming convention.

## Install the review revision

Python 3.15 or newer is required. Conversion uses the standard library; native
SpiderFoot needs its own installed dependencies and configured environment.
Chrome/Chromium is optional for PNG evidence cards. Schema validation in the test
suite uses the `test` extra.

Clone the review branch:

```sh
git clone --branch review/github-deployment https://github.com/brokendata/tool2attackforge.git
cd tool2attackforge
python3 tool2attackforge.py --list-formats
```

Run directly from the clone, or install its CLI with pipx:

```sh
pipx install .
tool2attackforge --list-formats
```

For development, use an isolated environment:

```sh
python3 -m venv .venv
# macOS / Linux:
. .venv/bin/activate
# Windows PowerShell instead: .venv\Scripts\Activate.ps1
python -m pip install -e '.[test]'
python -m unittest discover -s tests -v
python scripts/check_repository.py
```

No tagged release or published wheel is required for this preview. The package's
installation name remains `attackforge-converters`; its CLI is `tool2attackforge`.
To remove a pipx installation: `pipx uninstall attackforge-converters`.

## Quick start

Convert a sample SpiderFoot file containing two explicit assets under one rule:

```sh
python3 tool2attackforge.py --format spiderfoot \
  tests/fixtures/spiderfoot-correlations.json \
  --output review.json --include-structured-assets --json-result
```

Other examples:

```sh
python3 prowler2attackforge.py prowler-findings.json --output review.json
python3 tool2attackforge.py --format burp burp-issues.xml --output review.json
```

`review.json` contains the AttackForge document. `--json-result` prints a
separate structured result envelope with status, counts, warnings and errors.
Output files cannot overwrite their source file or database. Conversion errors
leave an existing output file untouched; successful output is replaced atomically.

## SpiderFoot: correlate before exporting

Use a finished scan in the actual SpiderFoot deployment. Replace these paths
with that installation's database, interpreter and data directory:

```sh
python3 spiderfoot2attackforge.py \
  --db-path /data/spiderfoot.db --scan-id SCAN_ID \
  --sf-path /opt/spiderfoot/sf.py \
  --sf-python /opt/spiderfoot/venv/bin/python \
  --sf-data-path /data \
  --output review.json --json-result
```

The same options work with `tool2attackforge --format spiderfoot`.

| Situation / option | Behavior |
| --- | --- |
| Unknown scan, missing database or unsupported schema | Fail without exporting |
| Scan status other than `FINISHED` | Fail before native correlation |
| Stored correlations exist | Reuse them; their presence does not prove an earlier full rule run succeeded |
| No stored correlations | Check installed `sf.py --help`, then run its native `-C SCAN_ID` workflow |
| `--force-correlation` | Rerun native rules, including when stored rows exist |
| `--skip-correlation` | Read stored rows without native execution |
| `--scan-id latest` | Select the newest scan by creation time, including unfinished scans that are then rejected |
| `--correlation-timeout SECONDS` | Bound each native subprocess; default 300 seconds |

Force and skip are mutually exclusive. Native versions may **append** results
on rerun; force does not delete or replace historical correlations. Exports group
by rule ID and deduplicate assets, while retaining all evidence. Stale native
results remain until handled through the deployment's own supported workflow.

Both native subprocesses use the selected interpreter, environment and sf.py
working directory. The default interpreter is the converter's `sys.executable`.
`--sf-data-path` explicitly sets `SPIDERFOOT_DATA`; omitting it preserves the
current environment. A child-process guard checks the native database identity
before its initializer opens the database, checks the scan again, and confirms
native completion. The converter then reads a fresh SQLite snapshot.

A native failure or timeout can leave partial database writes. Inspect the scan
before retrying; a later default invocation could otherwise reuse those rows.
Avoid concurrent correlation/status changes against the same scan. The native
class guard and deployment-specific process cleanup need live verification.

### Understand result status

| `status` | Meaning |
| --- | --- |
| `success` | One or more findings converted |
| `no_findings` | Zero converted findings; `executed_zero_findings` metadata confirms this native invocation completed without observed errors |
| `unknown` | No stored rows and correlation was skipped; not evidence of a clean scan |
| `error` | Conversion failed; no document is returned |

CLI conversion errors return exit code 1. `unknown` returns 0 with a warning, so
agents must inspect status. File exports cannot establish native scan completion.

## Finding quality and compatibility

SpiderFoot findings group by rule ID. Linked events are scoped to the selected
scan, and complete correlation rows and directly linked events are retained in
proof of concept. Explicit fields and recognized event types supply assets;
headlines remain evidence. If assets cannot be identified, a noted scan-target
or unresolved fallback requires analyst review. Unresolved placeholders are
excluded from `assets_count`.

Reconnaissance is Informational with CVSS unassessed by default. An explicit
source vector requires `cvss_rationale`; `assessed_priority` accepts a justified
analyst priority. Conflicting justified vectors abort. Other converters retain
legacy priority-to-CVSS defaults, reported as warnings. Validate the actual
security impact before importing.

Explicit reference URLs are retained without truncation; generic defaults fill
missing references. Raw rule logic remains evidence. Finding-library files are
included for future mapping work but are not automatically applied as scoring
rules.

The default document is a JSON list using the **local import profile**, not a
verified current tenant schema. It includes newline-delimited `affected_asset`.
`--include-structured-assets` adds `affected_assets`; components or
`--testing-type VALUE` enable it automatically. References use the custom-field
key `references`. Confirm these fields, blank CVSS, wrapped output, and exact
`finding_types` values against your AttackForge template before importing.

Common options:

```text
--project-id ID               Add projectId to each finding
--no-group                    Keep one finding per input record
--output-format wrapped       Wrap the document in a vulnerabilities object
--include-structured-assets   Add structured affected_assets
--testing-type VALUE          Use an exact tenant finding_types option
--json-result                 Print the structured result envelope
--validate-only               Validate the input as an existing import document
```

`--af-output-json` and `--af-project-id` remain aliases for output/project ID.
`--validate-only` uses the common parser and still requires an output argument;
it validates the input and does not write that output.

## Burp evidence

Export issues as XML; HTML reports are not parsed. Hosts become assets and
endpoint locations become components. Optional evidence cards use a light theme:

```sh
python3 burp2attackforge.py burp-issues.xml --output review.json \
  --evidence-dir evidence --evidence-format html
# With Chrome/Chromium installed:
python3 burp2attackforge.py burp-issues.xml --output review.json \
  --evidence-dir evidence --evidence-format png --evidence-timeout 30
```

The evidence helper redacts common authorization, cookie, API-key, password and
token patterns. Review output for residual sensitive data before sharing. PNG
rendering failures fall back to HTML where possible. Native SpiderFoot proof of
concept retains original source evidence and is not automatically redacted.

## Python, skills and MCP

```python
from attackforge_converters.service import convert_request

result = convert_request({
    "source": "spiderfoot",
    "input": "tests/fixtures/spiderfoot-correlations.json",
    "include_structured_assets": True,
})
if result.status == "error":
    raise RuntimeError(result.errors)
print(result.status, result.findings_count, result.assets_count)
```

The Python API returns an in-memory `ConversionResult`; `.to_dict()` supplies
the JSON envelope. It never imports findings into AttackForge. Database requests
may invoke native SpiderFoot and therefore write its database.

- [Request schema](schemas/conversion-request.schema.json) and [result schema](schemas/conversion-result.schema.json)
- [MCP tool contracts](schemas/mcp-tools.json) and [integration guide](docs/agent-interfaces.md)
- [SpiderFoot workflow skill](skills/spiderfoot2attackforge/SKILL.md)
- [Common converter workflow skill](skills/tool2attackforge/SKILL.md)

The MCP adapter calls the same core API. Hosts choose approved input roots and
trusted native executable settings. It is ready for registration in an existing
MCP server; this repository does not deploy that server or install the skills.
Schemas and skills are included in the source checkout/archive; the wheel
contains the Python package and CLI entry points.

## Validate before release

The local converter suite has 45 tests, including mocked native subprocess
integration and JSON Schema checks. Real SpiderFoot and AttackForge import tests
remain outstanding. The review CI tests Python 3.15 on Linux and macOS, validates
repository metadata, builds source/wheel packages, and smoke-tests installed
entry points outside the checkout. CI results must be checked in the draft PR.

There are no tag-triggered workflows, release jobs, package uploads or publishing
credentials in this deployment. Do not merge, tag, create a GitHub release or
publish a package until the maintainer explicitly approves after validation.

See [the review summary](docs/review-summary.md), [field mappings](docs/FIELD_MAPPING.md)
and [changelog](CHANGELOG.md). No distribution license has been selected in this
preview; do not assume open-source redistribution rights from repository visibility.
