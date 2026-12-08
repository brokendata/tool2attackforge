# tool2attackforge

Convert security-tool findings into grouped AttackForge JSON with assets,
evidence and references.

## 🧰 Supported inputs

| Format | Input | Coverage |
| --- | --- | --- |
| `spiderfoot` | Correlation JSON/CSV or SQLite | Scan checks, native correlation, linked events and assets |
| `prowler` | Flattened finding JSON/CSV | Check, resource, evidence and remediation fields |
| `pingcastle` | Flattened finding JSON/CSV | Rule/domain records; native XML is not supported |
| `bloodhound` | Flattened finding JSON/CSV | Finding/query records; raw graphs are not analyzed |
| `azurehound` | Flattened finding JSON/CSV | Finding/relationship records; raw graphs are not analyzed |
| `burp` | Burp issue XML | Grouped issues, host assets, endpoint components and evidence cards |

Use `tool2attackforge --format SOURCE` or a source-specific command such as
`spiderfoot2attackforge`. All commands follow `<tool>2attackforge`.

## 🚀 Install

Requires **Python 3.15 or newer**. Conversion uses the standard library.
SpiderFoot needs its own installed dependencies and configured environment.
Chrome/Chromium is optional for PNG evidence cards.

```sh
git clone --branch v1.3.0 https://github.com/brokendata/tool2attackforge.git
cd tool2attackforge
python3 tool2attackforge.py --list-formats
```

Run from the clone, or install the commands with pipx:

```sh
pipx install --python python3.15 .
tool2attackforge --list-formats
```

The package name is `attackforge-converters`; its main command is
`tool2attackforge`. Remove it with `pipx uninstall attackforge-converters`.

## ⚡ Quick start

Convert the sample SpiderFoot records into one finding with two assets:

```sh
python3 tool2attackforge.py --format spiderfoot \
  tests/fixtures/spiderfoot-correlations.json \
  --output review.json --include-structured-assets --json-result
```

Other examples:

```sh
python3 prowler2attackforge.py prowler-findings.json --output review.json
python3 burp2attackforge.py burp-issues.xml --output review.json
```

`review.json` contains the import document. `--json-result` prints status,
counts, warnings and errors separately. Conversion failures leave an existing
output untouched. Output cannot overwrite the source file or database.

## 🕷️ SpiderFoot

### Database location

Upstream defaults to `~/.spiderfoot/spiderfoot.db`. `SPIDERFOOT_DATA` overrides
the directory, so `SPIDERFOOT_DATA=~/.spiderfoot/data` selects
`~/.spiderfoot/data/spiderfoot.db`. Use the path configured by your installation.
See the upstream [data-path helper](https://github.com/smicallef/spiderfoot/blob/master/spiderfoot/helpers.py)
and [database setting](https://github.com/smicallef/spiderfoot/blob/master/sf.py).

### Export a finished scan

This example uses the upstream default data directory. Replace the sf.py and
interpreter paths with your SpiderFoot installation:

```sh
python3 spiderfoot2attackforge.py \
  --db-path "$HOME/.spiderfoot/spiderfoot.db" --scan-id SCAN_ID \
  --sf-path /opt/spiderfoot/sf.py \
  --sf-python /opt/spiderfoot/venv/bin/python \
  --sf-data-path "$HOME/.spiderfoot" \
  --output review.json --json-result
```

If your database is under `~/.spiderfoot/data`, use
`--db-path "$HOME/.spiderfoot/data/spiderfoot.db"` and
`--sf-data-path "$HOME/.spiderfoot/data"` instead. The latter sets
`SPIDERFOOT_DATA` for native execution; omitting it preserves the environment.
The converter rejects a mismatch between the selected and native databases.

| Condition or option | Behavior |
| --- | --- |
| Missing database, unknown scan or unsupported schema | Fail without exporting |
| Scan is not `FINISHED` | Stop before correlation |
| Stored correlations exist | Reuse them |
| No stored correlations | Verify native CLI support, run `sf.py -C SCAN_ID`, then requery |
| `--force-correlation` | Rerun native rules, even when rows exist |
| `--skip-correlation` | Read stored rows only |
| `--scan-id latest` | Select the newest scan; reject it if unfinished |
| `--correlation-timeout SECONDS` | Limit each native subprocess; default 300 seconds |

Force and skip are mutually exclusive. Native reruns may append results;
force does not delete historical rows. Exports group by rule ID and retain
all evidence while deduplicating assets.

A native failure can leave partial rows. Inspect the scan before retrying:
a later run could reuse them. Existing rows alone do not prove a full prior
correlation run succeeded. Avoid concurrent correlation jobs for the same scan.

The converter uses Python 3.15; `--sf-python` selects SpiderFoot's own compatible
interpreter. Without that option, native execution uses the converter interpreter.

### Result status

| Status | Meaning |
| --- | --- |
| `success` | One or more findings converted |
| `no_findings` | Zero findings; `executed_zero_findings` metadata confirms a completed native run without observed errors |
| `unknown` | Correlation was skipped and no rows exist; this does not establish a clean scan |
| `error` | Conversion failed; no document returned |

Errors return exit code 1. `unknown` returns 0 with a warning, so agents must
check status. File exports cannot verify native scan completion.

## 📋 Findings and import fields

SpiderFoot retains correlation rows and directly linked events in proof of
concept. Assets come from explicit fields or recognized linked events. Missing
assets use a noted scan-target or unresolved fallback that needs review.
Unresolved placeholders do not count toward `assets_count`.

Reconnaissance defaults to Informational with CVSS unassessed. A source vector
requires `cvss_rationale`; `assessed_priority` records an analyst's priority.
Conflicting justified vectors fail. Other converters retain legacy CVSS defaults
and report a warning. Finding-library files are included but not applied as
scoring rules.

The default JSON list follows the local import profile. Confirm compatibility
with your AttackForge template before importing:

- `affected_asset` contains newline-separated assets.
- `--include-structured-assets` adds `affected_assets`.
- Components and `--testing-type VALUE` enable structured assets automatically.
- References use the `references` custom field; supplied URLs are not truncated.
- Blank CVSS, wrapped output and `finding_types` values need tenant validation.

Common options:

```text
--project-id ID               Add projectId to findings
--no-group                    Keep one finding per record
--output-format wrapped       Wrap output in a vulnerabilities object
--include-structured-assets   Add structured assets
--testing-type VALUE          Use an exact tenant finding_types value
--json-result                 Print the result envelope
--validate-only               Validate an existing import document
```

`--af-output-json` and `--af-project-id` remain aliases. `--validate-only` still
requires an output argument, but validates only the input and writes no output.

## 📸 Burp evidence

Export issues as XML. Hosts become assets and endpoint locations become components.
Create HTML cards, or PNG cards with Chrome/Chromium installed:

```sh
python3 burp2attackforge.py burp-issues.xml --output review.json \
  --evidence-dir evidence --evidence-format html
python3 burp2attackforge.py burp-issues.xml --output review.json \
  --evidence-dir evidence --evidence-format png --evidence-timeout 30
```

The helper redacts common credential patterns; review for residual sensitive
data before sharing. PNG failures fall back to HTML where possible.
SpiderFoot evidence retains original data without automatic redaction.

## 🤖 Python, skills and MCP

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

The API returns an in-memory result; `.to_dict()` creates its JSON envelope.
It does not import findings into AttackForge. Database requests may run native
SpiderFoot and write its database.

- [Request schema](schemas/conversion-request.schema.json) · [Result schema](schemas/conversion-result.schema.json)
- [MCP contracts](schemas/mcp-tools.json) · [Integration guide](docs/agent-interfaces.md)
- [SpiderFoot skill](skills/spiderfoot2attackforge/SKILL.md) · [Common converter skill](skills/tool2attackforge/SKILL.md)

The MCP adapter shares the core API. Hosts set approved input roots and trusted
native paths. Register it in an existing MCP server; server deployment and skill
installation are separate steps. Schemas and skills ship in the source archive;
the wheel contains the Python package and command entry points.

## ✅ Validation

```sh
python3.15 -m venv .venv
# macOS / Linux:
. .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e '.[test]'
python -m unittest discover -s tests -v
python scripts/check_repository.py
```

The suite contains 45 tests. CI tests Python 3.15 on Linux and macOS, builds
source/wheel packages, and checks installed commands outside the checkout.
Live SpiderFoot and AttackForge import validation remain outstanding.
See the [validation checklist](docs/deployment-validation.md).

GitHub source releases are available from the [releases page](https://github.com/brokendata/tool2attackforge/releases).
No distribution license has been selected.

## 📝 Changelog

Newest changes first. See [CHANGELOG.md](CHANGELOG.md) for full history.

| Date | Changes |
| --- | --- |
| 2026-12-08 — 1.3.0 | Native correlation checks, grouped evidence, agent interfaces, Python 3.15 CI and clearer setup instructions |
| 2026-08-21 — 1.2.2 | Burp evidence timeouts and light-theme cards |
| 2026-08-21 — 1.2.1 | Burp endpoint components and cleaner narratives |

Further details: [field mappings](docs/FIELD_MAPPING.md) · [review summary](docs/review-summary.md).
