<p align="center">
  <img src="docs/branding/tool2attackforge-logo.png" alt="tool2attackforge: converging inputs forged into a report" width="640">
</p>

# tool2attackforge

Convert security-tool findings into grouped AttackForge JSON with assets,
evidence and references.

## 🎯 What is AttackForge?

[AttackForge](https://attackforge.com/) is a platform for managing penetration
tests and security assessments, including findings, evidence, reporting and
remediation. tool2attackforge prepares vulnerability import files for it;
conversion does not upload findings or create projects.

## 🧭 Choose a walkthrough

Each guide includes a short tool introduction, the original project link,
accepted inputs, a runnable example, an animated terminal replay and review steps.

| Format | Walkthrough | Accepted input |
| --- | --- | --- |
| SpiderFoot | [🕷️ SpiderFoot → AttackForge](docs/formats/spiderfoot/README.md) | Correlation JSON/CSV or a finished SQLite scan |
| Burp Suite | [📸 Burp → AttackForge](docs/formats/burp/README.md) | Issue XML, with optional HTTP evidence |
| Prowler | [☁️ Prowler → AttackForge](docs/formats/prowler/README.md) | Native OCSF/ASFF JSON or CSV |
| PingCastle | [🏰 PingCastle → AttackForge](docs/formats/pingcastle/README.md) | Native HealthcheckData XML |
| BloodHound | [🩸 BloodHound → AttackForge](docs/formats/bloodhound/README.md) | Native SharpHound JSON/ZIP (schema 5/6) |
| BloodBash | [🦑 BloodBash → AttackForge](docs/formats/bloodbash/README.md) | Native analyzed findings JSON, CSV or SARIF |
| AzureHound | [🔷 AzureHound → AttackForge](docs/formats/azurehound/README.md) | Native collector JSON/JSONL (schema 5) |

Commands follow `<tool>2attackforge`. The shared entry point is
`tool2attackforge --format SOURCE`.

## 🧩 Tool versions and test coverage

Verified on **2026-12-08**. These are the versions and input contracts checked
for **tool2attackforge 1.3.1**. Native-reader additions require this release or
newer; they are not included in the 1.3.0 packages.

| Tool | Application version evidence | Export versions / validation |
| --- | --- | --- |
| SpiderFoot | **4.0.0** source reviewed | Correlation files, SQLite and native CLI/import contract tested with fixtures/mocks; no live installation run |
| Burp Suite | **No numbered release validated** | Unversioned synthetic issue XML; HTTP evidence and endpoint grouping tested |
| Prowler | **5.55.0** source reviewed | Native OCSF/ASFF JSON and CSV fixture tests; no live scan/export run |
| PingCastle | **3.4.1.38** real report converted; **4.1.2.0** source reviewed | HealthcheckData XML; 66 real-report rules read, 45 exported, 21 zero-point rules skipped |
| BloodHound / SharpHound | **Collector/application release unverified** | SharpHound export schemas **5 and 6**, JSON/ZIP fixtures; no graph-analysis parity claim |
| AzureHound | **Collector release unverified**; pinned source revision reviewed | Azure export schema **5** and native JSONL wrapper fixtures |
| BloodBash | **1.6.0** export code reviewed | Findings JSON/CSV and SARIF **2.1.0** fixtures; no analyzer run |

Schema **5/6** and SARIF **2.1.0** are format versions, not tool application
versions. Source inspection, fixture tests and real-report conversion are
distinct validation levels. Other application releases are unverified; each
[format walkthrough](#-choose-a-walkthrough) lists its exact coverage and limits.
The AttackForge tenant/server version and live import compatibility have not
been validated against a numbered release.

## 🚀 Install

Requires **Python 3.15 or newer**. Clone the current source to get the walkthroughs
and sample files:

```sh
git clone https://github.com/brokendata/tool2attackforge.git
cd tool2attackforge
python3 tool2attackforge.py --list-formats
```

Run directly from the clone, or install the CLI with pipx:

```sh
pipx install --python python3.15 .
tool2attackforge --list-formats
```

The package is named `attackforge-converters`; remove it with
`pipx uninstall attackforge-converters`. Download released packages from
[GitHub Releases](https://github.com/brokendata/tool2attackforge/releases).

## 🔥 Terminal identity

These banner options are included in **1.3.3 and newer**.

Show the forge mark and installed version:

```sh
tool2attackforge --banner
# From a checkout:
python3 tool2attackforge.py --banner
```

All seven source commands support `--banner`. Normal interactive conversions
show the mark on stderr; use `--no-banner` to hide it. Redirected/piped runs and
`--json-result` conversions suppress the automatic banner. `NO_COLOR` disables
ANSI colors. Python/MCP results and AttackForge documents contain no branding.

## 🎬 Try a conversion

```sh
python3 spiderfoot2attackforge.py \
  examples/spiderfoot/correlations.json -o work/demo/spiderfoot.json
```

![Sample SpiderFoot conversion](docs/media/spiderfoot.gif)

The replay uses actual converter output and synthetic sample data; no live scan
was performed. [Follow the SpiderFoot walkthrough](docs/formats/spiderfoot/README.md)
or [choose another format](#-choose-a-walkthrough).

## 📋 Review before import

- Validate output against your AttackForge instance's current import template.
- Check affected assets, evidence, references and CVSS before importing.
- SpiderFoot reconnaissance defaults to Informational with CVSS unassessed.
- Native PingCastle, Prowler and graph observations leave CVSS unassessed.
- BloodBash scores express heuristic priority, not CVSS; affected-object IDs need review.
- Collector imports report bounded observations; BloodBash imports analyzed findings.
- Native SpiderFoot reruns can append rows; inspect partial results after failures.
- Review exported evidence for sensitive data before sharing.

Use `--json-result` for structured status, counts, warnings and errors. The output
file contains only the AttackForge document. Conversion failures preserve an
existing output file. See [field mappings](docs/FIELD_MAPPING.md) and each format's
guide for options and limitations.

## 🤖 Python, skills and MCP

The shared Python API is `attackforge_converters.service.convert_request`.
MCP adapters and skills call the same converter logic.

- [Python/MCP integration guide](docs/agent-interfaces.md)
- [Request schema](schemas/conversion-request.schema.json) · [Result schema](schemas/conversion-result.schema.json)
- [MCP contracts](schemas/mcp-tools.json)
- [Common converter workflow](skills/tool2attackforge/SKILL.md)
- Source skills: [SpiderFoot](skills/spiderfoot2attackforge/SKILL.md), [Burp](skills/burp2attackforge/SKILL.md), [Prowler](skills/prowler2attackforge/SKILL.md), [PingCastle](skills/pingcastle2attackforge/SKILL.md), [BloodHound](skills/bloodhound2attackforge/SKILL.md), [AzureHound](skills/azurehound2attackforge/SKILL.md), [BloodBash](skills/bloodbash2attackforge/SKILL.md)

The source tree contains eight skill definitions: one common workflow and one
for each converter. Install the desired skill folders through your agent's skill
installation process; copying documentation does not register an MCP server.
Release **1.3.2** includes all eight definitions in the source archive and a
dedicated `tool2attackforge-skills-1.3.2.zip` download on
[GitHub Releases](https://github.com/brokendata/tool2attackforge/releases/tag/v1.3.2).
Extract the skills ZIP and install the desired folders with your agent. The
wheel installs the converter commands; skill definitions are supplied separately.
The older 1.3.1 archives contain only the common and SpiderFoot skills.
All source workflows call the same shared Python API or MCP tool2attackforge tool;
their skill names do not imply additional MCP tools.

MCP host registration and skill installation are separate steps. No MCP server
or AttackForge import is deployed automatically.

## ✅ Development and validation

```sh
python3.15 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
python -m unittest discover -s tests -v
python scripts/check_repository.py
python scripts/record_walkthroughs.py
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` instead.
The suite covers native report parsing and the shared framework. CI checks Python 3.15, package builds and installed
entry points. See the [validation checklist](docs/deployment-validation.md).
Terminal demos are reproducible; see [sample and demo maintenance](examples/README.md).
Live SpiderFoot and AttackForge tenant compatibility still need validation.

## 📝 Changelog

Newest changes first. See [CHANGELOG.md](CHANGELOG.md) for full history.

| Date | Changes |
| --- | --- |
| 2026-12-09 — 1.3.3 | Project logo, terminal branding and refreshed walkthrough animations |
| 2026-12-09 — 1.3.2 | Dedicated skills for all seven converters plus the common workflow; downloadable skills bundle |
| 2026-12-08 — 1.3.1 | Restore native XML/JSON/CSV/ZIP readers; add BloodBash findings import; update walkthroughs, version support and demos |
| 2026-12-08 — 1.3.0 | Native correlation checks, grouped evidence, agent interfaces and Python 3.15 support |
| 2026-08-21 — 1.2.2 | Burp evidence timeouts and light-theme cards |

No distribution license has been selected.
