<p align="center">
  <img src="docs/branding/tool2attackforge-logo.png" alt="tool2attackforge: converging inputs forged into a report" width="640">
</p>

[![Release](https://img.shields.io/github/v/release/brokendata/tool2attackforge)](https://github.com/brokendata/tool2attackforge/releases/latest)
[![Python requirement](https://img.shields.io/badge/Python-3.15%2B-3776AB?logo=python&logoColor=white)](#installation)
[![CI](https://github.com/brokendata/tool2attackforge/actions/workflows/ci.yml/badge.svg)](https://github.com/brokendata/tool2attackforge/actions/workflows/ci.yml)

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

## Supported inputs

Each walkthrough explains the accepted formats and limits.
See [supported versions and validation](docs/supported-versions.md) when checking
an export from a particular tool. Confirm the generated file against your
AttackForge import template before importing it.

## Installation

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

## 🤖 Use it with an assistant

Use the [converter skills](skills/tool2attackforge/SKILL.md) to guide conversion
and review. [Assistant setup](docs/assistant-workflows.md) covers installing the
skills; [Python and MCP integration](docs/agent-interfaces.md) covers automation.
Conversion prepares a file. Importing it into AttackForge is a separate action.

## Contributing

See [development and validation](docs/development.md) for setup, tests, package
checks, and rebuilding the walkthroughs.

## 📝 Changelog

Newest changes first. See [CHANGELOG.md](CHANGELOG.md) for full history.

| Date | Changes |
| --- | --- |
| 2026-12-09 — 1.3.4 | Clearer conversion guides, assistant setup and release/Python/CI information |
| 2026-12-09 — 1.3.3 | Project logo, terminal branding and refreshed walkthrough animations |
| 2026-12-09 — 1.3.2 | Dedicated skills for all seven converters plus the common workflow; downloadable skills bundle |
| 2026-12-08 — 1.3.1 | Restore native XML/JSON/CSV/ZIP readers; add BloodBash findings import; update walkthroughs, version support and demos |
| 2026-12-08 — 1.3.0 | Native correlation checks, grouped evidence, agent interfaces and Python 3.15 support |
| 2026-08-21 — 1.2.2 | Burp evidence timeouts and light-theme cards |

No distribution license has been selected.
