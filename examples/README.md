# Walkthrough samples and terminal demos

These examples contain synthetic data shaped like the tools' native exports:
PingCastle XML, Prowler OCSF JSON, SharpHound JSON, AzureHound wrappers,
BloodBash findings JSON, Burp XML and SpiderFoot correlation JSON. Older
`findings.json` samples demonstrate optional legacy compatibility only.

Run from the repository root with Python 3.15 or newer:

```sh
python3 scripts/record_walkthroughs.py
```

The recorder runs all seven source-specific CLIs, checks grouping/asset counts,
and writes their actual output under `docs/media/`. Temporary output locations
are replaced with the documented `work/demo/...` paths in the transcripts.
No scans, network calls, native correlation runs or imports are performed.

Regenerate the GIF and static terminal views with the optional Pillow library:

```sh
python -m pip install Pillow
python scripts/render_terminal_demos.py
```

Use `--font /path/to/monospace.ttf` to choose a font. The renderer otherwise tries
Menlo on macOS, DejaVu Sans Mono on Linux, then Pillow's default font. The GIFs
replay the recorded text; they are not live terminal captures. Each format's
walkthrough also links a static PNG and plain text transcript.

Expected results:

| Format | Findings | Assets | Additional detail |
| --- | --- | --- | --- |
| SpiderFoot | 1 | 2 | Two observations under one rule |
| Burp | 1 | 1 | Two endpoint components |
| Prowler | 1 | 2 | Two sample storage resources |
| PingCastle | 1 | 1 | Native XML risk rule and domain |
| BloodHound | 1 | 2 | Two native SharpHound user properties |
| BloodBash | 1 | 0 | Two raw findings; asset identities unresolved in source |
| AzureHound | 1 | 2 | Two native AzureHound ownership payloads |

[Back to the format guides](../README.md#-choose-a-walkthrough).

## Producer versions

Synthetic samples model the source versions and export schemas listed in the
[tool version matrix](../README.md#-tool-versions-and-test-coverage). A synthetic
version field is sample metadata, not proof that the producer was run. See each
format README for real-report, fixture and source-inspection coverage.

## Branded walkthrough replays

Each replay first runs the source command with `--banner`, then runs the native
sample conversion. Both commands and their real output are recorded in order.
The banner is explicitly requested because the recorder captures output through
pipes; automatic banners remain suppressed in automated conversions. Regenerate
transcripts before rendering the GIF/PNG views so their installed version stays
current. The new branded replays require the source revision with banner support.
