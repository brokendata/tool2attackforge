# Walkthrough samples and terminal demos

These examples contain synthetic data. They exercise the converter interfaces;
they are not reports from real assessments or promises of native vendor format
coverage. The Prowler, PingCastle, BloodHound and AzureHound JSON files are
flattened finding lists prepared for the current mappings.

Run from the repository root with Python 3.15 or newer:

```sh
python3 scripts/record_walkthroughs.py
```

The recorder runs all six source-specific CLIs, checks grouping/asset counts,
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
| PingCastle | 1 | 2 | Two example domains |
| BloodHound | 1 | 2 | Two reviewed sample objects |
| AzureHound | 1 | 2 | Two example cloud objects |

[Back to the format guides](../README.md#-choose-a-walkthrough).
