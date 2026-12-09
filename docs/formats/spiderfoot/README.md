<p align="center">
  <a href="../../../README.md"><img src="../../branding/tool2attackforge-logo.png" alt="tool2attackforge" width="240"></a>
</p>

# 🕷️ SpiderFoot → AttackForge

[Back to tool2attackforge](../../../README.md)

[SpiderFoot](https://github.com/smicallef/spiderfoot) automates open-source
intelligence collection and attack-surface discovery. This converter reads its
correlation findings and linked events; it does not start reconnaissance scans.

## 🧩 Version support and testing

Verified on **2026-12-08** for **tool2attackforge 1.3.1**.

| Item | Supported or verified scope |
| --- | --- |
| Tool version reviewed | **4.0.0** ([version source](https://github.com/smicallef/spiderfoot/blob/0f815a203afebf05c98b605dba5cf0475a0ee5fd/spiderfoot/__version__.py)) |
| Input contract tested | Correlation JSON/CSV; modeled SQLite schema and native correlation CLI/import interfaces |
| Validation performed | Synthetic fixtures and mocked native subprocess paths, including failures and zero findings |
| Live-version status | No installed SpiderFoot 4.0.0 runtime was exercised; validate the actual installation before enabling native correlation |

Application release numbers, export schema numbers and fixture coverage are
listed separately. A parser test does not certify every release producing a
similar format. See the [project version matrix](../../../README.md#-tool-versions-and-test-coverage)
and [native verification record](../../native-formats.md).

## Watch a conversion

![Animated SpiderFoot sample conversion](../../media/spiderfoot.gif)

This replay uses real converter output and synthetic data. It demonstrates a file
conversion, not a native scan. [Static view](../../media/spiderfoot.png) ·
[Text transcript](../../media/spiderfoot.txt).

## 1. Try the sample

Run commands from the repository root using Python 3.15 or newer.
[Install instructions](../../../README.md#-install).

```sh
python3 spiderfoot2attackforge.py \
  examples/spiderfoot/correlations.json -o work/demo/spiderfoot.json
```

The [sample input](../../../examples/spiderfoot/correlations.json) has two
observations under one rule. Expected result: **one finding, two assets**.
`dev.example.test` and `stage.example.test` remain attached to the grouped finding.
The file-conversion warning is expected: an export cannot prove a native scan
completed or that all rules ran.

## 2. Convert an existing native scan

Use a finished scan in your actual SpiderFoot installation. Replace the scan ID,
sf.py location and interpreter below:

```sh
python3 spiderfoot2attackforge.py \
  --db-path "$HOME/.spiderfoot/spiderfoot.db" --scan-id SCAN_ID \
  --sf-path /opt/spiderfoot/sf.py \
  --sf-python /opt/spiderfoot/venv/bin/python \
  --sf-data-path "$HOME/.spiderfoot" \
  -o work/demo/spiderfoot.json --json-result
```

Upstream's default is `~/.spiderfoot/spiderfoot.db`, unless `SPIDERFOOT_DATA`
changes the directory. For `~/.spiderfoot/data/spiderfoot.db`, set both `--db-path`
and `--sf-data-path` to that deployment's paths. The converter rejects a mismatch
between its selected DB and the native DB before the native initializer opens it.
See the upstream [data-path helper](https://github.com/smicallef/spiderfoot/blob/master/spiderfoot/helpers.py)
and [database setting](https://github.com/smicallef/spiderfoot/blob/master/sf.py).

The converter requires `FINISHED`, reuses existing correlations or runs native
`sf.py -C SCAN_ID` when missing, then opens a fresh read snapshot. The selected
SpiderFoot interpreter can differ from the converter's Python 3.15 environment.

| Option | Use |
| --- | --- |
| `--force-correlation` | Rerun even when rows exist; native versions may append results |
| `--skip-correlation` | Read existing rows without native execution |
| `--scan-id latest` | Select the newest scan; it must still be finished |
| `--correlation-timeout 300` | Limit each native subprocess |
| `--no-group` | Keep one finding per correlation row |

Force and skip cannot be combined. Inspect partial rows after a native failure
before retrying. Do not run simultaneous correlation jobs against the same scan.

## 3. Review the output

```sh
python3 -m json.tool work/demo/spiderfoot.json
```

Check assets, source event hashes, correlation/rule/scan IDs and references.
Assets come from explicit fields and recognized linked events, not headlines.
Scan-target and unresolved fallbacks need analyst review. Reconnaissance defaults
to Informational with CVSS unassessed; adopting a source vector requires a
`cvss_rationale`. Use `assessed_priority` only where justified.

With `--json-result`, check `status` and `metadata.correlation_state`:

- `success`: findings were converted.
- `no_findings` with `executed_zero_findings`: this native run completed without observed errors and returned zero rows.
- `unknown` with `skipped_unknown`: no rows exist and execution was skipped; this is not a clean scan.
- `error`: no output document; an existing export is preserved.

Errors return 1. `unknown` returns 0 with a warning, so automation must inspect status.

## 4. Import into AttackForge

Use the vulnerability JSON import supported by your [AttackForge](https://attackforge.com/)
instance. First validate a sample against its actual template, including grouped
assets, reference custom fields and blank CVSS. This command prepares the file;
it does not send it to AttackForge.

For native API/configuration assumptions and troubleshooting, see the
[integration guide](../../agent-interfaces.md). Missing databases, unfinished
scans, absent native flags and failed correlation produce explicit errors.
