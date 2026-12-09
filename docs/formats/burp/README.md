<p align="center">
  <a href="../../../README.md"><img src="../../branding/tool2attackforge-logo.png" alt="tool2attackforge" width="240"></a>
</p>

# 📸 Burp Suite → AttackForge

[Back to tool2attackforge](../../../README.md)

[Burp Suite](https://portswigger.net/burp) is PortSwigger's toolkit for testing web
application security. This converter reads existing issue XML, groups related
issues, and preserves endpoint-specific evidence.

## 🧩 Version support and testing

Verified on **2026-12-08** for **tool2attackforge 1.3.1**.

| Item | Supported or verified scope |
| --- | --- |
| Tool version tested | **Not established**; no numbered Burp Suite release has been validated |
| Input contract tested | Burp issue XML, including base64 HTTP messages and grouped endpoints |
| Validation performed | Synthetic XML fixtures; evidence rendering and browser timeout behavior tested with mocks |
| Live-version status | Fixtures do not contain a producer version; no live Burp export or release-wide compatibility claim |

Application release numbers, export schema numbers and fixture coverage are
listed separately. A parser test does not certify every release producing a
similar format. See the [project version matrix](../../../README.md#-tool-versions-and-test-coverage)
and [native verification record](../../native-formats.md).

## Watch a conversion

![Animated Burp sample conversion](../../media/burp.gif)

The replay uses real converter output and synthetic XML, not a live scan.
[Static view](../../media/burp.png) · [Text transcript](../../media/burp.txt).

## 1. Export or inspect the input

Export the issues you want to report from Burp as **XML**. Burp HTML reports are
not supported. Include request/response messages if they are needed as evidence;
base64-encoded messages in the XML are decoded by the converter.

The [sample XML](../../../examples/burp/issues.xml) contains two instances of
one finding on `/login` and `/dashboard` at `app.example.test`. It uses synthetic
requests and responses. For the original tool's workflow, see
[PortSwigger's reporting documentation](https://portswigger.net/burp/documentation/desktop/running-scans/reporting).

## 2. Convert the sample

Run from the repository root with Python 3.15 or newer.
[Install instructions](../../../README.md#-install).

```sh
python3 burp2attackforge.py \
  examples/burp/issues.xml -o work/demo/burp.json
```

Expected result: **one finding, one host asset, two endpoint components**.
Each component retains its issue details, confidence, source serial and HTTP
evidence. Related issues group by title; `--no-group` keeps separate findings.

To print a structured result alongside the saved document:

```sh
python3 tool2attackforge.py --format burp \
  examples/burp/issues.xml -o work/demo/burp.json --json-result
```

## 3. Add evidence cards

Generate light-theme HTML cards without a browser dependency:

```sh
python3 burp2attackforge.py examples/burp/issues.xml \
  -o work/demo/burp.json --evidence-dir work/demo/evidence --evidence-format html
```

For PNG cards, install Chrome/Chromium and use:

```sh
python3 burp2attackforge.py examples/burp/issues.xml \
  -o work/demo/burp.json --evidence-dir work/demo/evidence \
  --evidence-format png --evidence-timeout 30
```

PNG failures fall back to HTML where possible. Evidence cards are separate files:
keep them with the export and attach them through your AttackForge workflow if
needed. The converter does not upload the cards or embed them as attachments.

## 4. Review and import

```sh
python3 -m json.tool work/demo/burp.json
```

Check that the host is the asset and that each tested URL appears as a component.
Confirm the issue description, remediation, references and CVSS. Source vectors
are retained when present; otherwise legacy priority-based defaults need review.

The helper redacts common authorization, cookie, API-key, password and token
patterns. Inspect the result for residual secrets and sensitive response bodies
before sharing. Do not assume redaction covers every application-specific field.

Validate a sample against your [AttackForge](https://attackforge.com/) import
template. Burp defaults to the `web_application` testing-type value; use
`--testing-type VALUE` if your instance uses a different configured option.
Review structured assets and components against that template.

## Troubleshooting

- HTML reports are not parsed; export issue XML instead.
- XML without issue records is an error, not a clean scan result.
- Missing HTTP evidence usually means it was omitted from the source export.
- A missing/timed-out browser can produce HTML instead of PNG; inspect the evidence directory.
- The JSON output and evidence files are local; import/upload them separately.
