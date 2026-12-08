from __future__ import annotations

import base64
import html
import logging
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

from ..common.attackforge_schema import Finding


LOGGER = logging.getLogger(__name__)


_SECRET_HEADERS = re.compile(
    r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key):\s*.*$"
)
_TOKEN_FIELDS = re.compile(
    r'(?i)("?(?:access_token|refresh_token|id_token|api_key|password|secret)"?\s*[:=]\s*)'
    r'("[^"]*"|[^&\s,}]+)'
)
_TAG = re.compile(r"<[^>]+>")
_URL = re.compile(r"https?://[^\s<>'\"\])]+")
_CVSS_VECTOR = re.compile(r"CVSS:3\.[01]/(?:[A-Z]{1,4}:[A-Z](?:\.[A-Z])?/?)+", re.I)
_SCANNER_METADATA = re.compile(
    r"(?im)^\s*(?:affected\s+scope|issue\s+type|confidence|severity|cvss(?:v3(?:\.1)?(?:\s+base\s+score)?|\s+score)?)\s*:\s*.*(?:\n|$)"
)
_REFERENCES_HEADING = re.compile(r"(?im)^\s*references?\s*:?[ \t]*$")


@dataclass
class BurpIssue:
    serial: str
    issue_type: str
    name: str
    host: str
    path: str
    location: str
    severity: str
    confidence: str
    description: str
    detail: str
    remediation: str
    remediation_detail: str
    references: list[str]
    request: str
    response: str
    cvss_vector: str | None = None

    @property
    def asset(self) -> str:
        for value in (self.host, self.location):
            parsed = urlsplit(value)
            if parsed.hostname:
                return parsed.hostname
        return self.host or "Unknown asset"

    @property
    def component(self) -> str:
        return self.location or self.path or self.host or "Application root"


def _text(node: ET.Element, name: str, default: str = "") -> str:
    child = node.find(name)
    return (child.text or default).strip() if child is not None else default


def _rich_text(node: ET.Element, name: str) -> str:
    value = _text(node, name)
    value = re.sub(r"(?i)<br\s*/?>", "\n", value)
    value = re.sub(r"(?i)</(?:p|li|div|h[1-6])>", "\n", value)
    return re.sub(r"\n{3,}", "\n\n", html.unescape(_TAG.sub("", value))).strip()


def _message(node: ET.Element | None) -> str:
    if node is None or not node.text:
        return ""
    raw = node.text.strip()
    if node.get("base64", "false").lower() == "true":
        try:
            return base64.b64decode(raw).decode("utf-8", errors="replace")
        except (ValueError, TypeError):
            return "[Unable to decode Burp message]"
    return raw


def redact_http(message: str) -> str:
    message = _SECRET_HEADERS.sub(lambda m: f"{m.group(1)}: [REDACTED]", message)
    return _TOKEN_FIELDS.sub(lambda m: f"{m.group(1)}[REDACTED]", message)


def _extract_references(*values: str) -> list[str]:
    result: list[str] = []
    for value in values:
        for url in _URL.findall(value or ""):
            url = url.rstrip(".,;:")
            if url not in result:
                result.append(url)
    return result


def _clean_narrative(value: str, remove_reference_section: bool = False) -> str:
    """Remove scanner bookkeeping that belongs in dedicated AttackForge fields."""
    if remove_reference_section:
        match = _REFERENCES_HEADING.search(value)
        if match:
            value = value[:match.start()]
    value = _SCANNER_METADATA.sub("", value)
    value = re.sub(r"(?im)^\s*CVSS:3\.[01]/\S+\s*$", "", value)
    if remove_reference_section:
        value = re.sub(r"(?im)^\s*(?:[-*]\s*)?https?://\S+\s*$", "", value)
    return re.sub(r"\n{3,}", "\n\n", value).strip()


def parse_burp_xml(path: str | Path) -> list[BurpIssue]:
    issues: list[BurpIssue] = []
    with Path(path).open('rb') as stream:
        for _event, node in ET.iterparse(stream, events=("end",)):
            if node.tag != "issue":
                continue
            messages = node.find("requestresponse")
            request_node = messages.find("request") if messages is not None else None
            response_node = messages.find("response") if messages is not None else None
            host = _text(node, "host")
            location = _text(node, "location")
            if not location and host:
                location = f"{host.rstrip('/')}/{_text(node, 'path').lstrip('/')}"
            background = _rich_text(node, "issueBackground")
            detail = _rich_text(node, "issueDetail")
            remediation_background = _rich_text(node, "remediationBackground")
            remediation_detail = _rich_text(node, "remediationDetail")
            reference_text = _rich_text(node, "references")
            combined = "\n".join((background, detail, remediation_background, remediation_detail, reference_text))
            vector_match = _CVSS_VECTOR.search(combined)
            refs = _extract_references(reference_text, remediation_background, remediation_detail)
            issues.append(BurpIssue(
                serial=_text(node, "serialNumber"), issue_type=_text(node, "type"),
                name=_text(node, "name", "Untitled Burp finding"), host=host,
                path=_text(node, "path"), location=location,
                severity=_text(node, "severity", "Information"),
                confidence=_text(node, "confidence", "Unknown"),
                description=_clean_narrative(background),
                detail=_clean_narrative(detail),
                remediation=_clean_narrative(remediation_background, True),
                remediation_detail=_clean_narrative(remediation_detail, True),
                references=refs, request=redact_http(_message(request_node)),
                response=redact_http(_message(response_node)),
                cvss_vector=vector_match.group(0) if vector_match else None,
            ))
            node.clear()
    if not issues:
        raise ValueError(f"no Burp issues found in XML export: {path}")
    return issues


def _excerpt(value: str, limit: int = 6000) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + f"\n\n[Truncated; {len(value) - limit} characters omitted]"


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-")[:70] or "burp-finding"


def evidence_html(issue: BurpIssue) -> str:
    def esc(value: str) -> str:
        return html.escape(value, quote=True)
    return f"""<!doctype html><html><head><meta charset=\"utf-8\"><style>
html,body{{background:#fff}}body{{font:14px system-ui,-apple-system,sans-serif;margin:32px;color:#111}}main{{max-width:1180px;margin:auto;background:#fff;padding:28px;border:1px solid #d6d9de;border-radius:10px}}
h1{{font-size:24px;margin:0 0 8px;color:#111}}.meta{{color:#444;margin-bottom:22px}}h2{{font-size:16px;margin-top:24px;color:#111;border-bottom:1px solid #ddd;padding-bottom:6px}}p{{white-space:pre-wrap}}pre{{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word;background:#fff;color:#111;padding:18px;border:1px solid #b9bec6;border-radius:6px;max-height:680px;overflow:hidden}}.sev{{font-weight:700;color:#8b0000}}
@media print{{body{{margin:0}}main{{border:0;border-radius:0}}}}
</style></head><body><main><h1>{esc(issue.name)}</h1><div class=\"meta\"><span class=\"sev\">{esc(issue.severity)}</span> · Confidence: {esc(issue.confidence)} · Burp serial: {esc(issue.serial or 'n/a')}<br>{esc(issue.asset)}</div>
<h2>Finding evidence</h2><p>{esc(issue.description or 'See the captured HTTP exchange below.')}</p>
<h2>HTTP request (sensitive values redacted)</h2><pre>{esc(_excerpt(issue.request) or '[No request captured]')}</pre>
<h2>HTTP response (sensitive values redacted)</h2><pre>{esc(_excerpt(issue.response) or '[No response captured]')}</pre></main></body></html>"""


def _browser_command() -> str | None:
    for name in ("chromium", "chromium-browser", "google-chrome", "Google Chrome"):
        found = shutil.which(name)
        if found:
            return found
    mac = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    return str(mac) if mac.exists() else None


def write_evidence(issue: BurpIssue, directory: Path, image_format: str, timeout: float = 30.0) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    stem = f"{_slug(issue.name)}-{issue.serial or issue.issue_type or 'issue'}"
    card = directory / f"{stem}.html"
    card.write_text(evidence_html(issue), encoding="utf-8")
    if image_format == "html":
        return card.name
    browser = _browser_command()
    if not browser:
        LOGGER.warning("Chrome/Chromium not found; keeping HTML evidence for %s", issue.name)
        return card.name
    image = directory / f"{stem}.png"
    with tempfile.TemporaryDirectory(prefix="burp-evidence-chrome-") as profile:
        command = [
            browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
            "--disable-background-networking", "--disable-extensions", "--disable-sync",
            "--metrics-recording-only", "--no-first-run", "--no-default-browser-check",
            "--run-all-compositor-stages-before-draw", "--virtual-time-budget=1000",
            f"--user-data-dir={profile}",
            "--window-size=1280,2200", f"--screenshot={image}", card.resolve().as_uri()
        ]
        try:
            subprocess.run(
                command, check=True, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, text=True, timeout=max(timeout, 1.0)
            )
        except subprocess.TimeoutExpired:
            if image.exists() and image.stat().st_size > 0:
                LOGGER.warning("Chrome created %s but did not exit within %.0fs; continuing", image.name, timeout)
                return image.name
            LOGGER.warning("Chrome timed out after %.0fs for %s; keeping HTML evidence", timeout, issue.name)
            return card.name
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or "Chrome exited without diagnostic output").strip().splitlines()[-1]
            LOGGER.warning("Chrome could not render PNG evidence for %s (%s); keeping HTML", issue.name, detail)
            return card.name
    if not image.exists() or image.stat().st_size == 0:
        raise RuntimeError(f"Chrome reported success but did not create evidence image: {image}")
    return image.name


def _proof(issue: BurpIssue, evidence_name: str | None) -> str:
    parts = [f"Burp identified this condition at component {issue.component} (confidence: {issue.confidence})."]
    if evidence_name:
        parts.append(f"Evidence file: {{{{{{{evidence_name}}}}}}}")
    if issue.request:
        parts.append("HTTP request:\n" + _excerpt(issue.request))
    if issue.response:
        parts.append("HTTP response:\n" + _excerpt(issue.response))
    return "\n\n".join(part for part in parts if part)


def convert(args: Any) -> list[Finding]:
    issues = parse_burp_xml(args.input)
    findings: list[Finding] = []
    evidence_dir = Path(args.evidence_dir) if getattr(args, "evidence_dir", None) else None
    for index, issue in enumerate(issues, start=1):
        if evidence_dir:
            LOGGER.info("Rendering Burp evidence %d/%d: %s", index, len(issues), issue.name)
        evidence_name = write_evidence(
            issue, evidence_dir, args.evidence_format,
            getattr(args, "evidence_timeout", 30.0)
        ) if evidence_dir else None
        component_notes = [part for part in (issue.detail, issue.remediation_detail, _proof(issue, evidence_name)) if part]
        component = {
            "name": issue.component,
            "notes": component_notes,
            "tags": [f"burp-serial:{issue.serial}", f"confidence:{issue.confidence.casefold()}"],
        }
        findings.append(Finding(
            title=issue.name, source="burp", assets=[issue.asset],
            description=issue.description or "Burp Suite identified a security condition in the tested application.",
            severity=issue.severity, cvss_vector=issue.cvss_vector, references=issue.references,
            remediation=issue.remediation or "Review the affected implementation and apply the control recommended by the Burp finding.",
            attack_scenario=f"An attacker may target the affected application to exploit the identified {issue.name} condition.",
            proof_of_concept="See the affected asset components for endpoint-specific detail and evidence.",
            source_id=issue.issue_type or issue.serial or None,
            tags=["web-application", f"confidence:{issue.confidence.casefold()}"],
            notes=[f"Burp issue type: {issue.issue_type}", f"Burp serial: {issue.serial}"],
            testing_type=getattr(args, "testing_type", None) or "web_application",
            asset_components={issue.asset: [component]},
        ))
    if args.no_group:
        return findings
    grouped: dict[str, Finding] = {}
    for finding in findings:
        key = finding.title.casefold().strip()
        if key not in grouped:
            grouped[key] = finding
            continue
        target = grouped[key]
        target.assets.extend(asset for asset in finding.assets if asset not in target.assets)
        target.references.extend(ref for ref in finding.references if ref not in target.references)
        target.notes.extend(note for note in finding.notes if note not in target.notes)
        for asset, components in finding.asset_components.items():
            target.asset_components.setdefault(asset, []).extend(
                component for component in components if component not in target.asset_components.get(asset, [])
            )
    return list(grouped.values())


def main() -> int:
    import sys
    from ..tool2attackforge import main as tool_main
    return tool_main(["--format", "burp", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
