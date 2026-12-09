import json
import sqlite3
import tempfile
import unittest
import subprocess
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from attackforge_converters.common.attackforge_schema import Finding, build_document
from attackforge_converters.common.cvss import score
from attackforge_converters.common.validation import validate_document
from attackforge_converters.converters.generic import convert_generic
from attackforge_converters.converters.spiderfoot2attackforge import convert
from attackforge_converters.converters.burp2attackforge import convert as convert_burp, evidence_html, parse_burp_xml, redact_http, write_evidence
from attackforge_converters.modules.builtin import register_builtins
from attackforge_converters.modules.registry import available_formats, get_module


class FrameworkTests(unittest.TestCase):
    def test_burp_xml_decodes_messages_and_redacts_secrets(self):
        import base64
        request = base64.b64encode(b"GET /private HTTP/1.1\r\nAuthorization: Bearer secret\r\nCookie: sid=abc\r\n\r\n").decode()
        response = base64.b64encode(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc\r\n\r\nhello").decode()
        xml = f'''<?xml version="1.0"?><issues><issue><serialNumber>1</serialNumber><type>2</type><name>Test issue</name><host>https://example.test</host><path>/private</path><location>https://example.test/private</location><severity>High</severity><confidence>Certain</confidence><issueBackground>Background</issueBackground><remediationBackground>Fix it</remediationBackground><requestresponse><request base64="true">{request}</request><response base64="true">{response}</response></requestresponse></issue></issues>'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "burp.xml"
            path.write_text(xml)
            issue = parse_burp_xml(path)[0]
        self.assertIn("Authorization: [REDACTED]", issue.request)
        self.assertIn("Cookie: [REDACTED]", issue.request)
        self.assertIn("Set-Cookie: [REDACTED]", issue.response)
        self.assertNotIn("secret", issue.request)

    def test_burp_redacts_json_token(self):
        self.assertEqual(redact_http('{"access_token":"secret"}'), '{"access_token":[REDACTED]}')

    def test_burp_evidence_uses_light_theme(self):
        xml = '<issues><issue><name>Theme</name><host>https://example.test</host><issueBackground>Detail</issueBackground></issue></issues>'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "burp.xml"; path.write_text(xml)
            page = evidence_html(parse_burp_xml(path)[0])
        self.assertIn("background:#fff", page)
        self.assertIn("color:#111", page)
        self.assertNotIn("background:#101827", page)

    def test_burp_png_timeout_continues_when_screenshot_exists(self):
        xml = '<issues><issue><serialNumber>1</serialNumber><name>Timeout</name><host>https://example.test</host></issue></issues>'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "burp.xml"; path.write_text(xml)
            issue = parse_burp_xml(path)[0]
            def hang_after_screenshot(command, **kwargs):
                screenshot = next(value.split("=", 1)[1] for value in command if value.startswith("--screenshot="))
                Path(screenshot).write_bytes(b"png")
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            with patch("attackforge_converters.converters.burp2attackforge._browser_command", return_value="chrome"), patch("attackforge_converters.converters.burp2attackforge.subprocess.run", side_effect=hang_after_screenshot):
                result = write_evidence(issue, root / "evidence", "png", timeout=1)
        self.assertTrue(result.endswith(".png"))

    def test_burp_moves_cvss_and_references_out_of_narrative(self):
        xml = '''<issues><issue><serialNumber>3</serialNumber><type>4</type><name>Noise</name><host>https://example.test</host><severity>High</severity><issueBackground>Affected scope: Root application response\nCVSSv3.1 Base Score: 9.8\nCVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\nUseful description.</issueBackground><remediationBackground>Apply the fix.\nREFERENCES\nCVSS v4.0 vector (reference only; not a field in the supplied AttackForge JSON template):\nhttps://owasp.org/test</remediationBackground></issue></issues>'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "burp.xml"
            path.write_text(xml)
            issue = parse_burp_xml(path)[0]
        self.assertEqual(issue.description, "Useful description.")
        self.assertEqual(issue.remediation, "Apply the fix.")
        self.assertEqual(issue.references, ["https://owasp.org/test"])
        self.assertTrue(issue.cvss_vector.startswith("CVSS:3.1/"))

    def test_burp_groups_endpoints_as_asset_components(self):
        xml = '''<issues>
        <issue><serialNumber>1</serialNumber><type>99</type><name>Reusable issue</name><host>https://app.example.test</host><path>/one</path><location>https://app.example.test/one</location><severity>High</severity><confidence>Certain</confidence><issueBackground>Generic background.</issueBackground><issueDetail>Instance one.</issueDetail><remediationBackground>Generic fix.</remediationBackground></issue>
        <issue><serialNumber>2</serialNumber><type>99</type><name>Reusable issue</name><host>https://app.example.test</host><path>/two</path><location>https://app.example.test/two</location><severity>High</severity><confidence>Firm</confidence><issueBackground>Generic background.</issueBackground><issueDetail>Instance two.</issueDetail><remediationBackground>Generic fix.</remediationBackground></issue>
        </issues>'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "burp.xml"
            path.write_text(xml)
            args = Namespace(input=str(path), evidence_dir=None, evidence_format="html", no_group=False, testing_type=None)
            findings = convert_burp(args)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].assets, ["app.example.test"])
        components = findings[0].asset_components["app.example.test"]
        self.assertEqual([component["name"] for component in components], ["https://app.example.test/one", "https://app.example.test/two"])
        self.assertEqual(findings[0].description, "Generic background.")
        self.assertNotIn("Instance one", findings[0].description)
        document = build_document(findings, grouped_assets=True)
        self.assertEqual(document[0]["affected_assets"][0]["components"], components)

    def test_modular_registry(self):
        register_builtins()
        self.assertEqual(available_formats(), ["azurehound", "bloodbash", "bloodhound", "burp", "pingcastle", "prowler", "spiderfoot"])
        self.assertEqual(get_module("blood-hound").name, "bloodhound")

    def test_cvss_reference_scores(self):
        self.assertEqual(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)

    def test_schema_groups_assets_and_references(self):
        finding = Finding("Exposure", "spiderfoot", ["a.test", "a.test", "b.test"], "Description", "High")
        document = build_document([finding], output_format="wrapped", grouped_assets=True)
        validate_document(document)
        item = document["vulnerabilities"][0]
        self.assertEqual([x["assetName"] for x in item["affected_assets"]], ["a.test", "b.test"])
        self.assertEqual(item["affected_asset"], "a.test\nb.test")
        refs = next(x["value"] for x in item["custom_fields"] if x["key"] == "references").splitlines()
        self.assertTrue(1 <= len(refs) <= 3)
        self.assertEqual(item["severity"], 8)

    def test_spiderfoot_json_groups_by_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sf.json"
            path.write_text(json.dumps([
                {"id": 1, "rule_id": "R1", "rule_name": "Host only from bruteforcing", "title": "a.test", "asset": "a.test", "rule_risk": "medium", "rule_descr": "Discovered host"},
                {"id": 2, "rule_id": "R1", "rule_name": "Host only from bruteforcing", "title": "b.test", "asset": "b.test", "rule_risk": "medium", "rule_descr": "Discovered host"}
            ]))
            args = Namespace(input=str(path), db_path=None, scan_id=None, no_group=False)
            findings = convert(args)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].assets, ["a.test", "b.test"])

    def test_spiderfoot_sqlite(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "spiderfoot.db"
            con = sqlite3.connect(db)
            con.executescript((Path(__file__).parent / 'fixtures/spiderfoot/schema.sql').read_text())
            con.execute("INSERT INTO tbl_scan_correlation_results VALUES (1,'scan1','host.test','high','R2','Exposed host','Description','Logic')")
            con.commit(); con.close()
            args = Namespace(input=None, db_path=str(db), scan_id="latest", no_group=False)
            self.assertEqual(convert(args)[0].title, "Exposed host")

    def test_prowler_aliases_and_grouping(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "prowler.json"
            path.write_text(json.dumps([
                {"CheckTitle": "Public bucket", "ResourceUid": "bucket-a", "Severity": "high", "Risk": "Public data"},
                {"CheckTitle": "Public bucket", "ResourceUid": "bucket-b", "Severity": "high", "Risk": "Public data"}
            ]))
            findings = convert_generic(str(path), "prowler")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].assets, ["bucket-a", "bucket-b"])

    def test_every_generic_module_produces_valid_attackforge_output(self):
        samples = {
            "prowler": {"CheckTitle": "Public resource", "ResourceUid": "arn:test", "Severity": "High", "Risk": "Exposure", "Remediation": "Restrict access"},
            "pingcastle": {"RuleName": "Delegation risk", "Domain": "example.test", "Risk": "Medium", "Description": "Risk detail", "Recommendation": "Review delegation"},
            "bloodhound": {"Name": "Attack path", "ObjectName": "HOST.EXAMPLE.TEST", "Severity": "High", "Description": "Path detail", "Evidence": "A can control B"},
            "azurehound": {"Name": "Azure relationship", "DisplayName": "Tenant object", "Severity": "Low", "Description": "Relationship detail", "TenantId": "tenant-1"},
        }
        with tempfile.TemporaryDirectory() as directory:
            for source, record in samples.items():
                path = Path(directory) / f"{source}.json"
                path.write_text(json.dumps([record]))
                document = build_document(convert_generic(str(path), source))
                validate_document(document)
                self.assertEqual(document[0]["import_source"], source)

    def test_validation_rejects_cvss_in_description(self):
        finding = Finding("Duplicate", "burp", ["example.test"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "High")
        with self.assertRaisesRegex(ValueError, "must only appear"):
            validate_document(build_document([finding]))


if __name__ == "__main__":
    unittest.main()
