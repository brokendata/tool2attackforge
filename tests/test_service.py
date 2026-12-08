import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from attackforge_converters.adapters.mcp import Adapter, tool_contracts
from attackforge_converters.common.attackforge_schema import Finding
from attackforge_converters.common.converter import merge_findings
from attackforge_converters.service import REQUEST_SCHEMA, RESULT_SCHEMA, convert_request

try:
    from jsonschema import Draft202012Validator
except ImportError:
    Draft202012Validator = None

ROOT = Path(__file__).resolve().parents[1]

class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.input = self.root / 'input.json'
        self.input.write_text('[]')

    def test_zero_and_failure_are_distinct(self):
        request = {'source': 'prowler', 'input': str(self.input)}
        self.assertEqual(convert_request(request).status, 'no_findings')
        self.input.write_text('[1]')
        result = convert_request(request)
        self.assertEqual(result.status, 'error')
        self.assertIsNone(result.document)
        self.assertEqual(result.errors[0]['code'], 'conversion_failed')

    def test_invalid_cvss_is_structured_failure(self):
        for vector in ({'score': 9}, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H'):
            self.input.write_text(json.dumps([{'CheckTitle': 'check', 'ResourceUid': 'resource', 'cvss': vector}]))
            result = convert_request({'source': 'prowler', 'input': str(self.input)})
            self.assertEqual(result.status, 'error')
            self.assertIsNone(result.document)

    def test_request_validation(self):
        for fields in ({}, {'input': 'x', 'db_path': 'x'}, {'no_group': 'false'}, {'output': 'x'}, {'force_correlation': True}, {'correlation_timeout': 0}, {'source': 'other'}, {'source': []}, {'output_format': 'csv'}):
            result = convert_request(dict({'source': 'prowler', 'input': str(self.input)}, **fields))
            # The empty override is a valid base request.
            if fields:
                self.assertEqual(result.status, 'error', fields)
        for request in (None, [], {}, {'source': 'spiderfoot', 'db_path': 'missing'}, {'source': 'spiderfoot', 'input': str(self.input), 'skip_correlation': True}):
            self.assertEqual(convert_request(request).status, 'error')

    def test_mcp_returns_same_core_envelope_and_limits_roots(self):
        adapter = Adapter([self.root])
        request = {'source': 'prowler', 'input': str(self.input)}
        result = adapter.call_tool('tool2attackforge', request)
        self.assertEqual(result['structuredContent'], convert_request(request).to_dict())
        self.assertFalse(result['isError'])
        self.assertEqual(json.loads(result['content'][0]['text']), result['structuredContent'])
        self.assertTrue(Adapter([]).call_tool('tool2attackforge', request)['isError'])
        self.assertTrue(adapter.call_tool('other', request)['isError'])
        self.assertTrue(adapter.call_tool('spiderfoot2attackforge', request)['isError'])
        self.assertTrue(adapter.call_tool('tool2attackforge', dict(request, sf_path='/untrusted'))['isError'])

    def test_mcp_symlink_escape(self):
        path = self.root / 'escape'
        path.symlink_to(ROOT / 'README.md')
        result = Adapter([self.root]).call_tool('tool2attackforge', {'source': 'prowler', 'input': str(path)})
        self.assertTrue(result['isError'])

    def test_shared_merge_retains_instance_evidence(self):
        findings = [Finding('one', 'prowler', ['a'], 'description', proof_of_concept='evidence a', source_id='1'), Finding('one', 'prowler', ['b'], 'description', proof_of_concept='evidence b', source_id='2')]
        merged = merge_findings(findings)[0]
        self.assertIn('evidence a', merged.proof_of_concept)
        self.assertIn('evidence b', merged.proof_of_concept)
        self.assertIn('Additional source ID: 2', merged.notes)

    def run_cli(self, *extra):
        return subprocess.run([sys.executable, str(ROOT / 'tool2attackforge.py'), '--format', 'spiderfoot', *extra], capture_output=True, text=True)

    def test_cli_success_and_failure_preserve_output(self):
        output = self.root / 'review.json'
        self.input.write_text(json.dumps([{'rule_id': 'R1', 'asset': 'a.test'}]))
        good = self.run_cli(str(self.input), '--output', str(output), '--json-result')
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(json.loads(good.stdout)['source'], 'spiderfoot')
        original = output.read_bytes()
        bad = self.run_cli('--db-path', str(self.root / 'missing.db'), '--scan-id', 'id', '--output', str(output), '--json-result')
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(json.loads(bad.stdout)['status'], 'error')
        self.assertEqual(output.read_bytes(), original)

    def test_cli_protects_source_and_output_errors(self):
        original = self.input.read_bytes()
        result = self.run_cli(str(self.input), '--output', str(self.input), '--json-result')
        self.assertEqual(json.loads(result.stdout)['errors'][0]['code'], 'output_conflict')
        self.assertEqual(self.input.read_bytes(), original)
        result = self.run_cli(str(self.input), '--output', str(self.input / 'bad'), '--json-result')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['errors'][0]['code'], 'output_failed')

    def test_both_clis_expose_correlation_options(self):
        for script, prefix in (('spiderfoot2attackforge.py', []), ('tool2attackforge.py', ['--format', 'spiderfoot'])):
            result = subprocess.run([sys.executable, str(ROOT / script), *prefix, '--help'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            for flag in ('--force-correlation', '--skip-correlation', '--sf-python', '--sf-data-path'):
                self.assertIn(flag, result.stdout)

    @unittest.skipIf(Draft202012Validator is None, 'install the test extra for Draft 2020-12 schema checks')
    def test_schemas_and_contracts(self):
        for schema in (REQUEST_SCHEMA, RESULT_SCHEMA):
            Draft202012Validator.check_schema(schema)
        for contract in tool_contracts():
            Draft202012Validator.check_schema(contract['inputSchema'])
            Draft202012Validator.check_schema(contract['outputSchema'])
            self.assertNotIn('sf_path', contract['inputSchema']['properties'])
        request = {'source': 'prowler', 'input': str(self.input)}
        Draft202012Validator(REQUEST_SCHEMA).validate(request)
        Draft202012Validator(RESULT_SCHEMA).validate(convert_request(request).to_dict())
        for overrides in ({'force_correlation': True}, {'no_group': 'false'}, {'input': None}, {'db_path': 'x'}, {'output': 'x'}):
            self.assertFalse(Draft202012Validator(REQUEST_SCHEMA).is_valid(dict(request, **overrides)))
        for result in (convert_request({}).to_dict(), Adapter([]).call_tool('bad', {})['structuredContent']):
            Draft202012Validator(RESULT_SCHEMA).validate(result)
        sf_contract = tool_contracts()[1]
        Draft202012Validator(sf_contract['inputSchema']).validate({'db_path': 'db', 'scan_id': 'id', 'skip_correlation': True})
        self.assertEqual(json.loads((ROOT / 'schemas/conversion-request.schema.json').read_text()), REQUEST_SCHEMA)
        self.assertEqual(json.loads((ROOT / 'schemas/conversion-result.schema.json').read_text()), RESULT_SCHEMA)

if __name__ == '__main__':
    unittest.main()
