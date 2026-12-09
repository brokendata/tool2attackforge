import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from attackforge_converters.adapters.mcp import Adapter
from attackforge_converters.service import convert_request


def report(rows=None):
    rows = rows or []
    return {'tool': 'BloodBash', 'version': '1.6.0', 'nodes': 12, 'edges': 20,
            'high_value': [], 'findings': [{'score': 5, 'category': 'Summary', 'details': 'Collapsed'}],
            'findings_raw': rows, 'findings_raw_count': len(rows)}


def row(detail='User A has an SPN', score=5, category='Kerberoastable'):
    return {'score': score, 'category': category, 'details': detail}


class BloodBashTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def convert(self, payload, **options):
        path = self.root / 'report.json'
        path.write_text(payload if isinstance(payload, str) else json.dumps(payload))
        return convert_request({'source': 'bloodbash', 'input': str(path), **options})

    def test_raw_over_collapsed_preserves_all_evidence_and_unresolved_assets(self):
        result = self.convert(report([row(), row('User B has an SPN')]))
        self.assertEqual((result.findings_count, result.assets_count), (1, 0))
        item = result.document[0]
        self.assertEqual(item['title'], 'Kerberoastable')
        self.assertIn('User B', item['proof_of_concept'])
        self.assertNotIn('Collapsed', item['proof_of_concept'])
        self.assertEqual(item['cvss_v3.1_vector'], '')
        self.assertTrue(any('unresolved' in w for w in result.warnings))

    def test_explicit_scope_is_preserved_and_no_group(self):
        result = self.convert(report([row(), row('User B has an SPN')]), assessment_target='example.test', no_group=True)
        self.assertEqual((result.findings_count, result.assets_count), (2, 1))
        self.assertEqual(result.document[0]['affected_asset'], 'example.test')
        self.assertTrue(any('user-supplied' in n for n in result.document[0]['notes']))

    def test_priority_is_heuristic_not_cvss(self):
        for score, expected in [(10,'Critical'),(8,'High'),(5,'Medium'),(2,'Low'),(0,'Informational')]:
            result = self.convert(report([row(score=score)]))
            self.assertEqual(result.document[0]['priority'], expected)
            self.assertEqual(result.document[0]['cvss_v3.1_vector'], '')

    def test_grouped_priority_keeps_the_highest_source_score(self):
        result = self.convert(report([row(score=2), row('Higher risk instance', score=9)]))
        self.assertEqual(result.findings_count, 1)
        self.assertEqual(result.document[0]['priority'], 'Critical')
        self.assertIn('User A', result.document[0]['proof_of_concept'])

    def test_empty_raw_not_replaced_by_collapsed_and_is_unknown(self):
        result = self.convert(report())
        self.assertEqual(result.status, 'unknown')
        self.assertEqual(result.findings_count, 0)

    def test_collapsed_fallback_warns(self):
        payload = report(); del payload['findings_raw']; del payload['findings_raw_count']
        result = self.convert(payload)
        self.assertEqual(result.findings_count, 1)
        self.assertTrue(any('collapsed' in w for w in result.warnings))

    def test_native_csv(self):
        result = self.convert('Severity,Category,Details\n5,Kerberoastable,User A has SPN\n5,Kerberoastable,User B has SPN\n')
        self.assertEqual(result.metadata['input_format'], 'bloodbash_csv')
        self.assertIn('User B', result.document[0]['proof_of_concept'])

    def test_sarif_and_suppression(self):
        rule = {'id': 'BloodBash/DCSync', 'properties': {'security-severity': '10'}}
        result = {'ruleId': rule['id'], 'message': {'text': 'Actor can replicate the example domain'}, 'properties': {'severityScore': 10, 'attack': ['T1003.006']}}
        suppressed = {**result, 'suppressions': [{'kind': 'external'}]}
        payload = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'BloodBash', 'rules': [rule]}}, 'results': [result, suppressed]}]}
        converted = self.convert(payload)
        self.assertEqual(converted.findings_count, 1)
        self.assertEqual(converted.metadata['records_skipped'], 1)
        self.assertIn('https://attack.mitre.org/techniques/T1003/006/', converted.document[0]['custom_fields'][0]['value'])

    def test_invalid_reports_do_not_yield_empty_success(self):
        bad_count = report([row()]); bad_count['findings_raw_count'] = 100
        for payload in [{}, {'nodes': [], 'relationships': []}, report([row(score=11)]), report([row(score=True)]), report([row(score=float('nan'))]), report([{'category': 'Missing detail', 'score': 1}]), bad_count, 'Category,Details\na,b\n']:
            result = self.convert(payload)
            self.assertEqual(result.status, 'error', result.to_dict())
            self.assertIsNone(result.document)

    def test_cli_api_and_mcp_use_same_core(self):
        path, output = self.root / 'report.json', self.root / 'af.json'
        path.write_text(json.dumps(report([row()])))
        request = {'source': 'bloodbash', 'input': str(path), 'assessment_target': 'example.test'}
        direct = convert_request(request).to_dict()
        adapted = Adapter([self.root]).call_tool('tool2attackforge', request)
        self.assertEqual(adapted['structuredContent'], direct)
        project = Path(__file__).resolve().parents[1]
        run = subprocess.run([sys.executable, str(project / 'bloodbash2attackforge.py'), str(path), '-o', str(output), '--assessment-target', 'example.test', '--json-result'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertEqual(json.loads(run.stdout), direct)
        self.assertEqual(json.loads(output.read_text()), direct['document'])

    def test_scope_rejected_for_other_sources(self):
        result = convert_request({'source': 'pingcastle', 'input': 'report.xml', 'assessment_target': 'example.test'})
        self.assertEqual(result.status, 'error')


if __name__ == '__main__':
    unittest.main()
