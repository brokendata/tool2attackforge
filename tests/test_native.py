"""Synthetic native-shape fixtures: no assessment or tenant data."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from attackforge_converters.service import convert_request


def ocsf(status='FAIL', resource='bucket-a', check='s3_public'):
    return {'status_code': status, 'status_id': 1, 'severity': 'High',
        'metadata': {'event_code': check},
        'finding_info': {'uid': 'finding-' + resource, 'title': 'Public access is blocked', 'desc': 'The **bucket** should restrict public access.'},
        'status_detail': resource + ' permits public access.', 'risk_details': 'Data could be read publicly.',
        'remediation': {'desc': 'Restrict access.', 'references': ['https://example.test/fix']},
        'resources': [{'uid': 'arn:test:' + resource, 'name': resource, 'data': {'metadata': {'name': resource}}, 'region': 'test-1'}],
        'cloud': {'provider': 'aws'}, 'unmapped': {'scan_id': 'scan-test', 'categories': ['storage']}}


def sharp(nodes=None, kind='users', version=6):
    return {'meta': {'type': kind, 'version': version, 'count': len(nodes or [])}, 'data': nodes or []}


def user(identifier, **properties):
    return {'ObjectIdentifier': identifier, 'Properties': {'name': identifier + '@EXAMPLE.TEST', 'enabled': True, **properties}, 'Aces': []}


def azure(rows=None):
    return {'meta': {'type': 'azure', 'version': 5, 'count': len(rows or [])}, 'data': rows or []}


class NativeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def convert(self, source, value, filename='input.json', **options):
        path = self.root / filename
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        return convert_request({'source': source, 'input': str(path), 'include_structured_assets': True, **options})

    def assert_error(self, result):
        self.assertEqual(result.status, 'error', result.to_dict())
        self.assertIsNone(result.document)

    def xml(self, points=20):
        return f'''<HealthcheckData xmlns="urn:test"><EngineVersion>test</EngineVersion><DomainFQDN>example.test</DomainFQDN><RiskRules><HealthcheckRiskRule><Points>{points}</Points><Category>PrivilegedAccounts</Category><Model>Delegation</Model><RiskId>P-UnconstrainedDelegation</RiskId><Rationale>Two servers have delegation enabled.</Rationale><Details><string>SERVER-A</string><string>SERVER-B</string></Details></HealthcheckRiskRule></RiskRules></HealthcheckData>'''

    def test_pingcastle_native_xml_namespace_evidence_and_unassessed_cvss(self):
        result = self.convert('pingcastle', self.xml(), 'report.xml')
        self.assertEqual(result.status, 'success')
        finding = result.document[0]
        self.assertEqual(finding['affected_asset'], 'example.test')
        self.assertEqual(finding['import_source_id'], 'P-UnconstrainedDelegation')
        self.assertIn('SERVER-B', finding['proof_of_concept'])
        self.assertEqual(finding['cvss_v3.1_vector'], '')
        self.assertIn('not a CVSS', finding['notes'][0])

    def test_pingcastle_zero_points_and_empty_rules(self):
        for content in [self.xml(0), '<HealthcheckData><DomainFQDN>example.test</DomainFQDN><RiskRules/></HealthcheckData>']:
            self.assertEqual(self.convert('pingcastle', content, 'report.xml').status, 'no_findings')

    def test_pingcastle_rejects_malformed_schema_and_entities(self):
        for content in ['<broken', '<HealthcheckData/>', self.xml().replace('<Points>20</Points>', '<Points>wrong</Points>'), '<!DOCTYPE x [<!ENTITY a "x">]>' + self.xml(), self.xml().replace('<DomainFQDN>example.test</DomainFQDN>', '')]:
            with self.subTest(content=content[:70]):
                self.assert_error(self.convert('pingcastle', content, 'report.xml'))

    def test_prowler_ocsf_filters_groups_and_preserves_nested_fields(self):
        result = self.convert('prowler', [ocsf(), ocsf(resource='bucket-b'), ocsf('PASS', 'safe')])
        self.assertEqual((result.findings_count, result.assets_count), (1, 2))
        item = result.document[0]
        self.assertIn('(failed check)', item['title'])
        self.assertEqual(item['description'], 'The bucket should restrict public access.')
        self.assertEqual(item['remediation_recommendation'], 'Restrict access.')
        self.assertIn('bucket-b permits public access', item['proof_of_concept'])
        self.assertIn('arn:test:bucket-a', item['proof_of_concept'])
        self.assertEqual(item['cvss_v3.1_vector'], '')
        self.assertIn('https://example.test/fix', item['custom_fields'][0]['value'])
        self.assertEqual(result.metadata['records_skipped'], 1)

    def test_prowler_same_title_different_check_stays_separate(self):
        result = self.convert('prowler', [ocsf(), ocsf(check='another_check')])
        self.assertEqual(result.findings_count, 2)
        self.assertEqual(self.convert('prowler', [ocsf(), ocsf(resource='b')], no_group=True).findings_count, 2)

    def test_prowler_pass_and_manual_are_not_failures(self):
        self.assertEqual(self.convert('prowler', [ocsf('PASS'), ocsf('MANUAL')]).status, 'unknown')
        self.assertEqual(self.convert('prowler', []).status, 'no_findings')

    def test_prowler_native_csv_semicolon_and_pass_filter(self):
        content = 'CHECK_ID;CHECK_TITLE;STATUS;RESOURCE_UID;SEVERITY;STATUS_EXTENDED;DESCRIPTION;REMEDIATION_RECOMMENDATION_TEXT;REMEDIATION_RECOMMENDATION_URL\ncheck;Secure policy;FAIL;res1;medium;Failed detail;Background;Fix it;https://example.test/fix\ncheck;Secure policy;PASS;res2;medium;Safe;Background;Fix it;https://example.test/fix\n'
        result = self.convert('prowler', content, 'report.csv')
        self.assertEqual((result.findings_count, result.assets_count), (1, 1))
        self.assertEqual(result.metadata['input_format'], 'prowler_csv')
        self.assertEqual(result.document[0]['remediation_recommendation'], 'Fix it')
        self.assertEqual(self.convert('prowler', content.splitlines()[0] + '\n', 'empty.csv').status, 'no_findings')

    def test_prowler_suppressed_failures_are_excluded(self):
        row = ocsf(); row['status_id'] = 3
        self.assertEqual(self.convert('prowler', [row]).status, 'no_findings')

    def test_prowler_native_csv_muted_failure_is_excluded(self):
        content = 'CHECK_ID;CHECK_TITLE;STATUS;RESOURCE_UID;MUTED\ncheck;Secure policy;FAIL;resource;True\n'
        result = self.convert('prowler', content, 'muted.csv')
        self.assertEqual(result.status, 'no_findings')
        self.assertEqual(result.metadata['records_skipped'], 1)

    def test_prowler_asff(self):
        row = {'GeneratorId': 'prowler-check', 'Id': 'finding-1', 'Title': 'Secure policy', 'Description': 'Failure evidence', 'Severity': {'Label': 'HIGH'}, 'Compliance': {'Status': 'FAILED'}, 'Resources': [{'Id': 'arn:test:a'}], 'Remediation': {'Recommendation': {'Text': 'Fix', 'Url': 'https://example.test/fix'}}}
        result = self.convert('prowler', {'Findings': [row]})
        self.assertEqual(result.metadata['input_format'], 'prowler_asff')
        self.assertEqual(result.findings_count, 1)

    def test_prowler_bad_status_nested_shape_and_unknown_input_fail(self):
        bad = ocsf(); bad['resources'] = 'not-array'
        bad2 = ocsf(); bad2['metadata'] = 'invalid'
        bad3 = ocsf(); bad3['resources'][0]['data'] = 'invalid'
        for value in [ocsf('UNKNOWN'), bad, bad2, bad3, {'unrecognized': []}, [ocsf(), {'other': 'shape'}]]:
            with self.subTest(value=value):
                self.assert_error(self.convert('prowler', value))

    def test_sharphound_versions_group_flags_and_evidence(self):
        for version in (5, 6):
            result = self.convert('bloodhound', sharp([user('user-a', dontreqpreauth=True), user('user-b', dontreqpreauth=True)], version=version))
            self.assertEqual((result.findings_count, result.assets_count), (1, 2))
            self.assertEqual(result.document[0]['cvss_v3.1_vector'], '')
            self.assertIn('user-b', result.document[0]['proof_of_concept'])

    def test_sharphound_inventory_only_is_unknown_not_clean(self):
        result = self.convert('bloodhound', sharp([user('ordinary')]))
        self.assertEqual(result.status, 'unknown')
        self.assertTrue(result.warnings)

    def test_sharphound_control_delegation_sessions_and_incomplete_collection(self):
        node = user('target')
        node['Aces'] = [{'PrincipalSID': 'actor', 'RightName': 'GenericAll', 'IsInherited': False}]
        node['AllowedToAct'] = [{'ObjectIdentifier': 'actor', 'ObjectType': 'User'}]
        node['Sessions'] = {'Collected': False, 'Results': [], 'FailureReason': 'test'}
        result = self.convert('bloodhound', sharp([node]))
        self.assertEqual(result.findings_count, 2)
        self.assertTrue(any('incomplete' in w for w in result.warnings))
        sessions = self.convert('bloodhound', sharp([{'UserSID': 'actor', 'ComputerSID': 'target'}], kind='sessions'))
        self.assertEqual(sessions.findings_count, 1)

    def test_sharphound_disabled_and_dc_defaults_not_flagged(self):
        result = self.convert('bloodhound', sharp([user('disabled', dontreqpreauth=True, enabled=False), user('dc', isdc=True, unconstraineddelegation=True)]))
        self.assertEqual(result.status, 'unknown')

    def test_sharphound_zip_direct_no_extraction(self):
        path = self.root / 'collection.zip'
        with zipfile.ZipFile(path, 'w') as z:
            z.writestr('collection/users.json', json.dumps(sharp([user('actor', dontreqpreauth=True)])))
            z.writestr('collection/computers.json', json.dumps(sharp([user('host')], kind='computers')))
        result = convert_request({'source': 'bloodhound', 'input': str(path)})
        self.assertEqual(result.findings_count, 1)
        self.assertFalse((self.root / 'collection').exists())

    def test_sharphound_rejects_unsafe_zip_and_unknown_version(self):
        for name in ['../outside.json', '/absolute.json', 'report.txt']:
            path = self.root / 'bad.zip'
            with zipfile.ZipFile(path, 'w') as z:
                z.writestr(name, '{}')
            self.assert_error(convert_request({'source': 'bloodhound', 'input': str(path)}))
        for value in [sharp(version=99), sharp(kind='unknown'), sharp([{'ObjectIdentifier': 'missing-properties'}]), sharp([user('duplicate'), user('duplicate')])]:
            self.assert_error(self.convert('bloodhound', value))

    def test_azurehound_native_wrappers_preserve_owners_and_names(self):
        rows = [{'kind': 'AZGroup', 'data': {'id': 'group-a', 'displayName': 'Example group'}}, {'kind': 'AZGroupOwner', 'data': {'groupId': 'group-a', 'owners': [{'groupId': 'group-a', 'owner': {'id': 'owner-a'}}]}}]
        result = self.convert('azurehound', azure(rows))
        self.assertEqual(result.findings_count, 1)
        self.assertEqual(result.document[0]['affected_asset'], 'Example group [group-a]')
        self.assertIn('owner-a', result.document[0]['proof_of_concept'])
        self.assertEqual(result.document[0]['cvss_v3.1_vector'], '')
        self.assertEqual(result.metadata['records_skipped'], 1)

    def test_azurehound_jsonl_and_role_scopes(self):
        rows = [{'kind': 'AZSubscriptionRoleAssignment', 'data': {'subscriptionId': sub, 'roleAssignments': [{'roleAssignment': {'properties': {'principalId': 'actor', 'roleDefinitionId': 'role', 'scope': sub}}, 'subscriptionId': sub}]}} for sub in ('sub-a', 'sub-b')]
        result = self.convert('azurehound', '\n'.join(json.dumps(row) for row in rows), 'stdout.jsonl')
        self.assertEqual((result.findings_count, result.assets_count), (1, 2))
        self.assertIn('principalId', result.document[0]['proof_of_concept'])

    def test_azurehound_empty_owner_lists_and_inventory_unknown(self):
        for rows in [[], [{'kind': 'AZUser', 'data': {'id': 'user'}}], [{'kind': 'AZGroupOwner', 'data': {'groupId': 'group', 'owners': []}}]]:
            self.assertEqual(self.convert('azurehound', azure(rows)).status, 'unknown')

    def test_azurehound_unknown_kind_version_malformed_fail(self):
        for value in [azure([{'kind': 'AZFutureEdge', 'data': {'id': 'x'}}]), azure([{'kind': 'AZGroupOwner', 'data': 'bad'}]), {'meta': {'type': 'azure', 'version': 99}, 'data': []}, azure([{'kind': 'AZGroupOwner', 'data': {}}]), [1]]:
            self.assert_error(self.convert('azurehound', value))

    def test_all_native_wrappers_cli_and_service_same_core(self):
        samples = {'pingcastle': (self.xml(), 'xml'), 'prowler': (json.dumps([ocsf()]), 'json'), 'bloodhound': (json.dumps(sharp([user('actor', dontreqpreauth=True)])), 'json'), 'azurehound': (json.dumps(azure([{'kind': 'AZGroupOwner', 'data': {'groupId': 'group', 'owner': {'id': 'actor'}}}])), 'json')}
        project = Path(__file__).resolve().parents[1]
        for source, (content, suffix) in samples.items():
            input_path, output = self.root / f'{source}.{suffix}', self.root / f'{source}-out.json'
            input_path.write_text(content)
            run = subprocess.run([sys.executable, str(project / f'{source}2attackforge.py'), str(input_path), '-o', str(output), '--json-result'], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            self.assertEqual(json.loads(run.stdout)['findings_count'], 1)

    def test_failures_preserve_output(self):
        path, output = self.root / 'invalid.xml', self.root / 'out.json'
        path.write_text('<not-pingcastle/>'); output.write_text('previous output')
        project = Path(__file__).resolve().parents[1]
        run = subprocess.run([sys.executable, str(project / 'pingcastle2attackforge.py'), str(path), '-o', str(output), '--json-result'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(output.read_text(), 'previous output')

    def test_native_file_size_limits(self):
        with patch('attackforge_converters.converters.native.MAX_BYTES', 1):
            self.assert_error(self.convert('pingcastle', self.xml(), 'report.xml'))


if __name__ == '__main__':
    unittest.main()
