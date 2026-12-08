from contextlib import contextmanager
import json
import os
from argparse import Namespace
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from attackforge_converters.adapters.mcp import Adapter
from attackforge_converters.common.spiderfoot import SpiderFootError, native_correlate, prepare_records, read_scan
from attackforge_converters.converters.spiderfoot2attackforge import convert_records
from attackforge_converters.service import convert_request

FIXTURES = Path(__file__).parent / 'fixtures' / 'spiderfoot'

@contextmanager
def database(path):
    conn = sqlite3.connect(path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()

class SpiderFootTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.db = self.root / 'spiderfoot.db'
        with database(self.db) as conn:
            conn.executescript((FIXTURES / 'schema.sql').read_text())
        self.args = Namespace(db_path=str(self.db), scan_id='scan1', sf_path=str(FIXTURES / 'sf.py'), sf_python=sys.executable, sf_data_path=None, force_correlation=False, skip_correlation=False, correlation_timeout=10)
        self.env = patch.dict(os.environ, {'SF_TEST_DB': str(self.db), 'SF_TEST_MODE': 'zero'})
        self.env.start()
        self.addCleanup(self.env.stop)

    def add_correlation(self, id='c1', rule='R1', name='Same title', scan='scan1'):
        with database(self.db) as c:
            c.execute('INSERT INTO tbl_scan_correlation_results VALUES (?,?,?,?,?,?,?,?)', (id, scan, 'Headline is not an asset', 'HIGH', rule, name, 'Description', 'logic'))

    def test_missing_scan(self):
        self.args.scan_id = 'missing'
        with patch('attackforge_converters.common.spiderfoot.native_correlate') as native:
            with self.assertRaisesRegex(SpiderFootError, 'does not exist'):
                prepare_records(self.args)
            native.assert_not_called()

    def test_all_non_finished_statuses_rejected(self):
        for status in ('RUNNING', 'STARTING', 'STARTED', 'ABORTED', 'ABORT-REQUESTED', 'ERROR-FAILED', 'CREATED', 'UNKNOWN'):
            with self.subTest(status=status), database(self.db) as c:
                c.execute('UPDATE tbl_scan_instance SET status=?', (status,))
            with self.assertRaisesRegex(SpiderFootError, 'FINISHED required'):
                prepare_records(self.args)

    def test_latest_uses_scan_table_and_rejects_running_latest(self):
        with database(self.db) as c:
            c.execute("INSERT INTO tbl_scan_instance VALUES ('scan2','new','new.test',10,0,0,'RUNNING')")
        with self.assertRaises(SpiderFootError):
            read_scan(str(self.db), 'latest')
        with database(self.db) as c:
            c.execute("UPDATE tbl_scan_instance SET status='FINISHED' WHERE guid='scan2'")
        self.assertEqual(read_scan(str(self.db), 'latest')[0]['guid'], 'scan2')

    def test_existing_does_not_invoke_native(self):
        self.add_correlation()
        with patch('attackforge_converters.common.spiderfoot.native_correlate') as native:
            rows, meta = prepare_records(self.args)
            native.assert_not_called()
        self.assertEqual((len(rows), meta['correlation_state']), (1, 'existing'))

    def test_native_zero_is_verified(self):
        rows, meta = prepare_records(self.args)
        self.assertEqual(rows, [])
        self.assertEqual(meta['correlation_state'], 'executed_zero_findings')
        result = convert_request({'source': 'spiderfoot', 'db_path': str(self.db), 'scan_id': 'scan1', 'sf_path': str(FIXTURES / 'sf.py')})
        self.assertEqual(result.status, 'no_findings')
        self.assertEqual(result.document, [])

    def test_native_results_requeried(self):
        os.environ['SF_TEST_MODE'] = 'append'
        rows, meta = prepare_records(self.args)
        self.assertEqual(len(rows), 1)
        self.assertEqual(meta['correlations_before'], 0)
        self.assertEqual(meta['correlations_after'], 1)
        self.assertEqual(meta['correlation_state'], 'executed')

    def test_force_native_appends_without_deleting_existing(self):
        self.add_correlation()
        self.args.force_correlation = True
        os.environ['SF_TEST_MODE'] = 'append'
        rows, meta = prepare_records(self.args)
        self.assertEqual(meta['correlations_before'], 1)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(convert_records(rows)), 1)

    def test_mcp_uses_host_native_configuration(self):
        adapter = Adapter([self.root], {'sf_path': str(FIXTURES / 'sf.py'), 'sf_python': sys.executable})
        response = adapter.call_tool('spiderfoot2attackforge', {'db_path': str(self.db), 'scan_id': 'scan1'})
        self.assertFalse(response['isError'])
        self.assertEqual(response['structuredContent']['status'], 'no_findings')

    def test_force_reexecutes_even_with_rows(self):
        self.add_correlation()
        self.args.force_correlation = True
        with patch('attackforge_converters.common.spiderfoot.native_correlate', return_value={}) as native:
            rows, meta = prepare_records(self.args)
        native.assert_called_once_with(self.args, 'scan1')
        self.assertEqual(len(rows), 1)

    def test_skip_empty_is_unknown_and_never_runs(self):
        self.args.skip_correlation = True
        with patch('attackforge_converters.common.spiderfoot.native_correlate') as native:
            rows, meta = prepare_records(self.args)
            native.assert_not_called()
        self.assertEqual(meta['correlation_state'], 'skipped_unknown')
        result = convert_request({'source': 'spiderfoot', 'db_path': str(self.db), 'scan_id': 'scan1', 'skip_correlation': True})
        self.assertEqual(result.status, 'unknown')
        self.assertTrue(result.warnings)
        self.add_correlation()
        self.assertEqual(prepare_records(self.args)[1]['correlation_state'], 'skipped_existing')

    def test_force_skip_conflict(self):
        self.args.force_correlation = self.args.skip_correlation = True
        with self.assertRaisesRegex(SpiderFootError, 'mutually exclusive'):
            prepare_records(self.args)

    def test_native_subprocess_failures_and_logged_error(self):
        for mode in ('failure', 'logged_error'):
            os.environ['SF_TEST_MODE'] = mode
            with self.subTest(mode=mode), self.assertRaises(SpiderFootError) as error:
                prepare_records(self.args)
            self.assertEqual(error.exception.code, 'native_failure')

    def test_database_guard_prevents_wrong_database_open(self):
        other = self.root / 'other.db'
        other.touch()
        sentinel = self.root / 'opened'
        os.environ.update(SF_TEST_DB=str(other), SF_TEST_SENTINEL=str(sentinel))
        with self.assertRaises(SpiderFootError):
            prepare_records(self.args)
        self.assertFalse(sentinel.exists())

    def test_missing_db_does_not_create(self):
        path = self.root / 'missing.db'
        with self.assertRaises(SpiderFootError):
            read_scan(str(path), 'scan1')
        self.assertFalse(path.exists())

    def test_missing_schema_is_error(self):
        with database(self.db) as c:
            c.execute('DROP TABLE tbl_scan_correlation_results_events')
        with self.assertRaises(SpiderFootError) as error:
            read_scan(str(self.db), 'scan1')
        self.assertEqual(error.exception.code, 'database_schema')

    def test_native_configuration_and_timeout_errors(self):
        self.args.sf_path = None
        with self.assertRaises(SpiderFootError):
            prepare_records(self.args)
        self.args.sf_path = str(FIXTURES / 'sf.py')
        for exception in (subprocess.TimeoutExpired('sf', 1), OSError('missing interpreter'), subprocess.CalledProcessError(1, 'sf')):
            with patch('attackforge_converters.common.spiderfoot.subprocess.run', side_effect=exception), self.assertRaises(SpiderFootError):
                native_correlate(self.args, 'scan1')

    def test_missing_flags_and_missing_receipt_rejected(self):
        for outputs, code in ((['usage: sf.py'], 'unsupported_native_cli'), (['-C --correlate', ''], 'native_unverified')):
            with patch('attackforge_converters.common.spiderfoot.subprocess.run', side_effect=[subprocess.CompletedProcess([], 0, s, '') for s in outputs]), self.assertRaises(SpiderFootError) as error:
                native_correlate(self.args, 'scan1')
            self.assertEqual(error.exception.code, code)

    def test_same_interpreter_cwd_env_and_scan_passed(self):
        receipt = 'TOOL2ATTACKFORGE_NATIVE=' + json.dumps({'completed': True, 'scan_id': 'scan1', 'database': str(self.db)})
        self.args.sf_data_path = str(self.root)
        with patch('attackforge_converters.common.spiderfoot.subprocess.run', side_effect=[subprocess.CompletedProcess([], 0, '-C --correlate', ''), subprocess.CompletedProcess([], 0, receipt, '')]) as run:
            native_correlate(self.args, 'scan1')
        for call in run.call_args_list:
            self.assertEqual(call.args[0][0], str(Path(sys.executable).resolve()))
            self.assertEqual(call.kwargs['cwd'], FIXTURES.resolve())
            self.assertEqual(call.kwargs['env']['SPIDERFOOT_DATA'], str(self.root))
            self.assertTrue(call.kwargs['check'])
        self.assertEqual(run.call_args.args[0][-1], 'scan1')

    def test_evidence_scoped_to_scan_and_grouped_by_rule_id(self):
        self.add_correlation('c1')
        self.add_correlation('c2')
        self.add_correlation('c3', 'R2')
        with database(self.db) as c:
            for scan, data in (('scan1', 'a.test'), ('other', 'wrong.test')):
                c.execute("INSERT INTO tbl_scan_results VALUES (?, 'h1', 'INTERNET_NAME',0,100,100,0,'dns',?,0,'ROOT')", (scan, data))
            c.execute("INSERT INTO tbl_scan_results VALUES ('scan1', 'h2', 'INTERNET_NAME',0,100,100,0,'dns','b.test',0,'ROOT')")
            c.executemany('INSERT INTO tbl_scan_correlation_results_events VALUES (?,?)', [('c1','h1'),('c2','h2')])
        rows = read_scan(str(self.db), 'scan1')[1]
        findings = convert_records(rows)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].assets, ['a.test', 'b.test'])
        self.assertNotIn('wrong.test', findings[0].proof_of_concept)
        self.assertIn('h1', findings[0].proof_of_concept)
        self.assertIn('h2', findings[0].proof_of_concept)
        self.assertEqual(len(convert_records(rows, no_group=True)), 3)
        self.assertEqual(findings[0].to_dict()['cvss_v3.1_vector'], '')
        self.assertEqual(findings[0].to_dict()['priority'], 'Informational')

    def test_references_and_assessed_cvss_preserved(self):
        vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'
        refs = [f'https://example.test/{i}' for i in range(5)]
        row = {'rule_id': 'r', 'assets': ['a.test'], 'references': refs, 'cvss': vector}
        self.assertEqual(convert_records([row])[0].to_dict()['cvss_v3.1_vector'], '')
        row.update(cvss_rationale='Confirmed data disclosure by analyst', assessed_priority='Medium')
        finding = convert_records([row])[0].to_dict()
        self.assertEqual(finding['cvss_v3.1_vector'], vector)
        for ref in refs:
            self.assertIn(ref, finding['custom_fields'][0]['value'])
        with self.assertRaises(ValueError):
            convert_records([row, dict(row, cvss=vector.replace('C:L', 'C:H'))])

    def test_requery_failure_aborts(self):
        scan, rows = read_scan(str(self.db), 'scan1')
        with patch('attackforge_converters.common.spiderfoot.read_scan', side_effect=[(scan, rows), SpiderFootError('database_schema', 'changed')]), patch('attackforge_converters.common.spiderfoot.native_correlate', return_value={}):
            with self.assertRaises(SpiderFootError):
                prepare_records(self.args)

if __name__ == '__main__':
    unittest.main()
