"""SpiderFoot database reads and guarded native correlation orchestration."""
from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from typing import Any


class SpiderFootError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def read_scan(path: str, scan_id: str) -> tuple[dict, list[dict]]:
    db = Path(path).expanduser().resolve()
    if not db.is_file():
        raise SpiderFootError('database_missing', f'SpiderFoot database does not exist: {db}')
    try:
        with closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute('BEGIN')
            if scan_id == 'latest':
                scan = conn.execute('SELECT * FROM tbl_scan_instance ORDER BY created DESC, guid DESC LIMIT 1').fetchone()
            else:
                scan = conn.execute('SELECT * FROM tbl_scan_instance WHERE guid=?', (scan_id,)).fetchone()
            if not scan:
                raise SpiderFootError('scan_missing', f'Scan does not exist: {scan_id}')
            scan = dict(scan)
            if scan['status'] != 'FINISHED':
                raise SpiderFootError('scan_not_finished', f"Scan {scan['guid']} has status {scan['status']}; FINISHED required")
            rows = [dict(r) for r in conn.execute('SELECT * FROM tbl_scan_correlation_results WHERE scan_instance_id=? ORDER BY rule_id, id', (scan['guid'],))]
            # Missing evidence tables are a schema failure, never a clean empty export.
            conn.execute('SELECT correlation_id, event_hash FROM tbl_scan_correlation_results_events LIMIT 0')
            conn.execute('SELECT hash, type, data, module, source_event_hash, false_positive FROM tbl_scan_results LIMIT 0')
            for row in rows:
                row['events'] = [dict(r) for r in conn.execute('''SELECT DISTINCT e.* FROM tbl_scan_results e
                    JOIN tbl_scan_correlation_results_events m ON m.event_hash=e.hash
                    WHERE m.correlation_id=? AND e.scan_instance_id=? ORDER BY e.hash''', (row['id'], scan['guid']))]
                row['scan_target'] = scan['seed_target']
            return scan, rows
    except sqlite3.Error as exc:
        raise SpiderFootError('database_schema', f'Cannot read SpiderFoot database: {exc}') from exc


def native_correlate(args: Any, scan_id: str) -> dict:
    if not getattr(args, 'sf_path', None):
        raise SpiderFootError('native_configuration', 'Missing correlations: supply --sf-path to sf.py (or explicitly --skip-correlation)')
    script = Path(args.sf_path).expanduser().resolve()
    if script.is_dir():
        script = script / 'sf.py'
    if not script.is_file():
        raise SpiderFootError('native_configuration', f'sf.py not found: {script}')
    interpreter = str(Path(getattr(args, 'sf_python', None) or sys.executable).expanduser().resolve())
    env = os.environ.copy()
    if getattr(args, 'sf_data_path', None):
        env['SPIDERFOOT_DATA'] = str(Path(args.sf_data_path).expanduser().resolve())
    timeout = getattr(args, 'correlation_timeout', 300)
    if timeout <= 0:
        raise SpiderFootError('native_configuration', 'correlation timeout must be positive')
    def execute(command):
        try:
            return subprocess.run(command, cwd=script.parent, env=env, capture_output=True, text=True, check=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise SpiderFootError('correlation_timeout', 'Native SpiderFoot timed out; database may contain partial correlations; inspect before retrying') from exc
        except (subprocess.CalledProcessError, OSError) as exc:
            # Do not echo scanner output: it can contain credentials or other evidence.
            raise SpiderFootError('native_failure', 'Native SpiderFoot failed; no export produced; inspect native installation and database before retrying') from exc
    help_result = execute([interpreter, str(script), '--help'])
    if not re.search(r'(?<!\w)-C\b', help_result.stdout) or '--correlate' not in help_result.stdout:
        raise SpiderFootError('unsupported_native_cli', 'Installed sf.py help does not advertise -C / --correlate')
    bridge = Path(__file__).with_name('spiderfoot_native.py')
    result = execute([interpreter, str(bridge), str(script), str(Path(args.db_path).expanduser().resolve()), scan_id])
    markers = [line[len('TOOL2ATTACKFORGE_NATIVE='):] for line in result.stdout.splitlines() if line.startswith('TOOL2ATTACKFORGE_NATIVE=')]
    try:
        receipt = json.loads(markers[-1])
        if receipt != {'completed': True, 'scan_id': scan_id, 'database': str(Path(args.db_path).expanduser().resolve())}:
            raise ValueError('receipt mismatch')
    except (IndexError, ValueError) as exc:
        raise SpiderFootError('native_unverified', 'Native execution did not confirm correlation completion against the selected database') from exc
    return {'interpreter': interpreter, 'sf_path': str(script), 'database': receipt['database']}


def prepare_records(args: Any) -> tuple[list[dict], dict]:
    if getattr(args, 'force_correlation', False) and getattr(args, 'skip_correlation', False):
        raise SpiderFootError('invalid_options', 'force and skip correlation are mutually exclusive')
    if not getattr(args, 'scan_id', None):
        raise SpiderFootError('scan_required', '--scan-id is required for database conversion; latest is supported')
    scan, rows = read_scan(args.db_path, args.scan_id)
    metadata = {'scan_id': scan['guid'], 'scan_status': scan['status'], 'correlation_state': 'existing', 'correlations_before': len(rows)}
    if getattr(args, 'skip_correlation', False):
        metadata['correlation_state'] = 'skipped_existing' if rows else 'skipped_unknown'
    elif not rows or getattr(args, 'force_correlation', False):
        metadata['native'] = native_correlate(args, scan['guid'])
        # Close and reopen the database after native writes, validating status again.
        scan, rows = read_scan(args.db_path, scan['guid'])
        metadata['correlation_state'] = 'executed' if rows else 'executed_zero_findings'
    metadata['correlations_after'] = len(rows)
    return rows, metadata
