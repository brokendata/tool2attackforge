from contextlib import closing
import logging
import os
import sqlite3

class SpiderFootDb:
    def __init__(self, config):
        self.path = config['__database']
        if os.environ.get('SF_TEST_SENTINEL'):
            open(os.environ['SF_TEST_SENTINEL'], 'w').close()

    def scanInstanceGet(self, scan_id):
        with closing(sqlite3.connect(self.path)) as conn:
            return conn.execute('SELECT name, seed_target, created, started, ended, status FROM tbl_scan_instance WHERE guid=?', (scan_id,)).fetchone()

class SpiderFootCorrelator:
    def __init__(self, db, scan_id):
        self.db = self.dbh = db
        self.scanId = scan_id

    def run_correlations(self):
        mode = os.environ.get('SF_TEST_MODE', 'zero')
        if mode == 'failure':
            raise RuntimeError('simulated failure')
        if mode == 'logged_error':
            logging.getLogger('spiderfoot').error('simulated swallowed native error')
        if mode == 'append':
            with closing(sqlite3.connect(self.db.path)) as conn:
                conn.execute("INSERT INTO tbl_scan_correlation_results VALUES ('native1', ?, 'Observation example.test', 'HIGH', 'R1', 'Fixture rule', 'Fixture description', 'fixture logic')", (self.scanId,))
                conn.commit()
