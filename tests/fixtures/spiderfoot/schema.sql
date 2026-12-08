CREATE TABLE tbl_scan_instance (guid TEXT PRIMARY KEY, name TEXT, seed_target TEXT, created INT, started INT, ended INT, status TEXT);
CREATE TABLE tbl_scan_correlation_results (id TEXT PRIMARY KEY, scan_instance_id TEXT, title TEXT, rule_risk TEXT, rule_id TEXT, rule_name TEXT, rule_descr TEXT, rule_logic TEXT);
CREATE TABLE tbl_scan_correlation_results_events (correlation_id TEXT, event_hash TEXT);
CREATE TABLE tbl_scan_results (scan_instance_id TEXT, hash TEXT, type TEXT, generated INT, confidence INT, visibility INT, risk INT, module TEXT, data TEXT, false_positive INT DEFAULT 0, source_event_hash TEXT);
INSERT INTO tbl_scan_instance VALUES ('scan1', 'Fixture', 'example.test', 1, 1, 2, 'FINISHED');
