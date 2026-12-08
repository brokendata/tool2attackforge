"""Child-process bridge to sf.py. No replacement correlation rules or SQL writes."""
from pathlib import Path
import json
import logging
import runpy
import sys


def main():
    script, database, scan_id = sys.argv[1:]
    expected = Path(database).resolve(strict=True)
    sys.path.insert(0, str(Path(script).parent))
    import spiderfoot

    original_init = spiderfoot.SpiderFootDb.__init__
    original_run = spiderfoot.SpiderFootCorrelator.run_correlations
    original_handle = logging.Logger.handle
    state = {'database': False, 'completed': False, 'errors': 0}

    def handle(logger, record):
        if record.levelno >= logging.ERROR:
            state['errors'] += 1
        return original_handle(logger, record)

    def guarded_init(instance, config, *args, **kwargs):
        actual = Path(config['__database']).expanduser().resolve(strict=True)
        if not actual.samefile(expected):
            raise RuntimeError('Native database differs from converter database')
        state['database'] = True
        return original_init(instance, config, *args, **kwargs)

    def guarded_run(instance, *args, **kwargs):
        if instance.scanId != scan_id or not state['database']:
            raise RuntimeError('Native scan or database not verified')
        scan = instance.dbh.scanInstanceGet(scan_id)
        if not scan or scan[5] != 'FINISHED':
            raise RuntimeError('Native scan must still be FINISHED')
        result = original_run(instance, *args, **kwargs)
        if state['errors']:
            raise RuntimeError('Native correlation emitted errors')
        state['completed'] = True
        return result

    logging.Logger.handle = handle
    spiderfoot.SpiderFootDb.__init__ = guarded_init
    spiderfoot.SpiderFootCorrelator.run_correlations = guarded_run
    sys.argv = [script, '-C', scan_id]
    try:
        runpy.run_path(script, run_name='__main__')
    except SystemExit as exc:
        if exc.code not in (None, 0):
            raise
    if not state['completed'] or state['errors']:
        raise RuntimeError('Native correlation completion not verified')
    print('TOOL2ATTACKFORGE_NATIVE=' + json.dumps({'completed': True, 'scan_id': scan_id, 'database': str(expected)}), flush=True)


if __name__ == '__main__':
    main()
