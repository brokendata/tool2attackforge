import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from attackforge_converters import __version__
from attackforge_converters.common.branding import show_for_conversion


class Terminal(io.StringIO):
    def isatty(self):
        return True


class BrandingTests(unittest.TestCase):
    def test_interactive_banner_uses_stderr_and_honors_no_color(self):
        out, err = Terminal(), Terminal()
        with patch('sys.stdout', out), patch('sys.stderr', err), patch.dict(os.environ, {'NO_COLOR': ''}):
            show_for_conversion(Namespace())
        self.assertEqual(out.getvalue(), '')
        self.assertIn('tool2attackforge', err.getvalue())
        self.assertIn(__version__, err.getvalue())
        self.assertNotIn('\033[', err.getvalue())

    def test_json_no_banner_and_redirected_runs_stay_quiet(self):
        for args, out, err in [(Namespace(json_result=True), Terminal(), Terminal()), (Namespace(no_banner=True), Terminal(), Terminal()), (Namespace(), io.StringIO(), Terminal()), (Namespace(), Terminal(), io.StringIO())]:
            with self.subTest(args=args, stdout_tty=out.isatty(), stderr_tty=err.isatty()):
                with patch('sys.stdout', out), patch('sys.stderr', err):
                    show_for_conversion(args)
                self.assertEqual(out.getvalue() + err.getvalue(), '')

    def test_every_entry_point_can_show_banner_without_input_or_output(self):
        root = Path(__file__).resolve().parents[1]
        for source in ('tool', 'spiderfoot', 'burp', 'prowler', 'pingcastle', 'bloodhound', 'azurehound', 'bloodbash'):
            result = subprocess.run([sys.executable, str(root / f'{source}2attackforge.py'), '--banner'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('tool2attackforge', result.stdout)
            self.assertIn(__version__, result.stdout)
            self.assertEqual(result.stderr, '')

    def test_structured_conversion_stdout_remains_one_json_document(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'review.json'
            result = subprocess.run([sys.executable, str(root / 'pingcastle2attackforge.py'), str(root / 'examples/pingcastle/report.xml'), '-o', str(output), '--json-result'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['status'], 'success')
            self.assertNotIn('tool2attackforge', output.read_text())
            self.assertNotIn('\033[', result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
