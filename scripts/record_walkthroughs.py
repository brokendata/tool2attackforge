"""Run the seven synthetic examples and record real CLI output for documentation."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ('spiderfoot', 'burp', 'prowler', 'pingcastle', 'bloodhound', 'azurehound', 'bloodbash')


def main():
    media = ROOT / 'docs' / 'media'
    media.mkdir(parents=True, exist_ok=True)
    transcripts = {}
    with tempfile.TemporaryDirectory() as directory:
        output_dir = Path(directory)
        for source in SOURCES:
            filename = {'spiderfoot': 'correlations.json', 'burp': 'issues.xml', 'prowler': 'ocsf.json', 'pingcastle': 'report.xml', 'bloodhound': 'users.json', 'azurehound': 'collection.json', 'bloodbash': 'report.json'}[source]
            input_path = f'examples/{source}/{filename}'
            result_path = output_dir / f'{source}.json'
            shown_output = f'work/demo/{source}.json'
            banner_command = f'python3 {source}2attackforge.py --banner'
            banner = subprocess.run([sys.executable, str(ROOT / f'{source}2attackforge.py'), '--banner'], cwd=ROOT, capture_output=True, text=True, check=True)
            assert banner.stdout.strip() and not banner.stderr
            shown_command = f'python3 {source}2attackforge.py \\\n  {input_path} -o {shown_output}'
            run = subprocess.run([sys.executable, str(ROOT / f'{source}2attackforge.py'), input_path, '-o', str(result_path)], cwd=ROOT, capture_output=True, text=True, check=True)
            document = json.loads(result_path.read_text())
            assert len(document) == 1, f'{source}: expected one grouped finding'
            expected_assets = 0 if source == 'bloodbash' else 1 if source in ('burp', 'pingcastle') else 2
            assert len([a for a in document[0]['affected_asset'].splitlines() if not a.startswith('Unresolved asset:')]) == expected_assets
            if source == 'burp':
                assert len(document[0]['affected_assets'][0]['components']) == 2
            output = banner.stdout.rstrip() + '\n\n$ ' + shown_command + '\n' + (run.stdout + run.stderr).replace(str(result_path), shown_output).rstrip()
            text = '$ ' + banner_command + '\n' + output + '\n'
            (media / f'{source}.txt').write_text(text)
            transcripts[source] = {'command': banner_command, 'output': output, 'findings': 1, 'assets': expected_assets}
            print(f'{source}: one finding, {expected_assets} asset(s)' + (', two endpoints' if source == 'burp' else ''))
    (media / 'transcripts.json').write_text(json.dumps(transcripts, indent=2) + '\n')


if __name__ == '__main__':
    main()
