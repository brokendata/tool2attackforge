"""Read BloodBash exports without importing or executing BloodBash."""
from __future__ import annotations
import csv
import io
import json
import re

from .native import finish, mapping, native_finding, objects, read_text, text

UPSTREAM = 'https://github.com/SquidSec/BloodBash'


def _priority(score):
    if isinstance(score, bool):
        raise ValueError('BloodBash score must be a number from 0 to 10')
    try:
        value = float(score)
    except (ValueError, TypeError):
        raise ValueError('BloodBash score must be a number from 0 to 10') from None
    if not 0 <= value <= 10:
        raise ValueError('BloodBash score must be a number from 0 to 10')
    return 'Critical' if value >= 9 else 'High' if value >= 7 else 'Medium' if value >= 4 else 'Low' if value > 0 else 'Informational'


def convert(args):
    content = read_text(args.input)
    rows, warnings, skipped = [], [], 0
    source_context = {}
    if content.lstrip().startswith('{'):
        report = mapping(json.loads(content), 'BloodBash report')
        if report.get('version') == '2.1.0' and 'runs' in report:
            fmt = 'bloodbash_sarif'
            runs = objects(report['runs'], 'SARIF runs')
            if not runs:
                raise ValueError('BloodBash SARIF must contain a BloodBash run')
            for run in runs:
                driver = mapping(mapping(run.get('tool'), 'SARIF tool').get('driver'), 'SARIF driver')
                if driver.get('name') != 'BloodBash':
                    raise ValueError('Expected BloodBash SARIF driver')
                rules = {r['id']: r for r in objects(driver.get('rules', []), 'SARIF rules') if r.get('id')}
                for result in objects(run.get('results'), 'SARIF results'):
                    if result.get('suppressions'):
                        skipped += 1
                        continue
                    rule_id = text(result.get('ruleId'))
                    rule = rules.get(rule_id)
                    if rule is None or not rule_id.startswith('BloodBash/'):
                        raise ValueError('BloodBash SARIF result must reference a declared BloodBash rule')
                    props = mapping(result.get('properties') or {}, 'SARIF result properties')
                    score = props.get('severityScore', mapping(rule.get('properties') or {}, 'SARIF rule properties').get('security-severity'))
                    rows.append({'category': rule_id[len('BloodBash/'):], 'details': mapping(result.get('message'), 'SARIF message').get('text'), 'score': score, 'attack': props.get('attack', []), 'source_result': result})
        else:
            if report.get('tool') != 'BloodBash':
                raise ValueError('Expected a native BloodBash report (tool=BloodBash)')
            fmt = 'bloodbash_json'
            source_context = {key: report[key] for key in ('version', 'nodes', 'edges', 'organization', 'project_url') if key in report}
            field = 'findings_raw' if 'findings_raw' in report else 'findings'
            rows = objects(report.get(field), 'BloodBash ' + field)
            if field == 'findings_raw' and 'findings_raw_count' in report and report['findings_raw_count'] != len(rows):
                raise ValueError('BloodBash findings_raw_count does not match the report')
            if field != 'findings_raw':
                warnings.append('This report lacks findings_raw; collapsed summaries may omit individual evidence. Prefer a current BloodBash JSON export.')
    else:
        reader = csv.DictReader(io.StringIO(content))
        if reader.fieldnames != ['Severity', 'Category', 'Details']:
            raise ValueError('Expected native BloodBash CSV header: Severity,Category,Details')
        rows = [{'category': r['Category'], 'details': r['Details'], 'score': r['Severity']} for r in reader]
        fmt = 'bloodbash_csv'
        warnings.append('BloodBash CSV exports collapsed findings; prefer JSON findings_raw for complete evidence.')
    findings = []
    target = getattr(args, 'assessment_target', None)
    asset = target or 'Unresolved asset: BloodBash report has no structured affected-object identifiers'
    for row in rows:
        category, detail = text(row.get('category')), text(row.get('details'))
        if not category or not detail:
            raise ValueError('BloodBash finding requires category and details')
        priority = _priority(row.get('score'))
        refs = [UPSTREAM]
        for technique in row.get('attack', []):
            if isinstance(technique, str) and re.fullmatch(r'T\d{4}(?:\.\d{3})?', technique):
                refs.append('https://attack.mitre.org/techniques/' + technique.replace('.', '/') + '/')
        finding = native_finding('bloodbash', category, category, [asset], row,
            description=f'BloodBash reported {category}. Review the complete per-instance evidence below.',
            severity=priority, references=refs,
            notes=[f'BloodBash heuristic score: {row["score"]}/10. This is not a CVSS score.',
                   'Priority mapping: 9–10 Critical, 7–<9 High, 4–<7 Medium, >0–<4 Low, 0 Informational.',
                   'Assessment target is a user-supplied scope label; it is not an affected-object identity extracted from BloodBash.' if target else 'Resolve the affected principal/resource from the source evidence before import.'])
        findings.append(finding)
    warnings.append('The export does not attest which checks ran or whether collection/analysis was complete. Empty results are unknown, not proof of a clean assessment.')
    rank = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Informational': 4}
    findings.sort(key=lambda finding: rank[finding.severity])
    result = finish(args, findings, fmt, len(rows) + skipped, skipped, warnings, unknown=True)
    args.conversion_metadata['source_context'] = source_context
    return result


def main():
    import sys
    from ..tool2attackforge import main as shared_main
    return shared_main(['--format', 'bloodbash', *sys.argv[1:]])
