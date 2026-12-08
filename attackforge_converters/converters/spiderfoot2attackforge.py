from __future__ import annotations

import json
from collections import OrderedDict
from typing import Any

from ..common.attackforge_schema import Finding
from ..common.cli import parser, run
from ..common.io import get, load_records
from ..common.spiderfoot import SpiderFootError, prepare_records
from .generic import _refs


def add_arguments(p: Any, database_arguments: bool = True) -> None:
    if database_arguments:
        p.add_argument('--db-path', help='SpiderFoot SQLite database')
        p.add_argument('--scan-id', help='Exact scan ID or latest by scan creation time')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--force-correlation', action='store_true', help='Rerun native rules; native versions may append results')
    mode.add_argument('--skip-correlation', action='store_true', help='Read existing rows; an empty table has unknown correlation state')
    p.add_argument('--sf-path', help='Installed sf.py or its directory')
    p.add_argument('--sf-python', help='SpiderFoot interpreter; defaults to the converter interpreter')
    p.add_argument('--sf-data-path', help='Explicit SPIDERFOOT_DATA directory; default preserves environment')
    p.add_argument('--correlation-timeout', type=float, default=300)


ASSET_TYPES = {'DOMAIN_NAME', 'DOMAIN_NAME_PARENT', 'INTERNET_NAME', 'IP_ADDRESS', 'IPV6_ADDRESS', 'EMAILADDR', 'EMAILADDR_GENERIC', 'NETBLOCK_OWNER', 'LINKED_URL_INTERNAL', 'CLOUD_STORAGE_BUCKET'}


def convert_records(records: list[dict], no_group: bool = False, testing_type: str | None = None) -> list[Finding]:
    groups: OrderedDict[str, list[dict]] = OrderedDict()
    for i, row in enumerate(records):
        key = str(get(row, 'rule_id', 'ruleId', default=get(row, 'rule_name', 'name', default=f'row:{i}')))
        groups.setdefault(f'{key}:{i}' if no_group else key, []).append(row)
    findings = []
    for rows in groups.values():
        first = rows[0]
        rule_id = str(get(first, 'rule_id', 'ruleId', default=''))
        assets, refs, notes = [], [], []
        for row in rows:
            events = row.get('events', [])
            if not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
                raise ValueError('SpiderFoot events must be a list of objects')
            explicit = get(row, 'assets', 'affected_assets', default=[])
            if isinstance(explicit, str):
                explicit = [explicit]
            if not isinstance(explicit, list):
                raise ValueError('SpiderFoot assets must be a list or string')
            candidates = [str(a.get('assetName', a.get('asset', ''))) if isinstance(a, dict) else str(a) for a in explicit]
            candidates += [str(e['data']) for e in events if e.get('type') in ASSET_TYPES and e.get('data') and not e.get('false_positive')]
            asset = get(row, 'asset', 'target', 'value')
            if asset:
                candidates.append(str(asset))
            if not candidates:
                candidates.append(str(row.get('scan_target') or 'Unresolved asset: analyst review required'))
                notes.append('No asset identified in linked events; scan target or unresolved marker used. Correlation headline is evidence, not an asset.')
            assets.extend(a for a in candidates if a and a not in assets)
            refs.extend(r for r in _refs(row) if r not in refs)
            notes.append(f"Scan {row.get('scan_instance_id', 'file export')}; correlation {row.get('id', 'unknown')}; source risk {get(row, 'rule_risk', 'risk', default='unknown')}")
        if not refs:
            notes.append('No dedicated reference URLs supplied; generic source references used. Original rule logic remains in evidence.')
        # Only an explicitly justified assessment supplies exploitability metrics.
        vectors = {str(get(r, 'cvss_v3.1_vector', 'cvss_vector', 'cvss')) for r in rows if get(r, 'cvss_v3.1_vector', 'cvss_vector', 'cvss') and r.get('cvss_rationale')}
        if len(vectors) > 1:
            raise ValueError('Conflicting assessed CVSS vectors for one SpiderFoot rule; review or use --no-group')
        vector = next(iter(vectors), None)
        notes += [str(r['cvss_rationale']) for r in rows if r.get('cvss_rationale')]
        if not vector:
            notes.append('CVSS not assessed: reconnaissance risk does not establish exploitable impact. Source vectors without rationale were not adopted.')
        findings.append(Finding(
            title=str(get(first, 'rule_name', 'ruleName', 'name', default='SpiderFoot correlation finding')),
            source='spiderfoot', source_id=rule_id or None, assets=assets,
            description=str(get(first, 'rule_descr', 'rule_description', 'description', default='SpiderFoot correlated these observations. Validate the condition before treating it as a vulnerability.')),
            severity=str(get(first, 'assessed_priority', default='Informational')),
            cvss_vector=vector, infer_cvss=False, references=refs,
            proof_of_concept=json.dumps(rows, indent=2, ensure_ascii=False),
            attack_scenario='These observations may inform reconnaissance. Exploitability and security impact require analyst validation.',
            remediation='Review the linked events, confirm affected assets and impact, then remove unnecessary exposure or apply appropriate controls.',
            tags=['correlation', *([f'rule_id:{rule_id}'] if rule_id else [])], notes=list(dict.fromkeys(notes)),
            raw={'correlations': rows}, testing_type=testing_type,
        ))
    return findings


def convert_with_metadata(args: Any) -> tuple[list[Finding], dict]:
    if getattr(args, 'db_path', None) and getattr(args, 'input', None):
        raise SpiderFootError('invalid_options', 'Choose input file or database, not both')
    if getattr(args, 'db_path', None):
        records, metadata = prepare_records(args)
    else:
        if any(getattr(args, k, None) for k in ('force_correlation', 'skip_correlation', 'scan_id', 'sf_path', 'sf_python', 'sf_data_path')):
            raise SpiderFootError('invalid_options', 'Native correlation options require --db-path')
        records = load_records(args.input)
        metadata = {'correlation_state': 'file_export_unverified'}
    return convert_records(records, getattr(args, 'no_group', False), getattr(args, 'testing_type', None)), metadata


def convert(args: Any) -> list[Finding]:
    findings, metadata = convert_with_metadata(args)
    args.conversion_metadata = metadata
    return findings


def main() -> int:
    p = parser('spiderfoot', 'Convert SpiderFoot correlations to AttackForge JSON.', sqlite=True)
    add_arguments(p, database_arguments=False)
    args = p.parse_args()
    if not args.input and not args.db_path and not args.validate_only:
        p.error('input or --db-path is required')
    return run(args, convert)


if __name__ == '__main__':
    raise SystemExit(main())
