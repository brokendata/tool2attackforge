"""Reusable, in-memory conversion API. No publication or output-file writes."""
from __future__ import annotations

from argparse import Namespace
from dataclasses import asdict, dataclass, field
from typing import Any, Callable
from xml.etree.ElementTree import ParseError

from .common.attackforge_schema import build_document
from .common.validation import validate_document
from .modules.builtin import register_builtins
from .modules.registry import get_module

SOURCES = ['bloodbash', 'azurehound', 'bloodhound', 'burp', 'pingcastle', 'prowler', 'spiderfoot']
PROPERTIES = {
    'source': {'enum': SOURCES},
    **{k: {'type': 'string', 'minLength': 1} for k in ('input', 'db_path', 'scan_id', 'sf_path', 'sf_python', 'sf_data_path', 'project_id', 'testing_type', 'assessment_target')},
    **{k: {'type': 'boolean'} for k in ('force_correlation', 'skip_correlation', 'no_group', 'include_structured_assets')},
    'correlation_timeout': {'type': 'number', 'exclusiveMinimum': 0},
    'output_format': {'enum': ['list', 'wrapped']},
}
REQUEST_SCHEMA = {'$schema': 'https://json-schema.org/draft/2020-12/schema', 'title': 'tool2attackforge request', 'type': 'object', 'required': ['source'], 'additionalProperties': False, 'properties': PROPERTIES,
    'oneOf': [{'required': ['input'], 'not': {'required': ['db_path']}}, {'required': ['db_path', 'scan_id'], 'properties': {'source': {'const': 'spiderfoot'}}, 'not': {'required': ['input']}}],
    'allOf': [{'if': {'properties': {'source': {'not': {'const': 'spiderfoot'}}}, 'required': ['source']}, 'then': {'not': {'anyOf': [{'required': [k]} for k in ('scan_id', 'sf_path', 'sf_python', 'sf_data_path', 'force_correlation', 'skip_correlation', 'correlation_timeout')]}}}],
    'not': {'properties': {'force_correlation': {'const': True}, 'skip_correlation': {'const': True}}, 'required': ['force_correlation', 'skip_correlation']}}

RESULT_SCHEMA = {
    '$schema': 'https://json-schema.org/draft/2020-12/schema', 'title': 'tool2attackforge result',
    'type': 'object', 'additionalProperties': False,
    'required': ['schema_version', 'status', 'source', 'findings_count', 'assets_count', 'document', 'metadata', 'warnings', 'errors'],
    'properties': {
        'schema_version': {'const': '1.0'},
        'status': {'enum': ['success', 'no_findings', 'unknown', 'error']},
        'source': {'type': 'string'},
        'findings_count': {'type': 'integer', 'minimum': 0}, 'assets_count': {'type': 'integer', 'minimum': 0},
        'document': {'type': ['array', 'object', 'null']}, 'metadata': {'type': 'object'},
        'warnings': {'type': 'array', 'items': {'type': 'string'}},
        'errors': {'type': 'array', 'items': {'type': 'object', 'required': ['code', 'message'], 'additionalProperties': False, 'properties': {'code': {'type': 'string'}, 'message': {'type': 'string'}}}},
    },
    'allOf': [
        {'if': {'properties': {'status': {'const': 'error'}}}, 'then': {'properties': {'document': {'type': 'null'}, 'errors': {'minItems': 1}, 'findings_count': {'const': 0}, 'assets_count': {'const': 0}}}, 'else': {'properties': {'document': {'type': ['array', 'object']}, 'errors': {'maxItems': 0}}}},
        {'if': {'properties': {'status': {'const': 'success'}}}, 'then': {'properties': {'findings_count': {'minimum': 1}}}},
        {'if': {'properties': {'status': {'enum': ['no_findings', 'unknown']}}}, 'then': {'properties': {'findings_count': {'const': 0}, 'assets_count': {'const': 0}}}},
    ],
}
REQUEST_SCHEMA['allOf'].append({'if': {'required': ['assessment_target']}, 'then': {'properties': {'source': {'const': 'bloodbash'}}}})
NATIVE_FIELDS = ('scan_id', 'sf_path', 'sf_python', 'sf_data_path', 'force_correlation', 'skip_correlation', 'correlation_timeout')
REQUEST_SCHEMA['allOf'].append({'if': {'anyOf': [{'required': [k]} for k in NATIVE_FIELDS]}, 'then': {'required': ['db_path']}})


@dataclass
class ConversionResult:
    status: str
    source: str
    findings_count: int = 0
    assets_count: int = 0
    document: Any = None
    metadata: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    schema_version: str = '1.0'

    def to_dict(self) -> dict:
        return asdict(self)


def evaluate(args: Any, converter: Callable) -> ConversionResult:
    source = args.source
    try:
        findings = converter(args)
        document = build_document(findings, getattr(args, 'project_id', None), getattr(args, 'output_format', 'list'), (getattr(args, 'include_structured_assets', False) or any(f.testing_type or f.asset_components for f in findings)) and not getattr(args, 'no_grouped_assets', False))
        validate_document(document)
        metadata = getattr(args, 'conversion_metadata', {})
        unknown = metadata.get('correlation_state') == 'skipped_unknown' or (metadata.get('assessment_incomplete', False) and not findings)
        warnings = list(metadata.get('warnings', []))
        if metadata.get('correlation_state') == 'skipped_unknown':
            warnings.append('No stored correlations; execution was skipped. This is not evidence of a clean scan.')
        if metadata.get('correlation_state') == 'file_export_unverified':
            warnings.append('File conversion cannot verify native scan status or correlation completion.')
        if getattr(args, 'force_correlation', False) and metadata.get('correlations_before', 0):
            warnings.append('Native force reruns may append correlations; existing rows were retained and grouped in the export.')
        if source != 'spiderfoot' and not metadata.get('input_format'):
            warnings.append('Legacy converter semantics retained; inferred CVSS and source-format coverage require analyst review.')
        if any(a.startswith('Unresolved asset:') for f in findings for a in f.assets):
            warnings.append('One or more findings have unresolved assets; placeholder labels are excluded from assets_count and require review.')
        status = 'unknown' if unknown else 'success' if findings else 'no_findings'
        return ConversionResult(status, source, len(findings), len({a.strip().casefold() for f in findings for a in f.assets if a.strip() and not a.startswith('Unresolved asset:')}), document, metadata, warnings)
    except (ValueError, OSError, ParseError) as exc:
        return ConversionResult('error', source, errors=[{'code': getattr(exc, 'code', 'conversion_failed'), 'message': str(exc)}])


def convert_request(request: dict) -> ConversionResult:
    """Accept the request schema; return an envelope instead of printing or exiting."""
    try:
        if not isinstance(request, dict):
            raise ValueError('request must be an object')
        if set(request) - set(PROPERTIES):
            raise ValueError('unknown request fields: ' + ', '.join(sorted(set(request) - set(PROPERTIES))))
        if request.get('source') not in SOURCES:
            raise ValueError('unsupported source')
        for key, value in request.items():
            spec = PROPERTIES[key]
            if spec.get('type') == 'string' and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f'{key} must be a nonempty string')
            if spec.get('type') == 'boolean' and type(value) is not bool:
                raise ValueError(f'{key} must be boolean')
            if spec.get('type') == 'number' and (type(value) not in (int, float) or not 0 < value < float('inf')):
                raise ValueError(f'{key} must be a finite positive number')
            if 'enum' in spec and value not in spec['enum']:
                raise ValueError(f'unsupported {key}')
        if bool(request.get('input')) == bool(request.get('db_path')):
            raise ValueError('exactly one of input or db_path is required')
        if request.get('db_path') and (request['source'] != 'spiderfoot' or not request.get('scan_id')):
            raise ValueError('database input requires spiderfoot and scan_id')
        if request['source'] != 'spiderfoot' and any(k in request for k in ('scan_id', 'sf_path', 'sf_python', 'sf_data_path', 'force_correlation', 'skip_correlation', 'correlation_timeout')):
            raise ValueError('native options apply only to spiderfoot')
        if 'assessment_target' in request and request['source'] != 'bloodbash':
            raise ValueError('assessment_target applies only to bloodbash')
        if request.get('input') and any(k in request for k in NATIVE_FIELDS):
            raise ValueError('native options require database input')
        args = Namespace(input=None, db_path=None, no_group=False, testing_type=None, evidence_dir=None, evidence_format='html', evidence_timeout=30)
        args.__dict__.update(request)
        register_builtins()
        return evaluate(args, get_module(request['source']).convert)
    except ValueError as exc:
        return ConversionResult('error', request.get('source', '') if isinstance(request, dict) and isinstance(request.get('source', ''), str) else '', errors=[{'code': 'invalid_request', 'message': str(exc)}])
