"""SDK-independent MCP tools/list and tools/call handlers for host registration."""
from copy import deepcopy
import json
from pathlib import Path

from ..service import REQUEST_SCHEMA, RESULT_SCHEMA, convert_request

HOST_ONLY = {'sf_path', 'sf_python', 'sf_data_path'}


def tool_contracts():
    schema = deepcopy(REQUEST_SCHEMA)
    for field in HOST_ONLY:
        schema['properties'].pop(field)
    tools = []
    for name in ('tool2attackforge', 'spiderfoot2attackforge'):
        input_schema = deepcopy(schema)
        if name == 'spiderfoot2attackforge':
            input_schema['properties']['source'] = {'const': 'spiderfoot', 'default': 'spiderfoot'}
            input_schema['required'] = []
        tools.append({'name': name, 'description': 'Convert local tool findings to reviewable AttackForge JSON. May run native SpiderFoot correlation; never imports or publishes.', 'inputSchema': input_schema, 'outputSchema': deepcopy(RESULT_SCHEMA),
                      'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': False, 'openWorldHint': False}})
    return tools


class Adapter:
    """Host must choose allowed input roots and trusted native installation settings."""
    def __init__(self, input_roots, native_config=None):
        self.roots = [Path(p).expanduser().resolve(strict=True) for p in input_roots]
        self.native_config = dict(native_config or {})
        if set(self.native_config) - HOST_ONLY:
            raise ValueError('unsupported native host settings')

    def call_tool(self, name, arguments):
        try:
            if name not in {'tool2attackforge', 'spiderfoot2attackforge'}:
                raise ValueError('unknown tool')
            if not isinstance(arguments, dict) or HOST_ONLY.intersection(arguments):
                raise ValueError('native installation settings are controlled by the host')
            request = dict(arguments)
            if name == 'spiderfoot2attackforge':
                if request.get('source', 'spiderfoot') != 'spiderfoot':
                    raise ValueError('spiderfoot2attackforge requires source spiderfoot')
                request['source'] = 'spiderfoot'
            for key in ('input', 'db_path'):
                if key in request:
                    path = Path(request[key]).expanduser().resolve(strict=True)
                    if not path.is_file() or not any(path == root or root in path.parents for root in self.roots):
                        raise ValueError('input path is outside the host-approved roots or is not a file')
                    request[key] = str(path)
            if request.get('source') == 'spiderfoot' and request.get('db_path'):
                request.update(self.native_config)
            result = convert_request(request).to_dict()
        except (ValueError, OSError, TypeError) as exc:
            result = {'schema_version': '1.0', 'status': 'error', 'source': '', 'findings_count': 0, 'assets_count': 0, 'document': None, 'metadata': {}, 'warnings': [], 'errors': [{'code': 'adapter_request', 'message': str(exc)}]}
        return {'content': [{'type': 'text', 'text': json.dumps(result)}], 'structuredContent': result, 'isError': result['status'] == 'error'}
