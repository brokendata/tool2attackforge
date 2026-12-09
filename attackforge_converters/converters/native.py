"""Native report readers. Parsing stays independent of CLI, skills and MCP."""
from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree as ET

from ..common.attackforge_schema import Finding
from ..common.converter import merge_findings
from .generic import convert_generic

MAX_BYTES = 256 * 1024 * 1024


def objects(value, label):
    if not isinstance(value, list) or any(not isinstance(x, dict) for x in value):
        raise ValueError(f'{label} must be an array of objects')
    return value


def mapping(value, label):
    if not isinstance(value, dict):
        raise ValueError(f'{label} must be an object')
    return value


def read_text(path):
    path = Path(path).expanduser()
    if path.stat().st_size > MAX_BYTES:
        raise ValueError('Input exceeds the 256 MiB safety limit')
    return path.read_text(encoding='utf-8-sig')


def text(value):
    return str(value).strip() if value is not None else ''


def clean(value):
    return re.sub(r'[`*]', '', text(value))


def evidence(record):
    return json.dumps(record, indent=2, ensure_ascii=False)


def native_finding(source, key, title, assets, record, **kwargs):
    return Finding(title=title, source=source, source_id=key, assets=assets,
                   description=kwargs.pop('description', title), raw=record,
                   proof_of_concept=evidence(record), infer_cvss=False,
                   attack_scenario='Validate the observed condition and its impact in the assessed environment.',
                   **kwargs)


def finish(args, findings, fmt, count, skipped=0, warnings=(), unknown=False):
    args.conversion_metadata = {'input_format': fmt, 'records_read': count,
        'records_skipped': skipped, 'warnings': list(warnings), 'assessment_incomplete': unknown}
    for finding in findings:
        finding.testing_type = getattr(args, 'testing_type', None)
    if getattr(args, 'no_group', False):
        return findings
    # Stable rule/check identifiers prevent similarly named checks being conflated.
    groups = {}
    for finding in findings:
        groups.setdefault(finding.source_id or finding.title, []).append(finding)
    return [merged for group in groups.values() for merged in merge_findings(group)]


def legacy(args, source):
    # Compatibility only: never silently accept native envelopes as flat findings.
    from ..common.io import load_records, get
    from .generic import FIELDS
    records = load_records(args.input)
    if any(not get(row, *FIELDS[source]['title']) or not get(row, *FIELDS[source]['asset']) for row in records):
        raise ValueError(f'Unsupported {source} report shape; expected a native report or explicit finding records')
    result = convert_generic(args.input, source, not getattr(args, 'no_group', False), getattr(args, 'testing_type', None))
    args.conversion_metadata = {'input_format': 'legacy_flat', 'records_read': len(records), 'warnings': ['Legacy flat input retains priority-to-CVSS inference; review its vector. Native report parsing was not used.']}
    return result


def pingcastle(args):
    content = read_text(args.input)
    if not content.lstrip().startswith('<'):
        return legacy(args, 'pingcastle')
    if re.search(r'<!\s*(DOCTYPE|ENTITY)', content, re.I):
        raise ValueError('PingCastle XML must not contain DTD or entity declarations')
    root = ET.fromstring(content)
    for element in root.iter():
        element.tag = element.tag.rsplit('}', 1)[-1]
    if root.tag != 'HealthcheckData' or root.find('RiskRules') is None:
        raise ValueError('Expected a PingCastle HealthcheckData XML report with RiskRules')
    domain = text(root.findtext('DomainFQDN'))
    if not domain:
        raise ValueError('PingCastle report is missing DomainFQDN')
    findings = []
    rules = list(root.find('RiskRules'))
    for rule in rules:
        if rule.tag != 'HealthcheckRiskRule':
            raise ValueError(f'Unsupported PingCastle rule element: {rule.tag}')
        key = text(rule.findtext('RiskId'))
        try:
            points = int(rule.findtext('Points', ''))
        except ValueError:
            raise ValueError(f'Invalid PingCastle Points for {key or "unnamed rule"}') from None
        if not key or points < 0:
            raise ValueError('PingCastle rule requires RiskId and nonnegative Points')
        if points == 0:
            continue
        rationale = clean(rule.findtext('Rationale')) or f'PingCastle reported rule {key}.'
        record = {'domain': domain, 'engine_version': root.findtext('EngineVersion'),
                  'generation_date': root.findtext('GenerationDate'),
                  'rule_xml': ET.tostring(rule, encoding='unicode')}
        findings.append(native_finding('pingcastle', key, f'PingCastle: {key}', [domain], record,
            description=rationale, tags=[text(rule.findtext('Category')), text(rule.findtext('Model'))],
            notes=[f'PingCastle risk points: {points}. Points are not a CVSS score.', 'Priority and CVSS require analyst assessment.']))
    return finish(args, findings, 'pingcastle_xml', len(rules), len(rules)-len(findings))


def prowler(args):
    content = read_text(args.input)
    if content.lstrip().startswith(('[', '{')):
        payload = json.loads(content)
        rows = payload.get('Findings') if isinstance(payload, dict) and 'Findings' in payload else payload
        if isinstance(rows, dict) and 'finding_info' in rows:
            rows = [rows]
        rows = objects(rows, 'Prowler findings')
        fmt = 'prowler_ocsf' if rows and 'finding_info' in rows[0] else 'prowler_asff' if rows and 'GeneratorId' in rows[0] else None
        if not rows:
            return finish(args, [], 'prowler_json_empty', 0)
        if not fmt:
            return legacy(args, 'prowler')
    else:
        if not content.strip():
            raise ValueError('Prowler input is empty')
        delimiter = ';' if ';' in content.splitlines()[0] else ','
        rows = list(csv.DictReader(io.StringIO(content), delimiter=delimiter))
        if not {'CHECK_ID', 'STATUS', 'RESOURCE_UID'}.issubset(content.splitlines()[0].replace('\"', '').split(delimiter)):
            return legacy(args, 'prowler')
        fmt = 'prowler_csv'
    findings, skipped, manual = [], 0, 0
    for row in rows:
        refs, tags, notes = [], [], []
        if fmt == 'prowler_ocsf':
            info = row.get('finding_info')
            if not isinstance(info, dict):
                raise ValueError('Mixed or invalid Prowler OCSF findings')
            status = text(row.get('status_code')).upper()
            if row.get('status_id') == 3 or text(row.get('status')).casefold() == 'suppressed':
                skipped += 1
                continue
            # OCSF status_id denotes lifecycle/suppression, not pass/fail.
            key = text(mapping(row.get('metadata') or {}, 'OCSF metadata').get('event_code') or mapping(info.get('analytic') or {}, 'OCSF analytic').get('uid') or info.get('uid'))
            title = clean(info.get('title'))
            desc = clean(info.get('desc'))
            detail = clean(row.get('status_detail') or row.get('message'))
            remediation = mapping(row.get('remediation') or {}, 'OCSF remediation')
            refs = list(remediation.get('references') or [])
            unmapped = mapping(row.get('unmapped') or {}, 'OCSF unmapped')
            refs += [x for x in [unmapped.get('related_url'), *(unmapped.get('additional_urls') or [])] if x]
            tags = [text(mapping(row.get('cloud') or {}, 'OCSF cloud').get('provider')), *(unmapped.get('categories') or [])]
            resources = objects(row.get('resources'), 'OCSF resources')
            assets = [text(mapping(mapping(r.get('data') or {}, 'OCSF resource data').get('metadata') or {}, 'OCSF resource metadata').get('name') or r.get('name') or r.get('uid')) for r in resources]
            severity = row.get('severity', 'Informational')
            fix = clean(remediation.get('desc'))
            risk = clean(row.get('risk_details'))
            notes = [f'Finding UID: {info.get("uid", "")}', f'Scan ID: {unmapped.get("scan_id", "")}']
        elif fmt == 'prowler_asff':
            if not isinstance(row.get('Compliance'), dict):
                raise ValueError('Invalid Prowler ASFF Compliance')
            if row.get('Workflow', {}).get('Status') == 'SUPPRESSED' or row.get('RecordState') == 'ARCHIVED':
                skipped += 1
                continue
            status = {'FAILED': 'FAIL', 'PASSED': 'PASS', 'WARNING': 'MANUAL', 'NOT_AVAILABLE': 'MANUAL'}.get(row['Compliance'].get('Status'), '')
            key, title = text(row.get('GeneratorId')), clean(row.get('Title'))
            desc, detail = clean(row.get('Description')), clean(row.get('Description'))
            assets = [text(r.get('Id')) for r in objects(row.get('Resources'), 'ASFF resources')]
            severity = mapping(row.get('Severity') or {}, 'ASFF Severity').get('Label', 'Informational')
            rec = mapping(mapping(row.get('Remediation') or {}, 'ASFF Remediation').get('Recommendation') or {}, 'ASFF Recommendation')
            fix, risk = clean(rec.get('Text')), ''
            refs = [rec['Url']] if rec.get('Url') else []
        else:
            if text(row.get('MUTED')).casefold() in ('true', '1'):
                skipped += 1
                continue
            status, key = text(row.get('STATUS')).upper(), text(row.get('CHECK_ID'))
            title, desc, detail = clean(row.get('CHECK_TITLE')), clean(row.get('DESCRIPTION')), clean(row.get('STATUS_EXTENDED'))
            assets = [text(row.get('RESOURCE_NAME') or row.get('RESOURCE_UID'))]
            severity, fix, risk = row.get('SEVERITY', 'Informational'), clean(row.get('REMEDIATION_RECOMMENDATION_TEXT')), clean(row.get('RISK'))
            refs = [row['REMEDIATION_RECOMMENDATION_URL']] if row.get('REMEDIATION_RECOMMENDATION_URL') else []
        if status not in ('FAIL', 'PASS', 'MANUAL', 'MUTED'):
            raise ValueError(f'Unrecognized Prowler check status: {status!r}')
        if status != 'FAIL':
            manual += int(status == 'MANUAL')
            skipped += 1
            continue
        if not key or not title or not assets or any(not x for x in assets):
            raise ValueError('Failed Prowler finding requires check ID, title and resource identity')
        # Policy titles can describe the desired secure state. Mark them explicitly.
        finding = native_finding('prowler', key, title + ' (failed check)', assets, row,
            description=desc or detail or title, severity=severity, references=list(dict.fromkeys(map(str, refs))),
            remediation=fix or 'Apply the Prowler check recommendation after validating the failed resource.',
            tags=[x for x in tags if x], notes=notes)
        finding.attack_scenario = risk or finding.attack_scenario
        findings.append(finding)
    return finish(args, findings, fmt, len(rows), skipped,
        warnings=['Manual Prowler checks remain unassessed.'] if manual else [], unknown=bool(manual))


def graph_documents(path):
    path = Path(path).expanduser()
    if not zipfile.is_zipfile(path):
        return [json.loads(read_text(path))]
    try:
        with zipfile.ZipFile(path) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            if len(members) > 512 or sum(m.file_size for m in members) > MAX_BYTES:
                raise ValueError('Collector ZIP exceeds member or expanded size limit')
            docs = []
            for member in members:
                name = PurePosixPath(member.filename)
                if name.is_absolute() or '..' in name.parts or '\\' in member.filename or member.flag_bits & 1:
                    raise ValueError('Unsafe or encrypted collector ZIP member')
                if name.suffix.lower() != '.json':
                    raise ValueError('Collector ZIP must contain only JSON files')
                docs.append(json.loads(archive.read(member).decode('utf-8-sig')))
            if not docs:
                raise ValueError('Collector ZIP contains no JSON reports')
            return docs
    except (zipfile.BadZipFile, RuntimeError) as exc:
        raise ValueError(f'Invalid collector ZIP: {exc}') from exc


CONTROL_RIGHTS = {'GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'Owns', 'AddMember', 'ForceChangePassword', 'AllExtendedRights', 'GetChanges', 'GetChangesAll'}
FLAGS = {'dontreqpreauth': 'Kerberos preauthentication is disabled', 'passwordnotreqd': 'Password-not-required flag is set', 'unconstraineddelegation': 'Unconstrained delegation is enabled'}


NODE_TYPES = {'users', 'computers', 'groups', 'domains', 'gpos', 'ous', 'containers', 'aiacas', 'certtemplates', 'enterprisecas', 'issuancepolicies', 'ntauthstores', 'rootcas'}


def bloodhound(args):
    docs = graph_documents(args.input)
    if len(docs) == 1 and not isinstance(docs[0], dict):
        return legacy(args, 'bloodhound')
    nodes, warnings, sessions = [], [], []
    total_records = 0
    for doc in docs:
        if not isinstance(doc, dict) or not isinstance(doc.get('meta'), dict) or 'data' not in doc:
            raise ValueError('Expected native SharpHound data/meta JSON or ZIP; unsupported graph schema')
        meta = doc['meta']
        if meta.get('version') not in (5, 6):
            raise ValueError('Supported SharpHound schema versions are 5 and 6')
        rows = objects(doc['data'], 'SharpHound data')
        total_records += len(rows)
        if meta.get('type') == 'sessions':
            for row in rows:
                if not row.get('UserSID') or not row.get('ComputerSID'):
                    raise ValueError('SharpHound session requires UserSID and ComputerSID')
                sessions.append(row)
            continue
        if meta.get('type') not in NODE_TYPES:
            raise ValueError(f'Unsupported SharpHound data type: {meta.get("type")}')
        for row in rows:
            if not isinstance(row.get('ObjectIdentifier'), str) or not row['ObjectIdentifier'].strip() or not isinstance(row.get('Properties'), dict):
                raise ValueError('SharpHound node requires ObjectIdentifier and Properties')
            nodes.append(row)
    if len({n['ObjectIdentifier'] for n in nodes}) != len(nodes):
        raise ValueError('Duplicate SharpHound object identifiers; supply one collection per conversion')
    names = {n['ObjectIdentifier']: text(n['Properties'].get('name') or n['ObjectIdentifier']) for n in nodes}
    findings = [native_finding('bloodhound', 'session', 'Session relationship observed', [names.get(r['ComputerSID'], r['ComputerSID'])], r, notes=['Session observation; validate access and privilege before reporting risk.']) for r in sessions]
    for node in nodes:
        props, identifier = node['Properties'], node['ObjectIdentifier']
        asset = names[identifier]
        for flag, title in FLAGS.items():
            if props.get(flag) is True and props.get('enabled') is not False and not (flag == 'unconstraineddelegation' and props.get('isdc') is True):
                findings.append(native_finding('bloodhound', flag, title, [asset], {'ObjectIdentifier': identifier, 'Properties': props}, notes=['Native property observation; assess exploitability and priority.']))
        for ace in objects(node.get('Aces', []), 'SharpHound Aces'):
            if not isinstance(ace.get('RightName'), str) or not isinstance(ace.get('PrincipalSID'), str):
                raise ValueError('SharpHound ACE requires RightName and PrincipalSID strings')
            if ace.get('RightName') in CONTROL_RIGHTS:
                findings.append(native_finding('bloodhound', 'acl:' + ace['RightName'], f'Control permission observed: {ace["RightName"]}', [asset], {'target': identifier, 'principal': names.get(ace.get('PrincipalSID'), ace.get('PrincipalSID')), 'ace': ace}, notes=['Permission observation; expected administrative access may be legitimate.']))
        for field in ('AllowedToDelegate', 'AllowedToAct'):
            for edge in objects(node.get(field, []), field):
                findings.append(native_finding('bloodhound', field, f'Delegation relationship observed: {field}', [asset], {'target': identifier, field: edge}, notes=['Relationship observation; validate the principal, target and scope.']))
        for field in ('Sessions', 'PrivilegedSessions', 'RegistrySessions', 'LocalAdmins', 'RemoteDesktopUsers', 'PSRemoteUsers', 'DCOMUsers'):
            collected = node.get(field)
            if isinstance(collected, dict) and collected.get('Collected') is False:
                warnings.append(f'SharpHound {field} collection was incomplete.')
            if isinstance(collected, dict) and isinstance(collected.get('Results'), list):
                for edge in objects(collected['Results'], field + ' Results'):
                    findings.append(native_finding('bloodhound', field, f'Access relationship observed: {field}', [asset], {'target': identifier, field: edge}, notes=['Native access/session observation; assess whether this access is appropriate.']))
        for group in objects(node.get('LocalGroups', []), 'LocalGroups'):
            if group.get('Collected') is False:
                warnings.append('SharpHound LocalGroups collection was incomplete.')
            for edge in objects(group.get('Results', []), 'LocalGroups Results'):
                findings.append(native_finding('bloodhound', 'localgroup:' + text(group.get('Name')).split('@')[0], 'Local group membership observed: ' + text(group.get('Name')).split('@')[0], [asset], {'computer': identifier, 'group': group.get('ObjectIdentifier'), 'member': edge}, notes=['Native group membership observation; assess whether this access is appropriate.']))
    warnings.append('Collector ingestion reports selected native flags, control ACLs and delegation observations. It does not reproduce BloodHound attack-path analysis; inventory is not proof of a clean environment.')
    return finish(args, findings, 'sharphound_json_zip', total_records, warnings=list(dict.fromkeys(warnings)), unknown=True)


AZURE_RELATIONSHIPS = ["AZAppMember","AZAppOwner","AZFederatedIdentityCredential","AZGroupMember","AZGroupOwner","AZKeyVaultAccessPolicy","AZKeyVaultContributor","AZKeyVaultKVContributor","AZKeyVaultOwner","AZKeyVaultRoleAssignment","AZKeyVaultUserAccessAdmin","AZManagementGroupRoleAssignment","AZManagementGroupContributor","AZManagementGroupOwner","AZManagementGroupDescendant","AZManagementGroupUserAccessAdmin","AZResourceGroupRoleAssignment","AZResourceGroupContributor","AZResourceGroupOwner","AZResourceGroupUserAccessAdmin","AZRoleAssignment","AZServicePrincipalOwner","AZSubscriptionRoleAssignment","AZSubscriptionContributor","AZSubscriptionOwner","AZSubscriptionUserAccessAdmin","AZVMAdminLogin","AZVMAvereContributor","AZVMContributor","AZVMOwner","AZVMRoleAssignment","AZVMUserAccessAdmin","AZVMVMContributor","AZAppRoleAssignment","AZStorageAccountRoleAssignment","AZAutomationAccountRoleAssignment","AZLogicAppRoleAssignment","AZFunctionAppRoleAssignment","AZContainerRegistryRoleAssignment","AZWebAppRoleAssignment","AZManagedClusterRoleAssignment","AZVMScaleSetRoleAssignment","AZRoleEligibilityScheduleInstance","AZRoleManagementPolicyAssignment"]


def azurehound(args):
    content = read_text(args.input)
    try:
        doc = json.loads(content)
    except json.JSONDecodeError:
        try:
            doc = [json.loads(line) for line in content.splitlines() if line.strip()]
        except json.JSONDecodeError as exc:
            raise ValueError(f'Invalid AzureHound JSON/JSONL: {exc}') from exc
    if isinstance(doc, dict) and 'meta' in doc:
        if mapping(doc['meta'], 'AzureHound meta').get('type') != 'azure' or doc['meta'].get('version') != 5:
            raise ValueError('Expected AzureHound azure schema version 5')
        rows = objects(doc.get('data'), 'AzureHound data')
    elif isinstance(doc, dict) and 'kind' in doc:
        rows = [doc]
    elif isinstance(doc, list) and all('kind' in r and 'data' in r for r in doc if isinstance(r, dict)):
        rows = objects(doc, 'AzureHound records')
    else:
        return legacy(args, 'azurehound')
    inventory = {'AZApp', 'AZDevice', 'AZGroup', 'AZKeyVault', 'AZManagementGroup', 'AZResourceGroup', 'AZRole', 'AZServicePrincipal', 'AZSubscription', 'AZTenant', 'AZUser', 'AZVM', 'AZStorageAccount', 'AZStorageContainer', 'AZAutomationAccount', 'AZLogicApp', 'AZFunctionApp', 'AZContainerRegistry', 'AZWebApp', 'AZManagedCluster', 'AZVMScaleSet'}
    findings, skipped = [], 0
    names = {}
    for row in rows:
        data = mapping(row.get('data'), 'AzureHound data')
        if row.get('kind') in inventory and data.get('id'):
            names[text(data['id']).casefold()] = text(data.get('displayName') or data.get('userPrincipalName') or data['id'])
    for row in rows:
        kind, data = row.get('kind'), row.get('data')
        if not isinstance(kind, str) or not kind.startswith('AZ') or not isinstance(data, dict):
            raise ValueError('AzureHound wrapper requires AZ kind and data object')
        if kind in inventory:
            skipped += 1
            continue
        # The wrapper kind and complete payload are retained; no graph inference.
        if kind not in AZURE_RELATIONSHIPS:
            raise ValueError(f'Unsupported AzureHound record kind: {kind}')
        target = next((text(data[k]) for k in ('objectId', 'groupId', 'servicePrincipalId', 'appId', 'subscriptionId', 'tenantId', 'id') if data.get(k)), '')
        if not target:
            raise ValueError(f'AzureHound {kind} record has no target identity')
        containers = [data[k] for k in ('owners', 'members', 'assignees', 'roleAssignments') if k in data]
        for items in containers:
            objects(items, f'AzureHound {kind} relationships')
        if containers and not any(containers):
            skipped += 1
            continue
        label = names.get(target.casefold())
        asset = f'{label} [{target}]' if label and label != target else target
        findings.append(native_finding('azurehound', kind, f'Azure relationship observed: {kind}', [asset], row, notes=['Native relationship observation; legitimate permissions may be expected. Assess the complete payload before assigning risk.']))
    return finish(args, findings, 'azurehound_json', len(rows), skipped,
        warnings=['Native AzureHound relationships are informational observations. Inventory is retained as context, not vulnerabilities; this is not an attack-path analysis.'], unknown=True)
