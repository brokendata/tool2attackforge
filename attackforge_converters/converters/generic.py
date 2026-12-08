from __future__ import annotations

import json
from typing import Any

from ..common.attackforge_schema import Finding
from ..common.converter import merge_findings
from ..common.io import get, load_records
from ..common.references import ensure


FIELDS = {
    "prowler": {
        "title": ("checktitle", "check_title", "title", "checkid", "check_id"),
        "asset": ("resourceuid", "resource_uid", "resourceid", "resource_id", "resourcearn", "resource", "accountid", "account_id"),
        "severity": ("severity", "statusextended", "risk"),
        "description": ("risk", "description", "statusextended", "message"),
        "remediation": ("remediation", "recommendation"),
        "id": ("findinguniqueid", "finding_unique_id", "checkid", "check_id"),
    },
    "pingcastle": {
        "title": ("rule_name", "rulename", "name", "title", "riskmodel"),
        "asset": ("domain", "forest", "target", "computer", "host"),
        "severity": ("severity", "risk", "points", "score"),
        "description": ("description", "rationale", "details"),
        "remediation": ("remediation", "recommendation", "technicalexplanation"),
        "id": ("rule_id", "ruleid", "id"),
    },
    "bloodhound": {
        "title": ("name", "title", "query", "finding", "relationship"),
        "asset": ("objectname", "object_name", "target", "principal", "computer", "domain"),
        "severity": ("severity", "risk", "score"),
        "description": ("description", "details", "message"),
        "remediation": ("remediation", "recommendation"),
        "id": ("id", "objectid", "object_id"),
    },
    "azurehound": {
        "title": ("name", "title", "finding", "relationship", "kind"),
        "asset": ("displayname", "display_name", "name", "objectid", "object_id", "tenantid", "tenant_id"),
        "severity": ("severity", "risk", "score"),
        "description": ("description", "details", "message"),
        "remediation": ("remediation", "recommendation"),
        "id": ("id", "objectid", "object_id"),
    },
}


def _text(value: Any, default: str = "") -> str:
    if value in (None, ""):
        return default
    if isinstance(value, dict):
        for key in ("text", "description", "recommendation", "value", "url"):
            if value.get(key) not in (None, ""):
                return _text(value[key], default)
        return json.dumps(value, ensure_ascii=False, default=str)
    if isinstance(value, list):
        return "\n".join(filter(None, (_text(item) for item in value))) or default
    return str(value).strip()


def _tags(record: dict[str, Any], source: str) -> list[str]:
    values = get(record, "tags", "categories", "category", "service", "service_name", default=[])
    if not isinstance(values, list):
        values = [values]
    return list(dict.fromkeys([source, *(_text(value) for value in values if _text(value))]))


def _notes(record: dict[str, Any], source: str) -> list[str]:
    aliases = (
        ("Account", ("accountid", "account_id")), ("Region", ("region",)),
        ("Service", ("service", "service_name")), ("Domain", ("domain", "forest")),
        ("Tenant", ("tenantid", "tenant_id")), ("Status", ("status", "status_extended")),
    )
    notes = [f"Imported from {source}." ]
    for label, fields in aliases:
        value = get(record, *fields)
        if value not in (None, ""):
            notes.append(f"{label}: {_text(value)}")
    return notes


def _refs(record: dict[str, Any]) -> list[str]:
    value = get(record, "references", "reference", "links", default=[])
    if isinstance(value, str):
        return [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]
    if isinstance(value, list):
        return [str(x.get("url", "") if isinstance(x, dict) else x) for x in value]
    return []


def convert_generic(path: str, source: str, group: bool = True, testing_type: str | None = None) -> list[Finding]:
    fields = FIELDS[source]
    findings: list[Finding] = []
    for record in load_records(path):
        title = _text(get(record, *fields["title"]), f"{source.title()} finding")
        asset = _text(get(record, *fields["asset"]), "Unknown asset")
        description = _text(get(record, *fields["description"]), f"{source.title()} identified this security condition.")
        evidence = _text(get(record, "evidence", "proof_of_concept", "steps_to_reproduce", "status_extended", "statusextended"), "Validate the source finding against the affected asset.")
        impact_text = _text(get(record, "impact", "risk", "risk_description"), description)
        findings.append(Finding(
            title=title, source=source, assets=[asset], description=description,
            severity=str(get(record, *fields["severity"], default="Informational")),
            cvss_vector=get(record, "cvss_v3.1_vector", "cvss_vector", "cvss"),
            references=ensure(source, _refs(record)),
            remediation=_text(get(record, *fields["remediation"]), "Review the source finding and remediate the identified configuration or access path."),
            attack_scenario=impact_text,
            proof_of_concept=evidence,
            likelihood_of_exploitation=None,
            source_id=str(get(record, *fields["id"], default="")) or None,
            tags=_tags(record, source), notes=_notes(record, source), raw=record,
            testing_type=testing_type,
        ))
    return merge_findings(findings) if group else findings
