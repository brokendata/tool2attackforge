from __future__ import annotations

from typing import Any
import re

from .cvss import parse


def validate_finding(item: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(item, dict):
        return ["finding must be an object"]
    for field in ("title", "affected_asset", "priority", "description", "attack_scenario", "remediation_recommendation", "proof_of_concept"):
        if item.get(field) in (None, ""):
            errors.append(f"missing {field}")
    assets = item.get("affected_assets")
    if assets is not None and (not isinstance(assets, list) or not assets):
        errors.append("affected_assets must be a non-empty list when present")
    custom_fields = item.get("custom_fields", [])
    refs = next((field.get("value") for field in custom_fields if field.get("key") == "references"), None) if isinstance(custom_fields, list) else None
    if not isinstance(refs, str) or not (1 <= len([line for line in refs.splitlines() if line.strip()])):
        errors.append("references custom field must contain at least one entry")
    narratives = "\n".join(str(item.get(field, "")) for field in ("description", "attack_scenario", "remediation_recommendation"))
    if re.search(r"CVSS:3\.[01]/", narratives, re.I):
        errors.append("CVSS vector must only appear in cvss_v3.1_vector")
    if re.search(r"(?im)^\s*affected\s+scope\s*:", str(item.get("description", ""))):
        errors.append("scanner affected-scope metadata must not appear in description")
    try:
        if item.get("cvss_v3.1_vector"):
            parse(item["cvss_v3.1_vector"])
    except ValueError as exc:
        errors.append(str(exc))
    return errors


def validate_document(document: Any) -> None:
    items = document if isinstance(document, list) else document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(items, list):
        raise ValueError("output must be a list or contain a vulnerabilities list")
    failures = [f"finding {i}: {', '.join(errs)}" for i, item in enumerate(items) if (errs := validate_finding(item))]
    if failures:
        raise ValueError("; ".join(failures))
