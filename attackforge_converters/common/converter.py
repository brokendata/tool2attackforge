from __future__ import annotations

from collections import OrderedDict
from typing import Any, Callable, Iterable

from .attackforge_schema import Finding


def group_records(records: Iterable[dict[str, Any]], key: Callable[[dict[str, Any]], str]) -> list[list[dict[str, Any]]]:
    groups: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for record in records:
        groups.setdefault(str(key(record)).strip().casefold(), []).append(record)
    return list(groups.values())


def merge_findings(findings: Iterable[Finding]) -> list[Finding]:
    groups: OrderedDict[tuple[str, str], Finding] = OrderedDict()
    for finding in findings:
        key = (finding.source.casefold(), finding.title.casefold())
        if key not in groups:
            groups[key] = finding
        else:
            existing = groups[key]
            if finding.proof_of_concept != existing.proof_of_concept:
                existing.proof_of_concept += "\n\n" + finding.proof_of_concept
            if finding.source_id and finding.source_id != existing.source_id:
                existing.notes.append(f"Additional source ID: {finding.source_id}")
            existing.assets.extend(a for a in finding.assets if a not in existing.assets)
            existing.references.extend(r for r in finding.references if r not in existing.references)
            existing.tags.extend(t for t in finding.tags if t not in existing.tags)
            existing.notes.extend(n for n in finding.notes if n not in existing.notes)
            for asset, components in finding.asset_components.items():
                target = existing.asset_components.setdefault(asset, [])
                target.extend(component for component in components if component not in target)
    return list(groups.values())
