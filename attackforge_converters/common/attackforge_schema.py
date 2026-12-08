from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .assets import attackforge_assets, unique_assets
from .cvss import normalize_vector
from .references import ensure
from .severity import impact, likelihood, normalize


@dataclass
class Finding:
    title: str
    source: str
    assets: list[str]
    description: str
    severity: str = "Informational"
    cvss_vector: str | None = None
    references: list[str] = field(default_factory=list)
    remediation: str = "Review the finding, validate exposure, and apply appropriate security controls."
    attack_scenario: str = "An attacker may use the identified condition to expand access or gather information about the environment."
    proof_of_concept: str = "Validate the source finding and confirm the condition on each affected asset."
    likelihood_of_exploitation: int | None = None
    tags: list[str] = field(default_factory=list)
    source_id: str | None = None
    notes: list[str] = field(default_factory=list)
    raw: dict[str, Any] | None = None
    testing_type: str | None = None
    infer_cvss: bool = True
    asset_components: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def to_dict(self, project_id: str | None = None, grouped_assets: bool = True) -> dict[str, Any]:
        sev = normalize(self.severity)
        vector = normalize_vector(self.cvss_vector, sev) if self.cvss_vector or self.infer_cvss else ""
        assets = unique_assets(self.assets)
        notes = list(self.notes)
        if not self.cvss_vector and self.infer_cvss:
            notes.append(f"CVSS vector inferred from normalized {sev} source priority; analyst review recommended.")
        result: dict[str, Any] = {
            "title": self.title.strip() or "Untitled finding",
            # AttackForge's JSON template requires a single affected_asset field.
            # A newline-delimited value preserves every grouped asset without
            # duplicating the vulnerability.
            "affected_asset": "\n".join(assets),
            "priority": sev,
            "severity": impact(self.severity),
            "likelihood_of_exploitation": self.likelihood_of_exploitation or likelihood(sev),
            "description": self.description.strip(),
            "attack_scenario": self.attack_scenario.strip(),
            "remediation_recommendation": self.remediation.strip(),
            "proof_of_concept": self.proof_of_concept.strip(),
            "cvss_v3.1_vector": vector,
            "tags": list(dict.fromkeys([self.source, *self.tags])),
            "notes": notes,
            "zero_day": False,
            "import_source": self.source,
        }
        references = ensure(self.source, self.references)
        result["custom_fields"] = [
            {"key": "references", "value": "\n".join(references)}
        ]
        if grouped_assets:
            # Additive extension for downstream reporting and round trips. The
            # official importer still receives its required affected_asset.
            result["affected_assets"] = []
            for asset in assets:
                item: dict[str, Any] = {"assetName": asset}
                if self.testing_type:
                    item["custom_fields"] = [{"key": "finding_types", "value": [self.testing_type]}]
                components = self.asset_components.get(asset, [])
                if components:
                    item["components"] = components
                result["affected_assets"].append(item)
        if project_id:
            result["projectId"] = project_id
        if self.source_id:
            result["import_source_id"] = self.source_id
        return result


def build_document(findings: list[Finding], project_id: str | None = None, output_format: str = "list", grouped_assets: bool = False) -> Any:
    vulnerabilities = [f.to_dict(project_id, grouped_assets) for f in findings]
    if output_format == "list":
        return vulnerabilities
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "source": "attackforge-converters", "vulnerabilities": vulnerabilities}
