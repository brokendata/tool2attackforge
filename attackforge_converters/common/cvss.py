from __future__ import annotations

import math
import re

DEFAULT_VECTORS = {
    "Informational": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N",
    "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "Medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "High": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
}
_REQUIRED = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}


def parse(vector: str) -> dict[str, str]:
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise ValueError("CVSS vector must start with CVSS:3.1/")
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            raise ValueError(f"invalid CVSS metric: {part}")
        key, value = part.split(":", 1)
        if key in metrics:
            raise ValueError(f"duplicate CVSS metric: {key}")
        metrics[key] = value
    if not _REQUIRED.issubset(metrics):
        raise ValueError("CVSS vector is missing base metrics")
    if metrics["S"] not in {"U", "C"}:
        raise ValueError("invalid CVSS scope")
    score(vector)  # validates values
    return metrics


def _roundup(value: float) -> float:
    return math.ceil((value - 1e-10) * 10) / 10


def score(vector: str) -> float:
    m = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1); m[k] = v
    try:
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        scope = m["S"]
        pr = ({"N": .85, "L": .62, "H": .27} if scope == "U" else {"N": .85, "L": .68, "H": .5})[m["PR"]]
        c, i, a = ({"N": 0, "L": .22, "H": .56}[m[x]] for x in ("C", "I", "A"))
    except (KeyError, TypeError) as exc:
        raise ValueError("invalid CVSS 3.1 base metric value") from exc
    isc = 1 - ((1-c)*(1-i)*(1-a))
    impact = 6.42*isc if scope == "U" else 7.52*(isc-.029)-3.25*((isc-.02)**15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22*av*ac*pr*ui
    return _roundup(min(impact+exploitability, 10) if scope == "U" else min(1.08*(impact+exploitability), 10))


def normalize_vector(vector: str | None, severity: str) -> str:
    if vector is not None and not isinstance(vector, str):
        raise ValueError("CVSS vector must be a string")
    candidate = (vector or "").strip()
    if candidate.startswith("CVSS:3.0/"):
        # CVSS 3.0 and 3.1 share the same base metrics and equations. AttackForge's
        # current import template names the field cvss_v3.1_vector.
        candidate = "CVSS:3.1/" + candidate.split("/", 1)[1]
    if candidate and not candidate.startswith("CVSS:") and re.match(r"^AV:", candidate):
        candidate = "CVSS:3.1/" + candidate
    if candidate:
        parse(candidate)
        return candidate
    return DEFAULT_VECTORS[severity]
