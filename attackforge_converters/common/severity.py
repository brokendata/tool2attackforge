from __future__ import annotations

from typing import Any

LEVELS = ("Informational", "Low", "Medium", "High", "Critical")
SCORES = {"Informational": 0.0, "Low": 3.1, "Medium": 5.3, "High": 8.1, "Critical": 9.8}
LIKELIHOOD = {"Informational": 1, "Low": 3, "Medium": 5, "High": 8, "Critical": 10}
IMPACT = {"Informational": 1, "Low": 3, "Medium": 5, "High": 8, "Critical": 10}


def normalize(value: Any, default: str = "Informational") -> str:
    if value is None or str(value).strip() == "":
        return default
    text = str(value).strip().lower()
    aliases = {"info": "Informational", "informational": "Informational", "moderate": "Medium", "warning": "Medium", "severe": "High"}
    if text in aliases:
        return aliases[text]
    for level in LEVELS:
        if level.lower() in text:
            return level
    try:
        score = float(text)
    except ValueError:
        return default
    if score > 10:
        score /= 10
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score > 0:
        return "Low"
    return "Informational"


def likelihood(value: Any) -> int:
    return LIKELIHOOD[normalize(value)]


def impact(value: Any) -> int:
    """Return AttackForge's independent 1-10 severity/impact rating."""
    if value is not None:
        try:
            number = float(str(value).strip())
            if 1 <= number <= 10:
                return max(1, min(10, round(number)))
            if 10 < number <= 100:
                return max(1, min(10, round(number / 10)))
        except ValueError:
            pass
    return IMPACT[normalize(value)]
