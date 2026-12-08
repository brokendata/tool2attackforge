from __future__ import annotations

from typing import Any, Iterable


def normalize_asset(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("asset") or value.get("name") or value.get("value")
    return str(value or "").strip()


def unique_assets(values: Iterable[Any], fallback: str = "Unknown asset") -> list[str]:
    seen: set[str] = set(); result: list[str] = []
    for raw in values:
        value = normalize_asset(raw)
        key = value.casefold()
        if value and key not in seen:
            seen.add(key); result.append(value)
    return result or [fallback]


def attackforge_assets(values: Iterable[Any]) -> list[dict[str, str]]:
    return [{"asset": value} for value in unique_assets(values)]

