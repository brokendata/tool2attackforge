from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..common.attackforge_schema import Finding

Converter = Callable[[Any], list[Finding]]
ArgumentHook = Callable[[Any], None]


@dataclass(frozen=True)
class SourceModule:
    name: str
    description: str
    convert: Converter
    add_arguments: ArgumentHook | None = None


_MODULES: dict[str, SourceModule] = {}


def register(module: SourceModule, *aliases: str) -> None:
    """Register a source module and any accepted format aliases."""
    names = (module.name, *aliases)
    for name in names:
        key = name.strip().casefold().replace("-", "").replace("_", "")
        if not key:
            raise ValueError("source module name cannot be empty")
        if key in _MODULES and _MODULES[key] is not module:
            raise ValueError(f"source format already registered: {name}")
        _MODULES[key] = module


def get_module(name: str) -> SourceModule:
    key = name.strip().casefold().replace("-", "").replace("_", "")
    try:
        return _MODULES[key]
    except KeyError as exc:
        choices = ", ".join(available_formats())
        raise ValueError(f"unsupported format '{name}'; choose from: {choices}") from exc


def available_formats() -> list[str]:
    return sorted({module.name for module in _MODULES.values()})

