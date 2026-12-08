"""Registered source-format modules.

Each module exposes a SourceModule through the registry. Third-party modules can
be registered at runtime without changing the shared CLI or AttackForge schema.
"""

from .registry import SourceModule, available_formats, get_module, register

__all__ = ["SourceModule", "available_formats", "get_module", "register"]

