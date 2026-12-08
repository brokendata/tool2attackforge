from __future__ import annotations

from typing import Any

from ..common.cli import parser, run
from .generic import convert_generic


def main_for(source: str) -> int:
    p = parser(source, f"Convert {source.title()} findings to AttackForge JSON.")
    args = p.parse_args()
    if not args.input:
        p.error("input is required")
    def convert(namespace: Any):
        return convert_generic(namespace.input, source, not namespace.no_group)
    return run(args, convert)

