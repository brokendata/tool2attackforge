from __future__ import annotations

import argparse
import sys

from .common.cli import parser as common_parser, run
from .modules.builtin import register_builtins
from .modules.registry import available_formats, get_module


def _format_from_argv(argv: list[str]) -> str | None:
    for index, value in enumerate(argv):
        if value in ("-f", "--format") and index + 1 < len(argv):
            return argv[index + 1]
        if value.startswith("--format="):
            return value.split("=", 1)[1]
    return None


def build_parser(format_name: str | None = None) -> argparse.ArgumentParser:
    register_builtins()
    choices = available_formats()
    p = common_parser("modular", "Convert supported security-tool output to AttackForge JSON.")
    p.add_argument("-f", "--format", choices=choices, required=not bool(format_name), default=format_name, help="Source input format")
    p.add_argument("--list-formats", action="store_true", help="List installed source modules and exit")
    if format_name:
        module = get_module(format_name)
        if module.add_arguments:
            module.add_arguments(p)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    register_builtins()
    if "--list-formats" in argv:
        for name in available_formats():
            module = get_module(name)
            print(f"{name:12} {module.description}")
        return 0
    format_name = _format_from_argv(argv)
    p = build_parser(format_name)
    args = p.parse_args(argv)
    module = get_module(args.format)
    if not args.input and not getattr(args, "db_path", None) and not args.validate_only:
        p.error("input is required (SpiderFoot may use --db-path instead)")
    args.source = module.name
    return run(args, module.convert)


if __name__ == "__main__":
    raise SystemExit(main())

