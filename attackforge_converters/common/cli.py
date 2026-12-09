from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Callable

from .attackforge_schema import Finding
from .validation import validate_document


class BannerAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        from .branding import banner, color_enabled
        print(banner(color=color_enabled(sys.stdout)))
        parser.exit()


def parser(source: str, description: str, sqlite: bool = False) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--banner", nargs=0, action=BannerAction, help="Show the forge mark and version, then exit")
    p.add_argument("--no-banner", action="store_true", help="Hide the interactive terminal banner")
    p.add_argument("input", nargs="?", help="Native source report (see the format walkthrough)")
    p.add_argument("-o", "--output", "--af-output-json", required=True, help="AttackForge JSON output")
    p.add_argument("--project-id", "--af-project-id")
    p.add_argument("--output-format", choices=("wrapped", "list"), default="list")
    p.add_argument("--include-structured-assets", action="store_true", help="Add the non-template affected_assets extension")
    p.add_argument("--testing-type", help="Exact AttackForge finding_types option value (for example web_application)")
    p.add_argument("--no-grouped-assets", "--no-legacy-assets", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--no-group", action="store_true", help="Keep one finding per source record")
    p.add_argument("--validate-only", action="store_true", help="Validate existing AttackForge JSON in input")
    p.add_argument("--json-result", action="store_true", help="Print a structured conversion result")
    p.add_argument("-v", "--verbose", action="count", default=0)
    if sqlite:
        p.add_argument("--db-path", help="SpiderFoot SQLite database")
        p.add_argument("--scan-id", help="SpiderFoot scan ID, or 'latest'")
    p.set_defaults(source=source)
    return p


def run(args: argparse.Namespace, convert: Callable[[argparse.Namespace], list[Finding]]) -> int:
    from .branding import show_for_conversion
    show_for_conversion(args)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")
    if args.validate_only:
        if not args.input:
            raise ValueError("input is required with --validate-only")
        with Path(args.input).open(encoding="utf-8") as handle:
            validate_document(json.load(handle))
        logging.info("Validation passed: %s", args.input)
        return 0
    from ..service import evaluate
    import os
    import tempfile
    from ..service import ConversionResult
    output = Path(args.output)
    if any(value and Path(value).expanduser().resolve() == output.expanduser().resolve() for value in (args.input, getattr(args, 'db_path', None))):
        result = ConversionResult('error', args.source, errors=[{'code': 'output_conflict', 'message': 'Output must not overwrite the source file or database'}])
    else:
        result = evaluate(args, convert)
    if result.status == 'error':
        if args.json_result:
            print(json.dumps(result.to_dict()))
        else:
            logging.error("%s", result.errors[0]['message'])
        return 1
    temporary = None
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=output.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(result.document, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.replace(temporary, output)
    except OSError as exc:
        result = ConversionResult('error', args.source, errors=[{'code': 'output_failed', 'message': str(exc)}])
        if args.json_result:
            print(json.dumps(result.to_dict()))
        else:
            logging.error("Output failed: %s", exc)
        return 1
    finally:
        if temporary and temporary.exists():
            temporary.unlink()
    if args.json_result:
        print(json.dumps(result.to_dict()))
    else:
        logging.info("Wrote %d findings affecting %d assets to %s (%s)", result.findings_count, result.assets_count, output, result.status)
        for warning in result.warnings:
            logging.warning("%s", warning)
    return 0
