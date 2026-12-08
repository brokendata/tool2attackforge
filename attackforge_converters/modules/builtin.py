from __future__ import annotations

from typing import Any

from ..converters.generic import convert_generic
from ..converters.spiderfoot2attackforge import convert as convert_spiderfoot, add_arguments as spiderfoot_arguments
from ..converters.burp2attackforge import convert as convert_burp
from .registry import SourceModule, available_formats, register


def _generic(source: str):
    def convert(args: Any):
        return convert_generic(args.input, source, not args.no_group, args.testing_type)
    return convert


def _spiderfoot_arguments(parser: Any) -> None:
    spiderfoot_arguments(parser)


def _burp_arguments(parser: Any) -> None:
    parser.add_argument("--evidence-dir", help="Write one sanitized evidence card per Burp issue")
    parser.add_argument("--evidence-format", choices=("html", "png"), default="html", help="Evidence card format (default: html; PNG requires Chrome/Chromium)")
    parser.add_argument("--evidence-timeout", type=float, default=30.0, help="Maximum seconds per PNG render before continuing with HTML (default: 30)")


def register_builtins() -> None:
    if "spiderfoot" in available_formats():
        return
    register(SourceModule("spiderfoot", "SpiderFoot correlation JSON, CSV, or SQLite", convert_spiderfoot, _spiderfoot_arguments), "sf")
    register(SourceModule("burp", "Burp Suite XML issue export", convert_burp, _burp_arguments), "burpsuite", "burp-suite")
    register(SourceModule("prowler", "Prowler JSON or CSV findings", _generic("prowler")))
    register(SourceModule("pingcastle", "PingCastle JSON or CSV findings", _generic("pingcastle")), "ping-castle")
    register(SourceModule("bloodhound", "BloodHound JSON or CSV findings", _generic("bloodhound")), "blood-hound")
    register(SourceModule("azurehound", "AzureHound JSON or CSV findings", _generic("azurehound")), "azure-hound")
