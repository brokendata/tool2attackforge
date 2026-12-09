from __future__ import annotations

from typing import Any

from ..converters import native
from ..converters.bloodbash2attackforge import convert as convert_bloodbash
from ..converters.spiderfoot2attackforge import convert as convert_spiderfoot, add_arguments as spiderfoot_arguments
from ..converters.burp2attackforge import convert as convert_burp
from .registry import SourceModule, available_formats, register


def _spiderfoot_arguments(parser: Any) -> None:
    spiderfoot_arguments(parser)


def _burp_arguments(parser: Any) -> None:
    parser.add_argument("--evidence-dir", help="Write one sanitized evidence card per Burp issue")
    parser.add_argument("--evidence-format", choices=("html", "png"), default="html", help="Evidence card format (default: html; PNG requires Chrome/Chromium)")
    parser.add_argument("--evidence-timeout", type=float, default=30.0, help="Maximum seconds per PNG render before continuing with HTML (default: 30)")


def _bloodbash_arguments(parser):
    parser.add_argument('--assessment-target', help='Optional assessed domain/tenant/scope label; BloodBash exports do not provide structured affected-object IDs')


def register_builtins() -> None:
    if "spiderfoot" in available_formats():
        return
    register(SourceModule("spiderfoot", "SpiderFoot correlation JSON, CSV, or SQLite", convert_spiderfoot, _spiderfoot_arguments), "sf")
    register(SourceModule("burp", "Burp Suite XML issue export", convert_burp, _burp_arguments), "burpsuite", "burp-suite")
    register(SourceModule("bloodbash", "BloodBash native findings JSON, CSV or SARIF", convert_bloodbash, _bloodbash_arguments))
    register(SourceModule("prowler", "Prowler native OCSF/ASFF JSON or CSV", native.prowler))
    register(SourceModule("pingcastle", "PingCastle native healthcheck XML", native.pingcastle), "ping-castle")
    register(SourceModule("bloodhound", "SharpHound native JSON or ZIP (schema 5/6)", native.bloodhound), "blood-hound")
    register(SourceModule("azurehound", "AzureHound native JSON or JSONL (schema 5)", native.azurehound), "azure-hound")
