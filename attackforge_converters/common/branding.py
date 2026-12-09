"""Terminal branding only; never part of conversion documents or MCP results."""
from __future__ import annotations

import os
import sys

from .. import __version__

MARK = r'''        \   /
         \ /
     _____V_____
      \  [=]  /
       \_____/
      /_______\
'''.rstrip()


def banner(*, color: bool = False) -> str:
    mark = f'\033[38;2;255;120;72m{MARK}\033[0m' if color else MARK
    name = 'tool2attackforge'
    if color:
        name = '\033[38;2;59;214;189mtool\033[38;2;255;120;72m2\033[38;2;59;214;189mattackforge\033[0m'
    return f'{mark}\n\n  {name}  v{__version__}\n'


def color_enabled(stream) -> bool:
    return stream.isatty() and 'NO_COLOR' not in os.environ and os.environ.get('TERM') != 'dumb'


def show_for_conversion(args) -> None:
    # Explicit structured mode stays quiet even when launched from a terminal.
    if getattr(args, 'json_result', False) or getattr(args, 'no_banner', False):
        return
    if sys.stdout.isatty() and sys.stderr.isatty():
        print(banner(color=color_enabled(sys.stderr)), file=sys.stderr)
