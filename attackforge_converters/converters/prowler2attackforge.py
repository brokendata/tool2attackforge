from __future__ import annotations
from .native import prowler as convert

def main():
    import sys
    from ..tool2attackforge import main as shared_main
    return shared_main(['--format', 'prowler', *sys.argv[1:]])
