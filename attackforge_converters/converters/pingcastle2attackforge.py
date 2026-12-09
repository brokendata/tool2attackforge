from __future__ import annotations
from .native import pingcastle as convert

def main():
    import sys
    from ..tool2attackforge import main as shared_main
    return shared_main(['--format', 'pingcastle', *sys.argv[1:]])
