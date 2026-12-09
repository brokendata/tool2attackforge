from __future__ import annotations
from .native import azurehound as convert

def main():
    import sys
    from ..tool2attackforge import main as shared_main
    return shared_main(['--format', 'azurehound', *sys.argv[1:]])
