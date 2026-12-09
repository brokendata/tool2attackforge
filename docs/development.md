# Developing tool2attackforge

## ✅ Development and validation

```sh
python3.15 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
python -m unittest discover -s tests -v
python scripts/check_repository.py
python scripts/record_walkthroughs.py
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` instead.
The suite covers native report parsing and the shared framework. CI checks Python 3.15, package builds and installed
entry points. See the [validation checklist](deployment-validation.md).
Terminal demos are reproducible; see [sample and demo maintenance](../examples/README.md).
Live SpiderFoot and AttackForge tenant compatibility still need validation.


Keep `pyproject.toml`, the package version, installed commands, and README badges consistent. Retain Python 3.15 as declared by this project. Use the existing shared converter service for CLI, Python, and MCP adapters. Do not add banners to machine-readable results.
