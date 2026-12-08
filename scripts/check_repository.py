"""Check packaged skill names and package-version consistency without dependencies."""
import ast
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
project_version = re.search(r'^version = "([^"]+)"', (root / 'pyproject.toml').read_text(), re.M).group(1)
module = ast.parse((root / 'attackforge_converters/__init__.py').read_text())
versions = [ast.literal_eval(node.value) for node in module.body if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == '__version__' for target in node.targets)]
assert versions == [project_version], 'Package version differs from project metadata'
for name in ('spiderfoot2attackforge', 'tool2attackforge'):
    path = root / 'skills' / name / 'SKILL.md'
    content = path.read_text()
    assert content.startswith('---\n'), f'{name}: missing frontmatter'
    frontmatter = content.split('---', 2)[1]
    assert f'name: {name}\n' in frontmatter, f'{name}: wrong name'
    assert re.search(r'^description: .+', frontmatter, re.M), f'{name}: missing description'
print('Package version and both workflow skill definitions checked.')
