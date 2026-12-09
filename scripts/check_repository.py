"""Check packaged skill names and package-version consistency without dependencies."""
import ast
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
project_version = re.search(r'^version = "([^"]+)"', (root / 'pyproject.toml').read_text(), re.M).group(1)
module = ast.parse((root / 'attackforge_converters/__init__.py').read_text())
versions = [ast.literal_eval(node.value) for node in module.body if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == '__version__' for target in node.targets)]
assert versions == [project_version], 'Package version differs from project metadata'
import sys
sys.path.insert(0, str(root))
from attackforge_converters.modules.builtin import register_builtins
from attackforge_converters.modules.registry import available_formats
register_builtins()
expected_skills = {'tool2attackforge', *(source + '2attackforge' for source in available_formats())}
actual_skills = {p.parent.name for p in (root / 'skills').glob('*/SKILL.md')}
assert actual_skills == expected_skills, f'Skill coverage mismatch: {actual_skills ^ expected_skills}'
for name in sorted(expected_skills):
    path = root / 'skills' / name / 'SKILL.md'
    content = path.read_text()
    assert content.startswith('---\n'), f'{name}: missing frontmatter'
    frontmatter = content.split('---', 2)[1]
    assert f'name: {name}\n' in frontmatter, f'{name}: wrong name'
    assert re.search(r'^description: .+', frontmatter, re.M), f'{name}: missing description'
print(f'Package version and all {len(expected_skills)} workflow skill definitions checked.')
