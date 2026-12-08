# GitHub review deployment validation

Repository: https://github.com/brokendata/tool2attackforge

Release: `v1.3.0`. Version: `1.3.0`. The maintainer approved GitHub release publication on 2026-12-08.

## Locally verified

- All 45 converter/interface tests pass with Draft 2020-12 JSON Schema validation on Python 3.15.
- Package version and project metadata agree; both workflow skill definitions validate.
- Source distribution and wheel build using the setuptools backend.
- Wheel installs into an isolated environment without runtime dependencies.
- Installed tool2attackforge and spiderfoot2attackforge entry points run outside the checkout.
- Installed sample conversion returns one grouped finding with two assets.
- Source archive includes docs, schemas, skills, finding libraries, tests and reusable scripts.

## GitHub checks

The review CI runs the tests on Linux and macOS with current stable Python 3.15,
checks package/skill metadata, and builds and smoke-tests the installed wheel.
Use the draft PR checks for the actual run status; local verification is not a
substitute for those results.

The workflow only has contents:read permissions. There are no release jobs,
tag triggers, package uploads, deployment secrets or publication credentials.
The approved release is merged into the default branch. No PyPI publication is performed.

## Deployment validation and remaining limitations

1. Review README installation and conversion examples, supported format boundaries and CVSS behavior.
2. Check GitHub CI results and test the cloned review branch on the intended deployment.
3. Test native correlation against the real SpiderFoot interpreter, database, configuration and rules, including zero findings and forced reruns.
4. Confirm output import against the actual AttackForge template and review affected assets, evidence and references.
5. Choose a distribution license before describing this as an open-source release.
6. GitHub merge, tag and release are approved. Package-registry publication remains a separate action.
