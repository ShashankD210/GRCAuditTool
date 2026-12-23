# Development environment

The application runtime remains Python standard-library-only. Development tooling is isolated in `requirements-dev.txt` and is not installed by the runtime or binary build scripts.

## Local setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m py_compile src/grc_audit.py
python -m unittest discover -s tests -v
ruff check src tests
bandit -r src -ll -c .bandit
coverage run --source=src -m unittest discover -s tests -v
coverage report -m
```

On Windows PowerShell, activate the environment with `.venv\\Scripts\\Activate.ps1`.

## CI policy

Dependabot checks the pinned development-tool dependencies weekly; review updates and run the full CI matrix before merging.

The cross-platform test matrix continues to run the unit tests on Ubuntu, Windows, and macOS with Python 3.10 and 3.13. The Ubuntu/Python 3.13 job additionally runs Ruff, Bandit, and coverage reporting. Coverage is initially informational: do not set an arbitrary threshold until the team reviews the measured baseline and adds representative platform fixtures.

Ruff currently enables syntax/import correctness and core pycodestyle/pyflakes checks (`E4`, `E7`, `E9`, `F`). Formatting and stricter typing are intentionally not enforced until existing code has been migrated and reviewed. Bandit scans application source at medium severity and above. The only current exclusion is B608, a false positive on the static HTML report template; remove it if SQL/query construction is ever introduced.

## Runtime dependency boundary

Do not add development packages to the runtime build. If a runtime dependency is ever introduced, document why the standard library is insufficient, pin it in a runtime dependency manifest, and add dependency/license/security review to the release checklist.
