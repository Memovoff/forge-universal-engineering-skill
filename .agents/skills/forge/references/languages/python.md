# Python project checks

First inspect `pyproject.toml`, requirements files, lockfiles, tox/nox configuration, and CI. Prefer the project's chosen tools.

Possible checks when installed/configured:
- Syntax: Forge runs an in-process `compile()` check without writing bytecode into the project.
- Tests: `python -m pytest -q` (or unittest discovery when only unittest is indicated and pytest is unavailable). If tests exist and no runner is available, Forge records `UNAVAILABLE`.
- Lint: `ruff check .` when ruff is installed.
- Types: `mypy .` — Standard runs it only when mypy configuration is present; Full/Critical run it when installed; missing mypy appears as `UNAVAILABLE` in Full/Critical.
- Security: `bandit -q -r . -x .venv,venv,node_modules,dist,build,target,.git` in Full/Critical when installed; Semgrep only with a repository-local config file; gitleaks history scan in Critical if installed.
- Dependencies: `pip-audit` in Full/Critical (or Standard when dependency files changed), network permitted; a missing lockfile produces a caveat note.

Security review:
- Avoid `eval`/`exec` on untrusted input.
- Avoid `pickle`/`marshal` for untrusted data; use `yaml.safe_load`.
- Use `subprocess.run([...], shell=False, timeout=...)`; avoid `os.system`.
- Use parameterized SQL; avoid f-string/concatenated queries.
- Validate archive extraction paths (Zip Slip) and uploaded file names.
- Use `secrets` for security tokens, not `random`.
- Review temporary files, permissions, exception swallowing, and log redaction.
- Pin and audit dependencies according to project policy.

Do not run all commands blindly: honor configured source paths and project-specific scripts. Forge never installs packages or updates lockfiles.
