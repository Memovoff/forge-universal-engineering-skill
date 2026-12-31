# Python project checks

First inspect `pyproject.toml`, requirements files, lockfiles, tox/nox configuration, and CI. Prefer the project's chosen tools.

Possible checks when installed/configured:
- Tests: `python -m pytest`
- Lint: `ruff check .`
- Format check: `ruff format --check .`
- Types: `mypy .` or configured Pyright
- Security: `bandit -r <source-dirs>` and `pip-audit`

Security review:
- Avoid `eval`/`exec` on untrusted input.
- Avoid `pickle` for untrusted data.
- Use `subprocess.run([...], shell=False, timeout=...)`.
- Use parameterized SQL.
- Validate archive extraction paths and uploaded file names.
- Use `secrets` for security tokens, not `random`.
- Review temporary files, permissions, and exception/logging behavior.
- Pin and audit dependencies according to project policy.

Do not run all commands blindly: honor configured source paths and project-specific scripts.
