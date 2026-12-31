# Forge repository instructions

This repository defines the Forge engineering standard and its local audit toolkit.

- Keep `.agents/skills/forge/SKILL.md` as the canonical skill entrypoint (under 500 lines; move conditional detail to references).
- Adapter files must point to the canonical workflow and stay consistent; `adapters/copilot/copilot-instructions.md` must match `.github/copilot-instructions.md`.
- Scripts must be non-destructive by default, must not install dependencies, and must not use shell execution (`shell=False`, argument arrays).
- Report only what evidence supports: static findings are review indicators, never confirmed vulnerabilities; missing tools are recorded as unavailable, not silently skipped.
- Never describe the audit helper as a complete security scanner.
- Keep version synchronized in `pyproject.toml`, `scripts/forge_core.py`, `CHANGELOG.md`, `README.md`, `config/forge.example.toml`, and `SKILL.md` (`metadata.version`).
- `.agents/skills/forge/` is a self-contained skill bundle. Repository `scripts/`, `templates/`, `config/forge.example.toml`, `LICENSE`, and the synced references (`adaptive-profiles.md`, `rules-engine.md`, `static-audit.md`) are the source of truth; after editing them run `python scripts/sync_skill_bundle.py`. Never edit bundled copies directly.
- Run before submitting changes:
  - `python scripts/sync_skill_bundle.py --check`
  - `python scripts/validate_skill.py`
  - `python .agents/skills/forge/scripts/validate_skill.py`
  - `python -m compileall -q scripts tests`
  - `python -m pytest`
- Update `CHANGELOG.md`, tests, and relevant references for user-visible changes.
- Do not add dependencies to the runtime toolkit; Python standard library only (pytest is a test-only dependency installed in CI).

## Forge audit workflow

Before a non-trivial code change, inspect the repository and classify risk. When the Forge helpers are available:

1. Preview `python scripts/forge_audit.py --profile auto --list` and inspect selected commands.
2. Inspect context with `python scripts/forge_rules.py --root .`.
3. Run the recommended profile only after reviewing commands; use `--no-network` when network access is not permitted.
4. Treat static findings as indicators and review evidence gaps (`UNAVAILABLE`, `SKIPPED`, unverified areas) explicitly.
5. Never claim a security audit is complete based only on built-in heuristics.

## Safety boundaries for contributors

- Do not add automatic installs, restores, deploys, migrations, or source mutations.
- Do not suppress security findings or skip tests to obtain a green result.
- Keep file traversal bounded and symlink-safe; redact secret-like values from output and reports.
- Maintain Python 3.10+ compatibility and cross-platform behavior where practical.
