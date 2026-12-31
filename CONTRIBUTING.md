# Contributing to Forge

Thanks for helping improve Forge.

## Principles

- Keep rules actionable, testable, and tool-agnostic in the core.
- Put platform/tool-specific loading instructions in adapters.
- Prefer concise entrypoint instructions and progressive disclosure into `references/`.
- Never claim a scanner guarantees security; distinguish indicators, confirmed findings, manual review, and unverified areas.
- Do not add automatic dependency installation, restores, deployment, migrations, or destructive actions.
- Do not weaken existing checks or hide failures to get a green result.

## Development

Requirements: Python 3.10+ and `pytest` (test-only). Runtime helpers must use only the Python standard library.

```bash
python scripts/sync_skill_bundle.py --check
python scripts/validate_skill.py
python .agents/skills/forge/scripts/validate_skill.py
python -m compileall -q scripts tests
python -m pytest
```

The installed skill folder `.agents/skills/forge/` is a self-contained bundle. Edit the source files in repository `scripts/`, `templates/`, `config/forge.example.toml`, `LICENSE`, or synced references (`adaptive-profiles.md`, `rules-engine.md`, `static-audit.md`), then run `python scripts/sync_skill_bundle.py`. Do not edit bundled copies directly; validation fails when they drift from their sources.

## Change checklist

- Add or update tests when changing scripts or heuristics.
- Keep docs/references accurate: do not document planned features as if implemented.
- Update `CHANGELOG.md` for user-visible changes.
- Synchronize version strings in `pyproject.toml`, `scripts/forge_core.py`, `CHANGELOG.md`, `README.md`, `config/forge.example.toml`, and `SKILL.md` `metadata.version`.
- Keep the bundled skill copy synchronized with `python scripts/sync_skill_bundle.py`.
- Keep `adapters/copilot/copilot-instructions.md` identical to `.github/copilot-instructions.md`.
- Preserve Python 3.10 compatibility and cross-platform behavior where practical.
- Preserve safety properties: bounded reads, no symlink following, `shell=False`, no installs, secret redaction, sanitized reports.
- Document tool availability requirements and known limitations when adding stack support.

## Adding a language or adapter

A language adapter should document: scope of responsibility, supported technologies, required tools, project-detection rules, available checks, limitations, and behavior when required tools are missing. Unsupported technologies must not produce a misleading "passed" result; they should be reported as unavailable/unsupported with a non-zero `not_verified` outcome when no verification ran.
