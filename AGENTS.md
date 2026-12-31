# Forge repository instructions

This repository defines the Forge engineering standard itself.

- Keep `.agents/skills/forge/SKILL.md` as the canonical skill entrypoint.
- Keep the entrypoint focused; place detailed guidance in `references/`.
- Adapter files must point to the canonical workflow and avoid contradictory rules.
- Scripts must be non-destructive by default, must not install dependencies, and must not use shell execution.
- Never describe the audit helper as a complete security scanner.
- Run `python scripts/validate_skill.py` and relevant Python checks before submitting changes.
- Update CHANGELOG.md for user-visible changes.

## Forge audit workflow

Before a non-trivial code change, inspect the repository and classify risk. When the Forge helpers are available, preview `python scripts/forge_audit.py --profile quick --list`, inspect the adaptive profile with `python scripts/forge_rules.py`, and run relevant checks only after reviewing their commands. Treat heuristic static findings as review indicators, not confirmed vulnerabilities. Never claim a security audit is complete based only on the built-in scanner.
