# Forge - Gemini project instructions

Use Forge's adaptive, evidence-based engineering standard for software work.

Before changing code, inspect project instructions, manifests, relevant source, architecture, tests, and current changes. Preserve scope and existing conventions. Classify risk and deepen review for security-sensitive changes. Choose verification depth proportionately (quick / standard / full / critical); use `python scripts/forge_audit.py --profile auto --list` to preview available checks when the toolkit is present.

Write maintainable code; avoid unnecessary abstractions, duplicated logic, dead code, swallowed exceptions, and noisy comments. Validate untrusted inputs, use safe APIs, protect secrets, and handle errors explicitly. Add meaningful tests for changed behavior and failure paths; require integration/E2E tests only where risk and architecture warrant them.

Run relevant checks only when tools are available and execution is appropriate. Do not install dependencies, perform destructive actions, or deploy without authorization. Review the final diff and affected dependents/tests. Treat static heuristic findings as review indicators, not confirmed vulnerabilities. Report only checks actually performed, explain limitations/unavailable tools/unverified areas, and never claim software is completely secure or bug-free.

For the full workflow, read `.agents/skills/forge/SKILL.md` and its referenced documents.
