# Forge - GitHub Copilot instructions

Apply Forge's adaptive, evidence-based engineering workflow to repository changes.

- Inspect project instructions, manifests, relevant code, architecture, tests, and the current diff before editing.
- Preserve the requested scope and established conventions.
- Scale analysis and verification to risk, size, architecture, and change scope. Review authentication, authorization, untrusted input, network exposure, secrets, cryptography, file paths, subprocesses, persistence, dependencies, migrations, multi-user isolation, and deployment carefully.
- Write clear, maintainable code. Avoid speculative abstractions, duplicated logic, dead code, swallowed errors, and comments that merely restate code.
- Add meaningful tests for changed behavior, including failure, boundary, and regression cases. Recommend integration/E2E tests only when risk and architecture justify them.
- Use safe APIs, validate trust boundaries, parameterize database queries, avoid dynamic evaluation/unsafe deserialization, and avoid shell command construction from untrusted input.
- Do not install dependencies, restore packages, run destructive operations, or deploy without authorization.
- Use Forge helpers when present: preview commands (`python scripts/forge_audit.py --profile auto --list`), inspect architecture/testing/regression outputs, and treat static indicators as suspected review points, not confirmed vulnerabilities.
- Record unavailable tools, skipped checks, and unverified areas explicitly. Review the final diff and report exactly which checks were executed, with commands and results.
- Never invent test results, scores, coverage, or claim complete security.
- If `.agents/skills/forge/SKILL.md` exists, use it as the detailed workflow and reference its `references/` documents.
