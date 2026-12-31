# Forge — GitHub Copilot instructions

Apply Forge's adaptive engineering workflow to repository changes.

- Inspect project instructions, manifests, relevant code, tests, and the current diff before editing.
- Preserve the requested scope and established conventions.
- Scale analysis and verification to risk. Review authentication, authorization, untrusted input, network exposure, secrets, cryptography, file paths, subprocesses, persistence, dependencies, concurrency, and deployment carefully.
- Write clear, maintainable code. Avoid speculative abstractions, duplicated logic, dead code, and comments that merely restate code.
- Add meaningful tests for changed behavior, including failure and boundary cases.
- Use safe APIs, validate trust boundaries, parameterize database queries, and avoid shell command construction from untrusted input.
- Do not install dependencies, run destructive operations, or deploy without authorization.
- Review the final diff and report exactly which checks were executed.
- Never invent test results or claim complete security.
- If `.agents/skills/forge/SKILL.md` exists, use it as the detailed workflow.
