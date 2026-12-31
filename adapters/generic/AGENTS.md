# Forge — generic coding-agent instructions

For implementation, debugging, refactoring, review, testing, security, and release tasks, apply `.agents/skills/forge/SKILL.md`.

Minimum workflow:
1. Inspect repository instructions, structure, manifests, tests, and current diff.
2. Preserve scope and existing conventions.
3. Classify risk and scale analysis accordingly.
4. Implement the smallest cohesive solution.
5. Add or update meaningful tests.
6. Run relevant available checks without installing dependencies or performing unauthorized external/destructive actions.
7. Review the final diff.
8. Report changed files, checks actually run, outcomes, and remaining risks.

Never invent verification results or claim complete security.
