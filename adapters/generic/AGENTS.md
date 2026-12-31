# Forge - generic coding-agent instructions

For implementation, debugging, refactoring, review, testing, security, auditing, and release tasks, apply `.agents/skills/forge/SKILL.md`.

Minimum workflow:
1. Inspect repository instructions, structure, manifests, architecture signals, tests, and current diff.
2. Preserve scope and existing conventions.
3. Classify risk and scale verification depth (quick / standard / full / critical).
4. Implement the smallest cohesive solution.
5. Add or update meaningful tests, including failure paths where relevant.
6. Preview and run relevant available checks without installing dependencies or performing unauthorized external/destructive actions. Use recorded evidence (commands, exit codes, tool versions, outputs).
7. Review the final diff and impact on dependents/affected tests.
8. Report changed files, checks actually run, outcomes, unavailable/skipped checks, unverified areas, and remaining risks.

Never invent verification results, assign fabricated scores, or claim complete security.
