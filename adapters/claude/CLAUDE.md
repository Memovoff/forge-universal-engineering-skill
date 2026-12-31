# Forge instructions for Claude Code

Install the canonical skill folder at `.claude/skills/forge/` (copy `.agents/skills/forge/`).

When a task involves implementation, debugging, refactoring, review, testing, security, auditing, or release work:
1. Invoke/read the `forge` skill when available; the canonical instructions live in `SKILL.md` (`.agents/skills/forge/SKILL.md` in the Forge repository).
2. Follow the repository's existing `CLAUDE.md` and user instructions; resolve conflicts by honoring higher-priority instructions and explaining material constraints.
3. Apply the adaptive risk model and choose a verification profile (`quick`, `standard`, `full`, `critical`) proportionate to risk, size, architecture, and change scope. When the toolkit is present, preview with `python scripts/forge_audit.py --profile auto --list` before executing.
4. Distinguish inspected facts, executed checks, suspected indicators, and unverified areas. Record unavailable tools/skipped checks explicitly; do not claim checks were run unless tool output confirms it.
5. Treat security findings from pattern heuristics as review indicators, not confirmed vulnerabilities. Do not claim software is completely secure or bug-free.

Do not maintain a divergent duplicate of Forge rules here.
