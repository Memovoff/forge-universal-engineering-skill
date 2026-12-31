# Forge

**Adaptive AI Engineering Standard** — a portable skill and audit toolkit for coding agents.

Forge helps AI coding agents work with more discipline: inspect first, adapt rigor to risk, write maintainable code, run meaningful checks, review security boundaries, and report only what evidence supports.

> Forge is a workflow and local check runner. It is not a security certification, static-analysis replacement, sandbox, or guarantee that software is safe.

## What is included

- Portable Agent Skill at `.agents/skills/forge/SKILL.md`
- Adapter instructions for Codex/Agent Skills, Claude Code, Cursor, GitHub Copilot, and Gemini
- Risk classification and security review references
- Language/tooling guides for Python, JavaScript/TypeScript, C#, Java, Go, Rust, and C/C++
- `forge_audit.py`: local audit orchestrator with JSON reporting
- `forge_rules.py`: project context detection, risk classification, and adaptive rule selection
- `forge_static.py`: dependency-free heuristic source/configuration checks with secret-value redaction
- `validate_skill.py`: package structure/frontmatter validator
- Audit and engineering report templates

## Design principles

1. Universal core, tool-specific adapters.
2. Adaptive depth, non-negotiable safety boundaries.
3. Evidence-based reporting.
4. Repository conventions before generic preferences.
5. No unnecessary abstractions or ceremonial process.
6. No destructive actions or dependency installation without permission.

## Install

### Codex / Agent Skills-compatible clients

Copy `.agents/skills/forge/` into a supported skills directory.

For a repository-local Codex skill, keep it under:
`.agents/skills/forge/SKILL.md`

### Claude Code

Copy the same skill directory to:
`.claude/skills/forge/`

The Agent Skills format is shared; Claude-specific adapter guidance is in `adapters/claude/CLAUDE.md`.

### Cursor

Copy `adapters/cursor/forge.mdc` to:
`.cursor/rules/forge.mdc`

Review the rule's `alwaysApply` setting before adopting it. A large always-on rule can consume context on every task.

### GitHub Copilot

Copy `adapters/copilot/copilot-instructions.md` to:
`.github/copilot-instructions.md`

### Gemini and other agents

Use `adapters/gemini/GEMINI.md` as project instructions, or adapt `adapters/generic/AGENTS.md` to the target tool's supported convention.

Adapter formats and loading behavior can change. Check the target tool's current documentation before relying on automatic discovery.

## Use the audit helper

Requires Python 3.10+ and uses only the standard library.

```bash
python scripts/forge_audit.py --help
python scripts/forge_audit.py --profile quick
python scripts/forge_audit.py --profile full --json forge-audit.json
python scripts/forge_rules.py --root .
```

Run it from the repository root. The Rules Engine identifies likely languages, frameworks, infrastructure, and risk signals, then selects review rules. The Audit Engine combines that context with available test/lint/dependency commands and a built-in heuristic scan for common risky patterns. The scanner suppresses detected secret values in its report.

The runner does not install missing tools. The full profile can take longer and may invoke repository test/lint/build commands or network-backed dependency checks; inspect the selected commands before running in an unfamiliar or untrusted repository. Use `--list` to preview commands and `--no-static` to skip the built-in source scan.

The helper executes commands with argument arrays (no shell), a timeout, and the repository root as working directory. Still, tests and build scripts are project code: run them only in an environment you trust. Use a disposable container for untrusted repositories.

## Validate this package

```bash
python scripts/validate_skill.py
```

## Configuration

See `config/forge.example.toml`. Configuration is advisory; the agent must still inspect the actual repository and user instructions.

## Limitations

- Tool detection is heuristic and intentionally conservative.
- A clean report means only that the selected commands completed successfully.
- Built-in static findings are heuristic indicators, can produce false positives, and can miss vulnerabilities.
- Dynamic analysis, threat modeling, manual code review, supply-chain provenance, and deployment security require additional work.
- No single scanner detects every vulnerability.
- Forge cannot enforce behavior if the agent ignores its instructions or lacks access to the required tools.

## Contributing

See `CONTRIBUTING.md`. Keep the core concise, put conditional detail in references, and add tests for executable behavior.

## License

MIT. See `LICENSE`.
