# Forge

**Adaptive, evidence-based engineering standard and audit toolkit for AI coding agents.**

Current version: **0.3.1**

Forge helps AI coding agents work with discipline: inspect before changing, scale verification depth to risk, analyse architecture and testing gaps, keep security review honest, record verifiable evidence, and report only what the evidence supports.

> Forge is a workflow standard plus bounded local inspection helpers. It is **not** a security certification, a replacement for manual review, a sandbox, or a guarantee that software is safe.

## What is included

- **Self-contained Agent Skill package** at `.agents/skills/forge/`: `SKILL.md`, 18 references (topical guides + 7 language guides), bundled `scripts/`, `templates/`, `config/forge.example.toml`, and `LICENSE`. Copying that folder installs both the instructions and the optional audit toolkit.
- Adapter guidance for Codex/Agent Skills, Claude Code, Cursor, GitHub Copilot, and Gemini (repository-level `adapters/` and `.github/`)
- Adaptive risk and engineering references under `.agents/skills/forge/references/` and repository technical references under `references/`
- Dependency-free Python toolkit (source of truth in repository `scripts/`, synchronized into the skill bundle; Python 3.10+, standard library only):
  - `forge_rules.py` — project context detection, risk signals, structured adaptive rule selection
  - `forge_profiles.py` — `quick`, `standard`, `full`, `critical` profiles and `auto` recommendation
  - `forge_static.py` — heuristic security indicator scan with secret-value suppression
  - `forge_architecture.py` — multi-language import graph, entrypoints, cycles, hotspots, failure points, layering signals, Mermaid export
  - `forge_testing.py` — test inventory, weak-test indicators, untested critical modules, negative-path gaps, coverage.xml parsing
  - `forge_quality.py` — heuristic complexity, unit size, exception handling, mutable defaults, duplication
  - `forge_regression.py` — read-only Git change analysis, dependents, affected tests, churn, verification recommendations
  - `forge_security_intel.py` — trust-boundary map and security review coverage status (indicators vs manual review vs unverified)
  - `forge_evidence.py` — structured evidence records for commands, tool versions, redacted output, unavailable/skipped checks
  - `forge_report.py` — sanitized Markdown audit report
  - `forge_audit.py` — adaptive orchestrator tying the engines together
  - `validate_skill.py` — validates the repository package or a self-contained installed skill bundle (structure, references, version sync, metadata, syntax)
  - `sync_skill_bundle.py` — synchronizes repository sources into `.agents/skills/forge/` (docs, scripts, templates, config, license)
- Report templates: `templates/audit-report.md`, `templates/engineering-report.md` (also bundled inside the skill folder)
- Advisory configuration template: `config/forge.example.toml` (also bundled inside the skill folder)

The repository is the source of truth. After editing scripts, templates, config, or synced technical references, run `python scripts/sync_skill_bundle.py`; `validate_skill.py` fails if the bundled skill copy is out of sync.

## Install / use as an agent skill

### Codex / Agent Skills-compatible clients

Copy the whole self-contained `.agents/skills/forge/` folder into a supported skills directory. For a repository-local skill keep it at:

```text
.agents/skills/forge/SKILL.md
```

The folder includes `scripts/`, `templates/`, `config/forge.example.toml`, `references/`, and `LICENSE`, so the audit toolkit works from the installed skill without a separate repository checkout. The skill's `SKILL.md` frontmatter records `metadata.version`.

### Claude Code

Copy `.agents/skills/forge/` to `.claude/skills/forge/`. Adapter guidance is in `adapters/claude/CLAUDE.md`.

### Cursor

Copy `adapters/cursor/forge.mdc` to `.cursor/rules/forge.mdc`. The rule ships with `alwaysApply: false`; review that before enabling it.

### GitHub Copilot

Copy `adapters/copilot/copilot-instructions.md` to `.github/copilot-instructions.md`.

### Gemini and other agents

Use `adapters/gemini/GEMINI.md`, or adapt `adapters/generic/AGENTS.md` to your tool's instruction convention. Adapter formats and loading behavior can change; check the target tool's current documentation.

## Quick start for the audit toolkit

Requires Python 3.10+. No third-party Python packages are needed.

```bash
# Validate the Forge package itself
python scripts/validate_skill.py

# Inspect project context, risk, and selected review rules
python scripts/forge_rules.py --root .

# Preview what a profile would run (nothing is executed)
python scripts/forge_audit.py --root . --profile auto --list

# Run an audit and write evidence JSON + Markdown report
python scripts/forge_audit.py --root . --profile auto \
  --json forge-audit.json --report forge-audit.md
```

The commands above assume the repository root as the current directory. When using an installed skill copy elsewhere, run its bundled script and pass the target project explicitly, for example:

```bash
python <skills-dir>/forge/scripts/forge_audit.py --root <project> --profile auto --list
python <skills-dir>/forge/scripts/forge_audit.py --root <project> --profile auto \
  --json forge-audit.json --report forge-audit.md
python <skills-dir>/forge/scripts/validate_skill.py   # validates the installed skill bundle
```

Useful flags:

| Flag | Effect |
|---|---|
| `--profile auto\|quick\|standard\|full\|critical` | Select verification depth (default `auto`) |
| `--base <rev>` | Compare changes against a Git revision for regression analysis |
| `--no-network` | Skip checks that require network access |
| `--no-static` | Disable the built-in static indicator scan |
| `--timeout <seconds>` | Per-command timeout (default 300) |
| `--json <path>` | Write the machine-readable evidence report atomically |
| `--report <path>` | Write the sanitized Markdown audit report atomically |
| `--list` | Preview selected checks and analyses without executing them |

Standalone helpers are also runnable: `forge_rules.py`, `forge_static.py`, `forge_architecture.py` (with `--mermaid`), `forge_testing.py`, `forge_quality.py`, `forge_regression.py`, `forge_security_intel.py`.

## Adaptive profiles (0.3.x)

Profiles differ in check selection, analysis depth, thresholds, and network use — not just in name.

| | Quick | Standard | Full | Critical |
|---|---|---|---|---|
| Intended use | small, low/medium-risk change | ordinary repositories and non-trivial changes | high-risk or large work | security-critical / production / broad infra work |
| Syntax check (Python) | yes | yes | yes | yes |
| Tests / lint | detected tests + available linters | same | same; declared Node test script also runs without detected test files | same |
| Typecheck | off | configured only (mypy config, package script, tsconfig) | all available typecheckers | all available typecheckers |
| Security scanners | off | off | Bandit/Semgrep (local config only) when installed | + gitleaks history scan when installed |
| Dependency audit | off | only when dependency files changed | always (network permitted) | always (network permitted) |
| Network | never | only dependency audit on dependency change | allowed | allowed |
| Static indicators | high-signal rule subset | full rule set | full rule set | full rule set |
| Architecture | light (graph/cycles/entrypoints) | full (+ hotspots, failure points, orphans, layering) | full | full |
| Testing intelligence | summary only | standard | full | full |
| Quality analysis | off | basic thresholds, no duplication | full thresholds + duplication | strict thresholds + duplication |
| Regression/git history | summary | full | full | full |

`auto` recommends a profile from project risk, size, language mix, deployment infrastructure, and current change scope (when Git is available). The chosen profile and every escalation reason are printed and recorded in the report. The agent may override the recommendation with explicit justification.

Missing expected tools are not silently ignored: in `full`/`critical` they appear as `UNAVAILABLE` evidence records; other profiles record optional tool absence in notes and the unverified-areas list.

## What the report contains

`--report` renders a Markdown audit report with these sections:

1. Overall assessment (no fabricated scores or percentages)
2. Architecture inspected
3. Scope, method, and environment (profile policy, rules, tool versions)
4. Findings and review indicators (failed checks, static indicators, regression impact, testing gaps, quality indicators)
5. Evidence and executed checks (IDs, commands, status, exit code, duration, tool version, redacted output)
6. Testing results
7. Security review results (trust boundaries, area status map, manual review remaining)
8. Unverified areas and limitations
9. Residual risks
10. Recommendations
11. Limitations and disclaimer

Evidence statuses distinguish `PASS`, `FAIL`, `TIMEOUT`, `ERROR`, `UNAVAILABLE`, `SKIPPED`, `COMPLETED`, `PARTIAL`. Static findings are **heuristic indicators**, never labelled as confirmed vulnerabilities. The JSON report keeps backward-compatible top-level keys from 0.2.0 (`tool`, `profile`, `root`, `rules_engine`, `static_findings`, `checks`, `notes`, `limitations`) and adds the new engine sections.

### Exit codes

- `0` — executed verification checks passed (possibly with documented gaps) or nothing needed verification; `--list` also returns `0`
- `1` — at least one executed check failed, timed out, or errored (including the Python syntax check)
- `2` — source/manifest exists but no verification check could be executed (for example unsupported ecosystem or no available tooling)

Exit code `0` never means the project is secure or defect-free; read the unverified areas and residual risks.

## Supported stacks and adapters

Forge's language adapters are heuristic project detectors plus tool selection rules; they do not bundle language toolchains.

| Stack | Detected via | Checks planned when tools exist | When tools are missing |
|---|---|---|---|
| Python | `pyproject.toml`, `requirements*.txt`, `setup.py`, `setup.cfg`, `Pipfile` | in-process syntax check, pytest/unittest, ruff, mypy (profile/config dependent), bandit, pip-audit | tests → `UNAVAILABLE`; optional linters → note or `UNAVAILABLE`; syntax still runs |
| JavaScript/TypeScript | `package.json`, `tsconfig.json` | package-manager test/lint/typecheck scripts, local/global tsc, npm/pnpm/yarn/bun audit | `UNAVAILABLE` records; no installs or restore |
| C# / .NET | `*.csproj`, `*.sln` | `dotnet build --no-restore`, `dotnet test --no-restore`, vulnerable package check | `UNAVAILABLE` |
| Java | Maven (`pom.xml`, `mvnw`, `mvnw.cmd`), Gradle (`build.gradle*`, `gradlew*`) | quick compile step; standard+ `verify`/`check` | `UNAVAILABLE` |
| Go | `go.mod` | `go test ./...`, `go vet`, `govulncheck` | `UNAVAILABLE` |
| Rust | `Cargo.toml` | `cargo test --workspace`, clippy/fmt check, `cargo audit` | `UNAVAILABLE` |
| C / C++ | `CMakeLists.txt`, `Makefile`, `meson.build` | **not auto-run**; skipped record explains project-specific build review needed | skipped |
| PHP / Ruby | `composer.json`, `Gemfile` | detected only as unsupported stacks | report explains no checks; exit `2` if no verification ran |

Runtime/package-manager specifics, tool versions, and limitations are recorded in the report and in the language references.

## Security model and safety of Forge itself

Forge is designed to be non-destructive by default:

- Commands run with argument arrays and `shell=False`, a timeout, `stdin=DEVNULL`, and the project root as cwd.
- Forge never installs dependencies, runs restores, deploys, runs migrations, or modifies source files.
- The only files Forge writes are the report paths explicitly requested via `--json` / `--report` (written atomically; a destination symlink is replaced rather than followed).
- Static/analysis walks are bounded by file count and size, refuse symlinks, skip dependency/build directories, and read files as text only.
- Secret-like values are redacted from captured command output and never included in static finding messages. Detected values in reports are replaced with `[REDACTED...]`.
- Report content is sanitized (ANSI/control characters removed), table cells escaped, and command output wrapped in dynamic-length code fences.
- **Important:** repository test/build/lint scripts are executable project code. They can do anything the current user can do. Run Forge only on repositories you trust or inside a disposable environment. `--list` previews every command before execution.
- The Python syntax check compiles source in-process and does not write bytecode into the project. Normal Python bytecode caching may still create `__pycache__` inside the Forge scripts directory; set `PYTHONDONTWRITEBYTECODE=1` if undesired.
- Reports may contain paths, tool output, and project metadata. Output is redacted for common secret forms and truncated, but review reports before sharing them.

## Configuration

`config/forge.example.toml` is an advisory template for agents and CI wrappers. **The current CLI scripts do not load TOML configuration automatically**; pass the documented CLI flags. The example documents recommended defaults and policy fields so wrappers can map them consistently.

## Testing and validation

```bash
python scripts/validate_skill.py
python scripts/sync_skill_bundle.py --check
python .agents/skills/forge/scripts/validate_skill.py
python -m compileall -q scripts tests
python -m pytest
```

The test suite covers core safety utilities, redaction, rules/profiles, static rules, architecture parsing across Python/JS/TS/Go/Rust/Java/C#/C++, testing/quality heuristics, regression analysis in temporary Git repositories, security review mapping, report sanitization, validator failure modes, skill-bundle synchronization and installed-skill validation, and end-to-end audits of fixtures with known issues (including unavailable tools and secret redaction).

## Known limitations

- Static indicators are pattern-based and may produce false positives or miss vulnerabilities; there is no data-flow/taint analysis or dynamic testing.
- Architecture graphs are static import approximations; dynamic imports, framework routing, workspace aliases, and runtime wiring are not resolved.
- Testing/quality/regression heuristics are bounded and approximate; they do not prove correctness or measure real coverage unless a `coverage.xml` artifact already exists.
- Non-Python quality analysis is limited to file length and empty catch blocks.
- The dependency audit covers the environment/manifest each tool resolves; it is not an SBOM or complete supply-chain review.
- C/C++ builds/tests are intentionally not auto-run.
- Forge cannot enforce behavior if an agent ignores the skill instructions or lacks access to the required tools.
- Unsupported ecosystems are detected but not audited.

## Repository layout

```text
.agents/skills/forge/       Self-contained skill bundle: SKILL.md, references,
                            bundled scripts/, templates/, config/, LICENSE
adapters/                   Tool-specific instruction adapters
config/                     Advisory configuration example (source of truth)
references/                 Technical documentation for the toolkit
scripts/                    Executable, dependency-free Python helpers (source of truth)
templates/                  Audit and engineering report templates (source of truth)
tests/                      pytest suite
```

Edits to `scripts/`, `templates/`, `config/forge.example.toml`, `LICENSE`, or the synced technical references (`adaptive-profiles.md`, `rules-engine.md`, `static-audit.md`) must be followed by `python scripts/sync_skill_bundle.py`; the validator checks for drift.

## Contributing and changelog

See `CONTRIBUTING.md`. Changes are recorded in `CHANGELOG.md`.

## License

MIT. See `LICENSE`.
