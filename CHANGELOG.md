# Changelog

## 0.3.1 - Self-contained skill bundle and metadata fixes
### Fixed
- The installed skill folder is now self-contained: `scripts/`, `templates/`, `config/forge.example.toml`, `LICENSE`, and synced technical references (`adaptive-profiles.md`, `rules-engine.md`, `static-audit.md`) are bundled into `.agents/skills/forge/`, so documented commands work directly from an installation.
- Fixed the broken skill reference to `references/adaptive-profiles.md` in `risk-model.md` (the file is now present in the installed skill).
- Added explicit `metadata.version` to `SKILL.md` frontmatter and documented the installed-skill vs repository layout.
- `validate_skill.py` now supports both repository and installed-skill modes and checks frontmatter metadata version, documented path references, config version consistency, and bundle synchronization.
### Added
- `scripts/sync_skill_bundle.py` with `--check` to keep the self-contained skill bundle synchronized with repository sources.
- CI validates the repository package, bundle synchronization, and the bundled skill copy.
- Tests for bundle synchronization, installed-skill validation, metadata version sync, and bundled toolkit execution.
### Changed
- README, CONTRIBUTING, AGENTS, `SKILL.md`, and CI document the self-contained install and bundle-sync workflow.

## 0.3.0 - Adaptive engineering system, evidence engine, and intelligence modules

### Added
- Adaptive profile engine (`forge_profiles.py`): `quick`, `standard`, `full`, and `critical` profiles with genuinely different check selection, analysis depth, quality thresholds, scanner coverage, dependency-audit policy, and network policy; `auto` profile recommendation with explicit reasons.
- Architecture Intelligence (`forge_architecture.py`): bounded multi-language import graph (Python, JS/TS, Go, Rust, Java, C#, C/C++), entrypoint detection, cycle detection (SCC), fan-in/fan-out hotspots, articulation-point failure candidates, unreferenced module candidates, low-confidence layering signals, parse warnings, and Mermaid export.
- Testing Intelligence (`forge_testing.py`): test framework/file/case detection, weak-test indicators, untested critical-keyword modules, negative-path gaps, risk-gated recommendations for integration/E2E tests, and optional Cobertura `coverage.xml` parsing.
- Code Quality Intelligence (`forge_quality.py`): approximate complexity, large functions/classes/files, many parameters, broad/swallowed exceptions, mutable defaults, empty catch blocks, and normalized-line duplication with depth-dependent thresholds.
- Regression Control (`forge_regression.py`): read-only Git change inspection, category/sensitivity classification, post-`--base` comparison, untracked/deleted handling, working-tree note, recent churn, dependency-graph dependents, affected tests, integration impacts, and verification recommendations.
- Security Intelligence (`forge_security_intel.py`): trust-boundary indicators, coverage map across 11 security areas, clear separation of automated indicators vs manual review vs unverified, dependency-audit status, and scanner records.
- Evidence Engine (`forge_evidence.py`): structured records for commands, internal analyses, unavailable tools, skipped checks, tool versions, timestamps, durations, exit codes, redacted and explicitly truncated output.
- Audit reporting (`forge_report.py`): sanitized Markdown report with 11 sections, evidence tables, unverified areas, residual risks, and recommendations; JSON report adds new sections while keeping 0.2.0 top-level keys.
- Built-in Python syntax check without writing bytecode into the target project.
- New package validator checks: all modules/references/tests present, version synchronization across `pyproject.toml`, `forge_core.py`, `CHANGELOG.md`, `README.md`, adapter parity, MIT license, Python syntax compilation, and TOML config parsing.
- Expanded test suite (65+ tests) covering core safety utilities, redaction, profiles, architecture across seven language families, testing/quality heuristics, Git regression analysis, security review mapping, report sanitization, validator failure modes, and end-to-end fixture audits.
- New references: `architecture-review.md`, `adaptive-profiles.md`, `evidence-and-reports.md`, and skill references `testing-and-quality.md`, `evidence-and-reporting.md`.

### Changed
- `forge_audit.py` now supports `--profile auto|quick|standard|full|critical`, `--report`, `--base`, `--no-network`, and `--no-static`; records UNAVAILABLE/SKIPPED evidence instead of silently omitting missing tools; returns exit code `2` when code exists but no verification check could execute.
- `forge_rules.py` adds size/test/external-integration/personal-data/unsupported-stack context, additional risk signals and structured rule metadata with rationales.
- `forge_static.py` adds confidence/category metadata, high-signal quick subset, token-prefix rules (AWS, GitHub, Stripe/OpenAI, Slack, Google, Bearer), pickle/os.system/SQL/JWT/filesystem indicators, `forge:ignore-next-line`, `.env`/Dockerfile coverage, scan statistics, and symlink avoidance.
- `checks` JSON entries retain legacy fields and add evidence IDs, categories, tool versions, redaction/truncation flags, and skip reasons.
- Language adapters and README/SKILL/references updated to describe actual capabilities, profile behavior, evidence semantics, and limitations.
- CI matrix now includes Python 3.13 and read-only workflow permissions.

### Fixed
- Node package-manager commands now resolve the full executable path (fixes Windows `npm.cmd`/`.cmd` resolution).
- Rule/static modules are importable both as scripts and as `scripts.*` modules.
- `forge_rules.py` no longer treats test fixtures or its own rule definitions as production behavior signals.
- `forge_static.py` now actually scans `.env` files and Dockerfiles (previous suffix filter could not match them).
- Tool absence is no longer represented as an empty plan with exit code `0`; missing tests/runners/scanners are recorded as evidence gaps.

### Security / safety
- Added secret redaction of captured command output and audit reports.
- Bounded traversal skips symlinks and oversized files; report writes are atomic and do not follow destination symlinks.
- Report sanitization strips ANSI/control characters, escapes Markdown table cells, and uses dynamic code fences.
- Commands remain argument-array based with `shell=False`, no installs, no restores, no deployment, no source modification.

### Known limitations
- Directory/import heuristics are approximations; no data-flow analysis, dynamic security testing, or runtime call graph.
- Quality analysis is deep only for Python; other languages get file-size and empty-catch heuristics.
- Dependency audits require installed ecosystem tools and network access; C/C++ build/test is not auto-run.
- Coverage is parsed only from an existing Cobertura `coverage.xml`; Forge does not run coverage itself.

## 0.2.0 - Adaptive rules and static audit foundation
- Added Rules Engine for project context detection, risk signals, and adaptive rule selection.
- Added dependency-free heuristic source checks for credential-like strings, private-key markers, unsafe execution patterns, risky web configuration, TLS verification, and debug flags.
- Integrated selected rules and static findings into the machine-readable audit report.
- Added tests for risk selection and secret-value redaction.
- Clarified that heuristic findings are review indicators, not confirmed vulnerabilities.

## 0.1.0 - Initial scaffold
- Added portable Forge Agent Skill.
- Added adapters for Codex/Agent Skills, Claude Code, Cursor, GitHub Copilot, and Gemini.
- Added adaptive risk and security review references.
- Added language-specific check guidance.
- Added non-installing audit command runner and package validator.
- Added report templates and example configuration.
