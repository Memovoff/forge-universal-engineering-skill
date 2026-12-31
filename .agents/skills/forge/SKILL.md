---
name: forge
description: Apply adaptive, evidence-based engineering standards to software work. Use when designing, implementing, refactoring, debugging, reviewing, testing, securing, auditing, or preparing releases of a software project. Adapts verification depth to risk, size, architecture, and change scope. Do not claim checks passed unless they were actually run.
metadata:
  version: "0.3.1"
---

# Forge — AI Engineering Standard

Forge is a portable engineering workflow, not a coding persona. Its purpose is to improve correctness, maintainability, security, and verifiability without imposing needless ceremony.

## Non-negotiable principles

1. **Understand before changing.** Inspect repository instructions, structure, manifests, tests, architecture, current diff, and relevant code before editing.
2. **Preserve user intent and scope.** Do not expand the feature, replace working architecture, alter unrelated files, or perform external/destructive actions without authorization.
3. **Evidence over assertion.** Distinguish inspected, inferred, executed, and verified. Never invent test output, tool availability, coverage, security findings, or successful builds.
4. **Adaptive rigor.** Scale analysis and verification to impact, size, architecture, change scope, and data sensitivity. Small scripts do not need enterprise audits; security-critical work does not get a superficial pass.
5. **Secure defaults.** Validate trust boundaries, minimize privileges, avoid unnecessary data collection, and fail safely.
6. **Simple, maintainable code.** Prefer clear local solutions over speculative frameworks, unnecessary abstractions, duplicated logic, dead code, or comment noise.
7. **Tests prove behavior.** Add or update meaningful tests for changed behavior, including failure paths, boundary conditions, and regression risks.
8. **No false confidence.** A feature is complete only when implementation, relevant tests, and documented limitations support that claim. State unverified areas and residual risk explicitly.

## Workflow

### 1. Establish context
- Read repository guidance (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.github/copilot-instructions.md`, and equivalent files) when present.
- Identify languages, frameworks, package managers, build system, entrypoints, test framework, deployment targets, and existing conventions.
- Inspect `git status`, relevant diffs, and recent history when available.
- Map likely components, dependencies, and trust boundaries before changing a non-trivial area. Do not confuse directory structure with architecture; confirm with imports, entrypoints, and code inspection.
- Identify the user's requested outcome and explicit constraints.
- Never expose secrets found during inspection; report their presence safely.

### 2. Classify risk and choose a verification profile
Use `references/risk-model.md`. Classify the work as **Low**, **Medium**, **High**, or **Critical**, then choose a profile:
- **Quick** — small, low/medium-risk change with local impact.
- **Standard** — ordinary repository or non-trivial change; default for small/medium projects.
- **Full** — high-risk work, large/multi-component projects, dependency/infrastructure changes, or broad refactors.
- **Critical** — production access, payments, auth/security controls, destructive data operations, signing/release credentials, or broad infrastructure changes.

When using the toolkit, `forge_audit.py --profile auto` proposes a profile with reasons; review and override only with explicit justification. Escalate when uncertain. Do not run destructive operations merely to test them.

### 3. Plan proportionately
For small changes, use a short checklist. For multi-file or high-risk work, state:
- intended behavior;
- affected components and dependencies (from the architecture map when available);
- likely failure modes and regression risks;
- which tests are affected/required (unit, integration, E2E only where justified);
- test and audit plan (profile + checks actually available);
- migration/compatibility concerns and rollback/recovery where relevant.

Do not create a plan document for a trivial one-line change unless requested.

### 4. Implement
- Follow established project style and supported runtime versions.
- Keep changes cohesive and scoped; avoid unrelated cleanup.
- Validate untrusted input at boundaries and again where assumptions can change.
- Use safe APIs and parameterized queries; avoid dynamic evaluation and unsafe deserialization.
- Avoid shell construction from data; use argument arrays, fixed executables, and timeouts.
- Handle errors specifically; do not silently swallow exceptions; release resources deterministically.
- Keep secrets out of source, logs, test fixtures, CI output, and reports.
- Avoid logging personal, credential, or sensitive payload data.
- Preserve backward compatibility unless a breaking change is requested.
- Do not add a dependency when the standard library or existing dependency is sufficient.

### 5. Verify with evidence
Prefer repository-defined commands and lockfiles. Use `forge_audit.py --list` to preview selected commands before running. Run:
1. focused tests for changed behavior, including failure/boundary paths;
2. relevant type, lint, and syntax checks;
3. broader/regression tests when scope or risk warrants;
4. security/dependency checks for high-risk changes (use installed scanners; do not write custom unreliable scanners);
5. build/package checks when release or build files changed;
6. architecture/testing/quality/regression analyses when they inform the decision, not as theater.

Do not install packages, update lockfiles, contact external services, run migrations against real data, or invoke deployment commands without authorization. If a tool is unavailable, record it as **not run** with the exact suggested command; never silently drop it or imply it passed. Prefer recorded evidence (command, exit code, duration, tool version, redacted output excerpt) over memory.

### 6. Review the diff and regression scope
Inspect the final diff for:
- unrelated edits and accidental commits;
- accidental secrets, credentials, or generated files;
- unsafe defaults and missing validation/authorization;
- race conditions, resource leaks, cancellation/timeout bugs;
- misleading names, dead code, duplicate logic, oversized units;
- missing tests and documentation;
- breaking API/schema/migration changes;
- dependency and license implications.

When Git history is available, use changed files plus dependents/affected tests to decide what must be re-run. Tests can pass while unaffected areas hide regressions; state what was and was not re-run.

### 7. Report honestly
Use `references/report-format.md` and `references/evidence-and-reporting.md`. Include:
- outcome and changed files/behavior;
- exact commands actually executed and their results;
- checks not run and why (missing tool, no network, skipped profile depth, no tests);
- findings with severity, confidence, and evidence locations;
- unverified areas and residual risks;
- recommended follow-up.

Never use blanket claims such as “100% secure”, “bug-free”, “fully audited”, or invented quality percentages. Static indicators are not confirmed vulnerabilities.

## Security review triggers

Read `references/security-review.md` for any high/critical work or when the user asks for an audit. Key areas: trust boundaries, input validation and injection, authentication/authorization, secret management, insecure configuration, dependency/supply chain, file operations/access control, dangerous external calls, multi-user/tenant isolation, and error/data leakage. Separate **confirmed vulnerabilities**, **suspected indicators**, and **recommendations**.

Read the relevant language guide under `references/languages/` when stack-specific tooling or security practices matter.

## Architecture, testing, and quality intelligence

- `references/architecture-review.md` — using dependency graphs, cycles, hotspots, failure points, layering signals, and regression mapping; never claim full architectural understanding from directory structure or unresolved graphs.
- `references/testing-and-quality.md` — interpreting test presence, weak/negative-path gaps, coverage artifacts, complexity, duplication, and exception-handling indicators without demanding enterprise test pyramids for small projects.
- `references/evidence-and-reporting.md` — evidence model, profile differences, exit codes, report sections, and honest limitation reporting.
- `references/adaptive-profiles.md` — full policy matrix, quality thresholds, network rules, and auto-selection logic for Quick/Standard/Full/Critical profiles.
- `references/rules-engine.md` and `references/static-audit.md` — technical details of context detection, rules, and static indicators when deeper interpretation is needed.

## Audit toolkit

This skill folder is self-contained: `scripts/`, `templates/`, `config/forge.example.toml`, and the references listed above are bundled next to `SKILL.md`. Source-of-truth copies live in the Forge repository root (`scripts/`, `templates/`, `config/`, `references/`) and are synchronized into the skill folder; run `python scripts/sync_skill_bundle.py` from the repository root after editing them. If you invoke commands from the installed skill directory (or use a path to that directory), pass the target project with `--root <project>`.

The bundled tools are optional local helpers. Inspect their help and selected commands before use.

- `scripts/forge_rules.py` — detects likely stack, infrastructure, size, and risk signals; returns structured review rules.
- `scripts/forge_profiles.py` — defines quick/standard/full/critical policies and auto recommendation.
- `scripts/forge_static.py` — dependency-free heuristic checks for risky patterns; secret values suppressed.
- `scripts/forge_architecture.py` — import graph, entrypoints, cycles, hotspots, failure points, boundary signals; `--mermaid` export.
- `scripts/forge_testing.py` — test inventory, weak tests, untested critical modules, negative-path gaps, coverage.xml.
- `scripts/forge_quality.py` — size/complexity/exception/duplication indicators.
- `scripts/forge_regression.py` — read-only Git change scope, dependents, affected tests, churn, verification recommendations.
- `scripts/forge_security_intel.py` — trust-boundary map and security review coverage status.
- `scripts/forge_evidence.py` — structured evidence with tool versions, redaction, unavailable/skipped states.
- `scripts/forge_audit.py` — orchestrator producing console output, JSON evidence, and optional Markdown audit report.
- `scripts/validate_skill.py` — validates the repository package or a self-contained installed skill bundle (structure, references, version sync, metadata, and script syntax).
- `scripts/sync_skill_bundle.py` — synchronizes repository sources into the self-contained skill bundle (repository mode only).
- `templates/audit-report.md`, `templates/engineering-report.md` — report templates.
- `config/forge.example.toml` — advisory configuration template (CLI flags are authoritative).

Typical use:
- `python scripts/forge_rules.py --root .`
- `python scripts/forge_audit.py --root . --profile auto --list` — preview only
- `python scripts/forge_audit.py --root . --profile auto --json forge-audit.json --report forge-audit.md`
- `python scripts/forge_audit.py --root . --profile full --no-network` — skip network-backed checks explicitly
- `python scripts/forge_architecture.py --root . --depth full --mermaid`

Safety: `full`/`critical` may run repository-defined scripts and network-backed dependency/security checks. Use `--list`, `--no-network`, and isolated environments for untrusted code. No helper installs dependencies, deploys, or edits source. Static findings are indicators, not confirmed vulnerabilities or a substitute for manual review. Run `python scripts/validate_skill.py` from the repository root, or from the installed skill folder, to validate the package.

## Definition of done

A change is done when:
- requested behavior is implemented within scope;
- relevant tests/checks were run (or their absence is explicitly explained with exact commands);
- the diff and impact on dependents were reviewed;
- security risks appropriate to the change were considered;
- documentation/configuration is updated where needed;
- the final report accurately distinguishes verified facts from assumptions, unverified areas, and residual risks.
