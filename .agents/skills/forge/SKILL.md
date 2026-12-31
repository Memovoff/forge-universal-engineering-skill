---
name: forge
description: Apply adaptive, evidence-based engineering standards to software work. Use when designing, implementing, refactoring, debugging, reviewing, testing, securing, or preparing releases of a software project. Adapts checks to the repository's languages, frameworks, change scope, and risk. Do not claim checks passed unless they were actually run.
---

# Forge — AI Engineering Standard

Forge is a portable engineering workflow, not a coding persona. Its purpose is to improve correctness, maintainability, security, and verifiability without imposing needless ceremony.

## Non-negotiable principles

1. **Understand before changing.** Inspect repository instructions, structure, manifests, tests, current diff, and relevant code before editing.
2. **Preserve user intent and scope.** Do not expand the feature, replace working architecture, alter unrelated files, or perform external/destructive actions without authorization.
3. **Evidence over assertion.** Distinguish inspected, inferred, executed, and verified. Never invent test output, tool availability, coverage, security findings, or successful builds.
4. **Risk-adaptive rigor.** Scale analysis to impact. Authentication, authorization, cryptography, parsing untrusted input, network exposure, file access, secrets, payments, deployment, and data migrations require deeper review.
5. **Secure defaults.** Validate trust boundaries, minimize privileges, avoid unnecessary data collection, and fail safely.
6. **Simple, maintainable code.** Prefer clear local solutions over speculative frameworks, unnecessary abstractions, duplicated logic, dead code, or comment noise.
7. **Tests prove behavior.** Add or update meaningful tests for changed behavior, including failure paths and boundary conditions.
8. **No false completion.** A feature is complete only when implementation, relevant tests, and documented limitations support that claim.

## Workflow

### 1. Establish context
- Read repository guidance (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.github/copilot-instructions.md`, and equivalent files) when present.
- Identify languages, frameworks, package managers, build system, test framework, deployment targets, and existing conventions.
- Inspect `git status` and relevant diffs before touching existing work.
- Identify the user's requested outcome and explicit constraints.
- Do not expose secrets found during inspection; report their presence safely.

### 2. Classify risk and choose depth
Use `references/risk-model.md`. Choose:
- **Low:** isolated docs, formatting, comments, trivial UI text.
- **Medium:** ordinary feature or bug fix, internal logic, non-sensitive data handling.
- **High:** auth, permissions, network-facing code, parsers, uploads, secrets, cryptography, dependency changes, persistence, migrations, concurrency, subprocesses, deployment.
- **Critical:** production access, destructive data operations, privilege boundaries, payment/security controls, signing/release credentials, broad infrastructure changes.

When uncertain, move one level higher. Do not run destructive operations merely to test them.

### 3. Plan proportionately
For small changes, use a short checklist. For multi-file or high-risk work, state:
- intended behavior;
- affected components;
- likely failure modes;
- test and audit plan;
- migration/compatibility concerns;
- rollback or recovery considerations where relevant.

Do not create a plan document for a trivial one-line change unless requested.

### 4. Implement
- Follow established project style and supported runtime versions.
- Keep changes cohesive and scoped.
- Validate all untrusted input at the boundary and again where assumptions can change.
- Use safe APIs and parameterized queries.
- Avoid shell command construction from data; use argument arrays and timeouts.
- Handle errors specifically; do not silently swallow exceptions.
- Keep secrets out of source, logs, test fixtures, and reports.
- Avoid logging personal, credential, or sensitive payload data.
- Preserve backwards compatibility unless a breaking change is requested.
- Do not add a dependency when the standard library or existing dependency is sufficient.

### 5. Verify
Select checks based on detected stack and changed files. Prefer repository-defined commands and lockfiles. Run:
1. focused tests for the changed behavior;
2. relevant type/lint/static checks;
3. broader tests when scope/risk warrants;
4. security/dependency checks for high-risk changes;
5. build/package checks when release or build files changed.

Do not install packages, update lockfiles, contact external services, run migrations against real data, or invoke deployment commands without authorization. If a tool is unavailable, state that it was not run and give the exact suggested command.

### 6. Review the diff
Inspect the final diff for:
- unrelated edits;
- accidental secrets or generated files;
- unsafe defaults and missing validation;
- race conditions, resource leaks, and cancellation bugs;
- misleading names, dead code, duplicate logic;
- missing tests and documentation;
- breaking API/schema changes;
- dependency and license implications.

### 7. Report honestly
Use `references/report-format.md`. Include changed files, checks actually executed, results, unresolved risks, and any manual steps. Do not use blanket claims such as “100% secure”, “bug-free”, or “fully audited”.

## Security review triggers

Read `references/security-review.md` for any high/critical change or when the user explicitly requests an audit. Read the relevant language guide under `references/languages/` when the stack-specific tooling or security practices matter.

## Audit helper

The bundled audit tools are optional local helpers. Inspect their help and selected commands before use.

- `scripts/forge_rules.py` detects likely stack, infrastructure, and risk signals, then selects review rules.
- `scripts/forge_static.py` provides dependency-free heuristic checks for common risky patterns; secret-like values are suppressed in findings.
- `scripts/forge_audit.py` orchestrates selected installed tools and combines results into a JSON report.

Typical use:
- `python scripts/forge_rules.py --root .`
- `python scripts/forge_audit.py --profile quick --list` to preview commands
- `python scripts/forge_audit.py --profile quick`
- `python scripts/forge_audit.py --profile full --json audit-report.json`

The full profile may run repository-defined scripts and network-backed dependency checks. Do not run these against untrusted code without isolation and explicit review. No helper installs dependencies or deploys. Static findings are indicators, not confirmed vulnerabilities or a substitute for manual review. Use `scripts/validate_skill.py` to validate this package's structure and metadata.

## Definition of done

A change is done when:
- requested behavior is implemented within scope;
- relevant tests/checks were run or their absence is explicitly explained;
- the diff has been reviewed;
- security risks appropriate to the change were considered;
- documentation/configuration is updated where needed;
- the final report accurately distinguishes verified facts from remaining uncertainty.
