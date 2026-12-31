# Adaptive Engineering Profiles

Forge 0.3.0 defines four profiles whose check selection, analysis depth, thresholds, and network use genuinely differ. Profiles never report skipped work as passed.

## Policy matrix

| Dimension | Quick | Standard | Full | Critical |
|---|---|---|---|---|
| Purpose | small, low/medium risk | ordinary repo / non-trivial change | high-risk or large work | security-critical / production / broad infra |
| Python syntax check | yes | yes | yes | yes |
| Lint | available (ruff/project script) | available | available | available |
| Typecheck | off | configured only | all available | all available |
| Tests | detected tests; Node test script only if test files detected | same | same; Node declared test script runs even without detected test files | same |
| Security scanners | off | off | Bandit + repo-local Semgrep config if installed | + gitleaks history scan if installed |
| Dependency audit | off | only when dependency files changed | always (network permitted) | always (network permitted) |
| Network policy | never | on-change (dependency audit only when dependency files changed) | allowed | allowed |
| Static scan | `quick` high-signal subset | `full` | `full` | `full` |
| Architecture analysis | `light` | `full` | `full` | `full` |
| Testing intelligence | `summary` | `standard` | `full` | `full` |
| Quality analysis | off | `basic` | `full` | `strict` |
| Security intelligence | `basic` | `standard` | `full` | `deep` |
| Regression/git history | summary (no churn) | full (+ churn) | full (+ churn) | full (+ churn) |
| Missing optional tools recorded as UNAVAILABLE evidence | no (notes only) | no (notes only) | yes | yes |

Quality thresholds per depth:

| Threshold | basic | full | strict |
|---|---|---|---|
| function lines | 80 | 60 | 45 |
| approximate complexity | 15 | 12 | 10 |
| max parameters | 7 | 6 | 5 |
| class lines | 500 | 400 | 300 |
| class methods | 20 | 15 | 12 |
| file lines | 800 | 600 | 500 |
| duplication analysis | off | on (6-line window) | on (5-line window) |

`--no-network` overrides the network policy for every profile and turns selected network-backed checks into explicit `SKIPPED` evidence. `--no-static` disables the built-in static scan and records an explicit skipped analysis plus unverified note.

## `auto` profile recommendation

`resolve_profile("auto", context, change_scope)` starts at `quick` and escalates:

- to `critical`: project heuristic risk is `critical`, or changed files trigger critical regression risk;
- to `full`: project risk is `high`, size is `large`, polyglot (multiple languages), deployment infrastructure (`Docker`, `Kubernetes/Helm`, `Terraform`), changed files trigger high regression risk, or a broad change set (≥20 changed files); critical risk also implies full/critical;
- to `standard`: size is `medium`, CI workflow present, changed files trigger medium regression risk, or 5–19 changed files;
- otherwise stays `quick` for small low/medium-risk projects, with default `standard` for unclassified cases.

Every escalation (or the reason for staying quick) is recorded in `profile_reasons` and printed to the console. An explicit `--profile` overrides `auto` and records that it was explicitly requested. A downgrade should be justified by the agent in its report.

Regression risk used for recommendation comes from `forge_regression.py` heuristics: security-sensitive path changes → high (critical for broad/cross-cutting changes), dependency lockfile → high, dependency manifest → medium, infra → high, source changes → medium (high for >20 files or shared modules with many dependents), docs/tests-only → low.

## Missing tools and unsupported stacks

- Required checks when the stack is detected but the tool is missing (e.g., pytest absent while Python tests exist, dotnet absent for .NET) become `UNAVAILABLE` evidence records with a reason and suggested command context.
- In `full`/`critical`, expected optional security/type/dependency tools are also recorded as `UNAVAILABLE` when absent. In `quick`/`standard`, optional missing tools appear in plan notes and the unverified-areas list.
- C/C++ build/test is never auto-run; a `SKIPPED` record explains that project-specific build configuration must be reviewed first.
- PHP/Ruby manifests are detected as unsupported ecosystems; no checks are planned unless another supported stack is present. If code exists but no verification check executes, exit code is `2`.

## Exit codes and outcomes

| Outcome | Exit | Meaning |
|---|---|---|
| `passed` | 0 | Executed verification checks passed; no recorded gaps |
| `passed_with_gaps` | 0 | Executed checks passed, but skipped/unavailable/unverified areas exist |
| `checks_failed` | 1 | Any executed command or Python syntax check failed/timed out/errored |
| `not_verified` | 2 | Code/manifest present but no verification check executed |
| `nothing_to_verify` | 0 | No source code or supported manifest detected |
| `--list` | 0 | Preview only; nothing executed |

Static findings alone do not change the exit code; they are review indicators requiring human/agent validation. A clean exit never certifies security or absence of defects.

## Tool coverage at a glance

- Python: in-process syntax compile, pytest/unittest, ruff, mypy (profile/config), bandit, pip-audit, optional repo-local Semgrep, optional gitleaks.
- Node: package manager test/lint/typecheck scripts, local or global tsc, npm/pnpm/yarn/bun audit.
- .NET: build/test `--no-restore`, vulnerable package list.
- Java: Maven/Gradle wrapper or system executable; quick compile vs standard+ verify/check.
- Go: `go test ./...`, `go vet`, govulncheck.
- Rust: `cargo test --workspace`, clippy/fmt check, cargo audit.
- C/C++: reviewed manually; no automatic build commands.
