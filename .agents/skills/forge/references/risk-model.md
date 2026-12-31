# Adaptive risk model

Forge chooses verification depth based on potential impact, exploitability, exposure, reversibility, project size, architecture, and change scope. This classification guides effort; it is not a formal safety certification.

## Levels and default verification profiles

| Risk | Typical examples | Default profile |
|---|---|---|
| **Low** | typos, comments, formatting, isolated docs, non-functional copy | Quick |
| **Medium** | ordinary feature/bug fix, internal logic, small/medium non-sensitive code | Quick (small) / Standard (medium) |
| **High** | auth, permissions, network-facing code, parsers, uploads, secrets, crypto, dependency changes, migrations, subprocesses, external integrations, large/polyglot codebases, deployment infra | Full |
| **Critical** | production access, destructive data operations, payment/security controls, signing/release credentials, broad infrastructure/security changes, combined payment + auth signals | Critical |

Profiles affect checks, analysis depth, thresholds, scanner coverage, dependency audit, and network use — see `references/adaptive-profiles.md` in the repository or the skill's audit tooling section. When uncertain, move one level higher. An explicit downgrade from the auto-recommended profile should be justified in the report.

## What each level means

### Low
- Inspect nearby conventions and the exact diff.
- Run relevant formatting/lint checks if readily available.
- Tests may be unnecessary when behaviour cannot change; explain why.
- Still watch for accidental secrets or generated files.

### Medium
- Add focused unit/integration tests for changed behaviour and edge cases.
- Run relevant lint/typecheck and affected test suites.
- Review error handling, resource cleanup, and compatibility.
- Use architecture/regression mapping to pick affected tests.

### High
- Map trust boundaries and relevant assets.
- Review misuse cases and failure modes.
- Add negative, boundary, and regression tests.
- Run available security/dependency scanners; record unavailable tools as unverified.
- Review configuration, logging, secrets, least privilege, and error leakage.
- Check cycles/hotspots/dependents of changed components.
- Consider rollback and backward compatibility.

### Critical
- Stop before irreversible or external actions unless explicitly authorized.
- Require explicit scope and confirmation for destructive actions.
- Use a staged plan and independent review where possible.
- Verify backup/rollback strategy and blast radius.
- Require targeted tests, manual security review, and dependency/secret checks.
- Report residual risk and unverified areas prominently.

## Escalation rules

Escalate one level (or from Quick to Standard/Full) when:
- impact or architecture is unclear;
- a change crosses a trust boundary;
- user/personal data or credentials are involved;
- changed files are security-sensitive, shared/high fan-in modules, dependencies, migrations, or infrastructure;
- multiple services/environments or deployment topology are affected;
- a dependency is added or upgraded in a sensitive component;
- a test cannot safely reproduce the real environment;
- required verification tools are unavailable for the area that matters.

A small diff can be high risk. A large documentation-only diff may be low risk. Do not run every scanner for every trivial change, and do not skip obvious safety checks (secret exposure, auth, injection) in Quick.

## Adaptive verification matrix

| Concern | Quick | Standard | Full | Critical |
|---|---|---|---|---|
| Diff and affected-module review | Focused | Changed files + dependents | Full relevant trust-boundary review | Full + independent/manual review |
| Tests | Detected focused tests | Detected tests + regression mapping | Positive, negative, boundary, integration where justified | Targeted + security/auth/payment tests + manual verification |
| Static indicators | High-signal subset | Full rule set | Full | Full |
| Type/lint | Available lint | + configured typecheck | + all available typecheckers | + all available typecheckers |
| Dependency audit | Not run | If dependency files changed | Always (network permitted) | Always (network permitted) |
| Security scanners | Not run | Not run | Available external scanners | + secret-history scanner if installed |
| Architecture analysis | Light | Full | Full | Full |
| Testing/quality analysis | Summary / off | Standard / basic quality | Full quality + duplication | Strict quality + duplication |
| Manual security review | If relevant | Targeted | Required | Required + broader threat/abuse review |

Avoid audit theater: choose checks that can detect plausible failure modes, and report clearly what was not run.
