# Adaptive risk model

Forge chooses verification depth based on potential impact, exploitability, exposure, and reversibility. This classification guides effort; it is not a formal safety certification.

## Levels

### Low
Examples: typo, comments, formatting, isolated documentation, non-functional copy.
- Inspect nearby conventions.
- Run formatting/lint checks if readily available.
- Tests may be unnecessary when behavior cannot change; explain why.

### Medium
Examples: ordinary feature, internal business logic, UI state, non-sensitive persistence.
- Add focused unit/integration tests.
- Run relevant lint/type checks and affected test suites.
- Review edge cases, error handling, and compatibility.

### High
Examples: authentication, authorization, network-facing endpoints, parsers, uploads, file access, secrets, cryptography, dependency changes, migrations, concurrency, subprocesses, serialization, permissions.
- Map trust boundaries and relevant assets.
- Review misuse cases and failure modes.
- Add negative, boundary, and regression tests.
- Run available security/dependency scanners.
- Review configuration, logging, secrets, and least privilege.
- Consider rollback and backward compatibility.

### Critical
Examples: production access, destructive data operations, signing/release credentials, payment/security controls, privilege boundaries, broad infrastructure/deployment changes.
- Stop before irreversible or external actions unless explicitly authorized.
- Require explicit scope and confirmation for destructive actions.
- Use a staged plan and independent review where possible.
- Verify backup/rollback strategy and blast radius.
- Require targeted tests and manual security review.
- Report residual risk prominently.

## Escalation rules

Escalate one level when:
- impact is unclear;
- a change crosses a trust boundary;
- user data or credentials are involved;
- multiple services or deployment environments are affected;
- a dependency is added or upgraded in a sensitive component;
- a test cannot safely reproduce the real environment.

A small diff can be high risk. A large documentation-only diff may be low risk.

## Adaptive audit matrix

| Concern | Low | Medium | High/Critical |
|---|---|---|---|
| Diff review | Basic | Full changed-file review | Full relevant trust-boundary review |
| Tests | Existing focused checks | Focused + regression | Positive, negative, boundary, integration |
| Types/lint | Relevant checks | Relevant checks | All applicable checks |
| Dependency audit | If dependency changed | If dependency changed | Required when tooling is available |
| Security review | Only if relevant | Targeted | Threat/misuse review |
| Manual review | Proportionate | Required | Required, independent review preferred |
| Release/rollback | N/A | Compatibility | Explicit plan |

Do not run every possible scanner for every trivial change. Avoid audit theater: choose checks that can detect plausible failure modes.
