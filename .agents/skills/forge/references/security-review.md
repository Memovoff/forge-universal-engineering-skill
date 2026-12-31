# Security review playbook

Use this playbook for high/critical changes, explicit security audits, or code crossing a trust boundary. Forge's automated helpers provide **review indicators and evidence**, not confirmed vulnerability proof.

## 0. Using Forge's security tooling honestly

- `forge_rules.py` suggests security review rules from heuristic risk signals.
- `forge_static.py` provides pattern-based indicators (secrets, injection patterns, unsafe YAML/pickle, TLS disabled, wildcard CORS, debug mode, container privileges, JWT verification, archive extraction). Findings are **suspected indicators** with confidence levels; secret values are suppressed.
- `forge_security_intel.py` maps trust boundaries and tracks 11 review areas as automated indicators, manual-review-required, not-indicated, or not-verified.
- `full`/`critical` profiles plan installed external tools (Bandit, local-config Semgrep, gitleaks in critical) and dependency audits; missing tools are `UNAVAILABLE`, skipped/network-disabled checks are `SKIPPED`, never silently passed.
- **Confirmed vulnerabilities** require manual reproduction/evidence. Absence of pattern findings is not safety.

## 1. Scope and assets
Identify:
- assets: credentials, personal data, business data, signing keys, service availability;
- actors: anonymous users, authenticated users, admins, services, third parties;
- entry points: HTTP/API, CLI, files, environment variables, message queues, network packets, plugins;
- trust boundaries and privilege transitions;
- data flows, storage locations, logs, outbound connections.

Do not invent a formal threat model if the change is tiny. Record assumptions. Avoid claiming full architecture understanding from directory structure.

## 2. Review areas (11)

Check applicability and evidence for each:

1. **Trust boundary mapping** — network edge, upload/parser, auth/session, persistence, OS command, filesystem, rendered output, outbound/external service, payment/billing, personal data.
2. **User input validation** — boundary validation, allowlists, typed parsers, error handling.
3. **Authentication and authorization** — session lifecycle, deny-by-default authorization, object-level access (IDOR), privilege transitions.
4. **Secret management** — no secrets in source/logs/reports/CI; rotation; secret stores.
5. **Insecure configuration** — debug modes, permissive CORS, disabled TLS verification, unsafe container settings, default credentials.
6. **Dependencies / supply chain** — advisories, lockfile integrity, unpinned versions, install scripts, license compatibility.
7. **Injection** — SQL/NoSQL, shell/command, template, LDAP, eval/exec, unsafe deserialization; parameterization; no custom unreliable scanners.
8. **File operations and access control** — path traversal, symlinks, permissions, upload names, archive extraction (Zip Slip), temporary files.
9. **Dangerous external calls** — shell construction, SSRF/outbound URL allowlists, timeouts, subprocess isolation, TLS settings, external API handling.
10. **Multi-user / tenant isolation** — verify data scoping, authorization filters, cross-tenant access with targeted tests (no reliable automated detector; manual + tests required when auth and data signals exist).
11. **Error handling and data leakage** — stack traces, debug responses, log redaction, personal data in errors/logs, fail-open vs fail-closed.

## 3. Common vulnerability classes

Review relevant items, not just this list:
- injection: SQL, shell/command, template, LDAP, NoSQL;
- broken authentication, authorization, and tenant isolation;
- path traversal, unsafe file permissions, symlink races;
- SSRF and unsafe URL fetching;
- XSS, CSRF, CORS mistakes, unsafe redirects;
- insecure deserialization and parser vulnerabilities;
- secret exposure in code, logs, artifacts, CI, or error messages;
- weak cryptography, custom crypto, poor key management;
- race conditions, TOCTOU, resource exhaustion, unbounded concurrency;
- unsafe defaults, debug modes, permissive permissions;
- dependency confusion, typosquatting, vulnerable/unmaintained packages;
- missing rate limits and abuse controls;
- insecure temporary files and archive extraction;
- data retention, privacy, unnecessary collection, missing consent/deletion.

## 4. Secure implementation principles
- Validate input at boundaries; prefer allowlists and typed parsers.
- Encode output for its context.
- Use parameterized queries and safe framework APIs.
- Avoid shell invocation; if unavoidable, use fixed executable + argument array, validate arguments, set timeout.
- Apply least privilege and deny-by-default authorization.
- Use maintained cryptographic libraries and standard protocols; never invent crypto.
- Keep secrets in approved secret stores/environment injection; never commit them.
- Redact sensitive values from logs and reports.
- Set size, time, and concurrency limits; fail closed on security-sensitive failures.
- Do not weaken TLS/certificate checks to make tests pass.
- Avoid collecting/transmitting data not needed for the feature.

## 5. Verification by stack
- Python: Bandit, pip-audit, Semgrep if configured/available, pytest, custom review.
- JavaScript/TypeScript: npm/pnpm/yarn audit, ESLint/project lint, Semgrep if available, tests.
- .NET: dotnet test, `dotnet list package --vulnerable` where supported, analyzers.
- Java: Maven/Gradle tests, dependency-check/SpotBugs where configured.
- Go: go test, go vet, govulncheck if installed.
- Rust: cargo test, cargo clippy, cargo audit if installed.
- C/C++: compiler warnings, sanitizers, clang-tidy/configured scanners; build not auto-run by Forge.

Do not install tools or change lockfiles without authorization. Record tool versions and exact commands when practical. If a tool is unavailable, report the gap.

## 6. Findings
For each finding record: identifier, severity + rationale, affected file/component, evidence/reproduction, impact, remediation, retest result, residual risk. Separate **confirmed vulnerabilities**, **suspected indicators**, and **recommendations**. Do not report speculative findings as confirmed.

## 7. Audit limitations
A scanner's silence is not proof of safety. Static analysis may produce false positives/negatives. Dynamic testing covers only exercised paths. A review is bounded by the code, configuration, environment, tools, and time examined. Forge does not perform data-flow analysis, penetration testing, or runtime testing.
