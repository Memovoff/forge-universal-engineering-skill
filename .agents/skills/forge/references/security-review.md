# Security review playbook

Use this playbook for high/critical changes, explicit security audits, or code crossing a trust boundary.

## 1. Scope and assets
Identify:
- assets: credentials, personal data, business data, signing keys, service availability;
- actors: anonymous users, authenticated users, admins, services, third parties;
- entry points: HTTP/API, CLI, files, environment variables, message queues, network packets, plugins;
- trust boundaries and privilege transitions;
- data flows, storage locations, logs, and outbound connections.

Do not invent a formal threat model if the change is tiny. Record assumptions.

## 2. Common vulnerability classes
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
- dependency confusion, typosquatting, vulnerable or unmaintained packages;
- missing rate limits and abuse controls;
- insecure temporary files and archive extraction;
- data retention, privacy, and unnecessary collection.

## 3. Secure implementation principles
- Validate input at boundaries; prefer allowlists and typed parsers.
- Encode output for its context.
- Use parameterized queries and safe framework APIs.
- Avoid shell invocation; if unavoidable, use fixed executable + argument array, validate arguments, and set timeout.
- Apply least privilege and deny-by-default authorization.
- Use maintained cryptographic libraries and standard protocols.
- Never invent cryptographic algorithms.
- Keep secrets in approved secret stores/environment injection; never commit them.
- Redact sensitive values from logs and reports.
- Set size, time, and concurrency limits.
- Make security-sensitive failures fail closed.
- Do not weaken TLS/certificate checks to make tests pass.
- Avoid collecting or transmitting data not needed for the feature.

## 4. Verification
Select tools for the actual stack. Examples:
- Python: Bandit, pip-audit, Semgrep if available, pytest.
- JavaScript/TypeScript: npm audit/pnpm audit/yarn audit, ESLint, Semgrep if available.
- .NET: dotnet test, dotnet list package --vulnerable where supported, analyzers.
- Java: Maven/Gradle tests, dependency-check if configured, SpotBugs.
- Go: go test, go vet, govulncheck if installed.
- Rust: cargo test, cargo clippy, cargo audit if installed.
- C/C++: compiler warnings, sanitizers, clang-tidy, dependency scanners where configured.

Do not install tools or change dependency lockfiles without authorization. Record tool versions and exact commands when practical.

## 5. Findings
For each finding record:
- identifier;
- severity and rationale;
- affected file/component;
- evidence and reproduction conditions;
- impact;
- remediation;
- verification after fix;
- residual risk.

Do not report speculative findings as confirmed vulnerabilities. Distinguish confirmed, likely, and informational observations.

## 6. Audit limitations
A scanner's silence is not proof of safety. Static analysis may produce false positives and false negatives. Dynamic testing covers only exercised paths. A review is bounded by the code, configuration, environment, and time examined.
