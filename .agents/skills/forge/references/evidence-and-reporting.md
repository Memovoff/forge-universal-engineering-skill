# Evidence and honest reporting

Forge separates **what was inspected**, **what was executed**, **what was inferred**, and **what remains unverified**.

## Verification profiles

Pick the lightest profile that fits the risk:

- **Quick**: small, low/medium-risk change; syntax, available lint, detected tests, high-signal static indicators, light architecture, summary testing.
- **Standard**: ordinary project/change; adds configured typecheck, full static indicators, full architecture/testing, basic quality, full regression, and dependency audit only when dependency files changed.
- **Full**: high-risk/large work or dependency/infrastructure changes; adds all available typecheckers, security scanners, network-backed dependency audit, full quality with duplication.
- **Critical**: production/payment/auth/security controls/broad infra; adds stricter thresholds, secret-history scanning when installed, and mandatory dependency audit for supported stacks.

`python scripts/forge_audit.py --profile auto --list` previews commands. `--profile auto` chooses from project risk, size, languages, deployment infrastructure, and change scope, and explains why. When uncertain, escalate and record the reason. `--no-network` skips network-backed checks explicitly; `--no-static` disables the pattern scan and records that.

## Evidence statuses

- `PASS` / `FAIL` / `TIMEOUT` / `ERROR` — command executed (or Python syntax analysis).
- `UNAVAILABLE` — expected tool/command could not run (missing executable/module/runner). This is **not** a pass.
- `SKIPPED` — deliberately not run (no tests detected, network disabled, profile depth, C/C++ not auto-run). Also **not** a pass.
- `COMPLETED` / `PARTIAL` — internal analysis finished completely or with skipped parts/parse warnings.

Exit codes: `0` passed (possibly with gaps), `1` any executed check failed/timed out/errored, `2` code exists but no verification check ran, `--list` returns `0`.

## Recording evidence

When using the toolkit, reference evidence IDs (`EV-001`, ...), exact commands, exit codes, durations, tool versions, and redacted output excerpts. Captured output is sanitized, redacted for common secret forms, and explicitly truncated when long. Never copy raw secrets into final reports.

## Audit report expectations

A complete audit report states:

1. overall condition/outcome without invented scores or percentages;
2. architecture/components and dependency signals examined;
3. scope, method, environment, profile, and tool versions;
4. findings with severity, confidence, status (confirmed vulnerability / suspected indicator / recommendation), and file/line or evidence IDs;
5. executed checks and results;
6. testing results and gaps;
7. security review results and remaining manual review;
8. unverified areas (missing tools, skipped checks, truncated scans, dynamic behavior not tested);
9. residual risks;
10. recommendations;
11. limitations/disclaimer.

Never write "100% secure", "bug-free", "fully audited", or claim a scanner proved safety. A clean result means only that the selected checks passed under stated limits. If a tool is unavailable, give the exact command that would verify the area and mark it not run.
