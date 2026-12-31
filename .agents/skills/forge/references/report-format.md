# Forge completion and audit report format

Keep reports concise for small changes and detailed for high-risk work.

## Standard completion report
- **Outcome:** implemented / partially implemented / blocked.
- **Changes:** key files and behavior.
- **Verification:** exact commands actually executed and pass/fail/skip status.
- **Limitations:** unavailable checks, untested environments, known gaps.
- **Risks:** unresolved issues, if any.
- **Next step:** only if useful.

## Security audit report
### Scope
Repositories, components, commit/diff, environment, and date examined.

### Method
Tools and versions, commands, manual review areas, and test environment.

### Findings
For each finding:
- ID and title
- Severity: Critical / High / Medium / Low / Informational
- Status: Confirmed / Likely / Not reproduced / Fixed / Accepted
- Location
- Evidence
- Impact
- Recommended remediation
- Retest result

### Verification summary
List checks with exact outcomes. Mark checks not run as **Not run**, with reason.

### Residual risk
State scope limitations, excluded components, environment assumptions, and items needing human review.

Never use “100% secure”, “bug-free”, “no vulnerabilities exist”, or equivalent absolute claims.
