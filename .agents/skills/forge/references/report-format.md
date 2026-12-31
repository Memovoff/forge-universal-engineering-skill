# Forge completion and audit report format

Keep reports concise for small changes and detailed for high-risk work. Distinguish facts (inspected/executed) from inferences, suspected indicators, and unverified areas.

## Standard completion report

- **Outcome:** implemented / partially implemented / blocked.
- **Changes:** key files and behaviour.
- **Verification:** exact commands actually executed and pass/fail/skip status; include evidence IDs when the toolkit was used.
- **Profile:** profile used and reason if escalated/downgraded.
- **Limitations:** unavailable checks/tools, skipped depth, untested environments, known gaps.
- **Risks:** unresolved issues, residual risk, unverified areas.
- **Next step:** only if useful.

## Audit report structure (11 sections)

Forge's `--report` output follows this structure:

1. **Overall assessment** — outcome status, counts of executed/passed/failed/unavailable/skipped, indicator counts. No invented scores/percentages.
2. **Architecture inspected** — modules, entrypoints, edges, cycles, hotspots/failure points, layering signals, orphans, parse warnings, limitations.
3. **Scope, method, environment** — root, profile policy and reasons, tool versions, network policy, Git context, selected rules.
4. **Findings and review indicators** — failed checks, static indicators (rule/severity/confidence/location/remediation), regression impact, testing gaps, quality indicators.
5. **Evidence and executed checks** — evidence IDs, commands, category, status, exit code, duration, tool version, redacted output excerpts; internal analysis summary.
6. **Testing results** — frameworks, counts, types, coverage artifact info, gaps, recommendations.
7. **Security review results** — trust boundaries, area coverage map (automated indicators vs manual review vs unverified), dependency audit status, scanner records.
8. **Unverified areas and limitations** — every unavailable/skipped check, skipped analysis depth, truncation, manual review remaining, unavailable Git/network.
9. **Residual risks**.
10. **Recommendations** — ordered, actionable, tied to evidence.
11. **Limitations and disclaimer** — Forge does not certify security or absence of defects.

## Finding record

For each finding include:
- ID and title / rule ID
- Severity: Critical / High / Medium / Low / Informational (heuristic label when from a pattern)
- Status: **Confirmed** / **Suspected indicator** / **Not reproduced** / **Fixed** / **Accepted** / **Recommendation**
- Confidence for heuristic indicators
- Location (file:line) or evidence ID
- Evidence / reproduction conditions
- Impact
- Recommended remediation
- Retest result / remaining uncertainty

Never report speculative patterns as confirmed vulnerabilities. Absence of findings is not proof of safety. Do not use "100% secure", "bug-free", "no vulnerabilities exist", or equivalent absolute claims.
