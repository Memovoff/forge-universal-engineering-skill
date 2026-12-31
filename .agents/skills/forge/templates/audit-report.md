# Forge Audit Report (template)

- Project:
- Revision / commit:
- Date:
- Profile: auto | quick | standard | full | critical
- Trigger / risk level:
- Reviewer / agent:
- Command used:

> Scope statement: this report covers only the checks, heuristic analyses, and files listed below. It is not a security certification.

## 1. Overall assessment

- Outcome status (`passed` / `passed_with_gaps` / `checks_failed` / `not_verified` / `nothing_to_verify`):
- Executed verification checks:
- Failed / timed out / errored checks:
- Unavailable or skipped checks:
- Unverified areas count:
- Limitations affecting the assessment:

No numeric quality/security score unless it comes from a verifiable tool artifact.

## 2. Architecture inspected

- Modules / entrypoints / dependency edges:
- Cycles:
- Hotspots and potential failure points:
- Layering / responsibility indicators:
- Unreferenced or isolated modules:
- Architecture assumptions and unresolved areas:

## 3. Scope, method, environment

- Repository root and revision:
- Profile policy and reasons for auto-selection:
- Environments / OS / runtime / tool versions:
- Network policy:
- Selected adaptive rules:

## 4. Findings and review indicators

### 4.1 Failed, timed-out, or errored checks
| Evidence ID | Check | Status | Exit | Notes |
|---|---|---|---|---|

### 4.2 Security indicators (heuristic; not confirmed vulnerabilities)
| Rule | Severity | Confidence | Location | Indicator / remediation |
|---|---|---|---|---|

### 4.3 Regression and integration impact
- Changed files and baseline (`--base` or working tree):
- Risk level and reasons:
- Direct/transitive dependents:
- Affected tests:
- Integration impacts:
- Churn signal (if history available):

### 4.4 Testing gaps
- Test files / cases / frameworks:
- Untested critical-keyword modules:
- Weak tests:
- Negative-path gaps:
- Coverage artifact info (not measured by Forge unless artifact exists):
- Recommended missing test types (risk-gated):

### 4.5 Code quality indicators
| Category | Severity | Location | Indicator |
|---|---|---|---|

## 5. Evidence and executed checks

| ID | Check | Category | Status | Exit | Duration | Tool version | Notes |
|---|---|---|---|---|---|---|---|

Commands and redacted output excerpts:

## 6. Testing results

## 7. Security review results

- Trust boundaries:
- Area coverage map (automated indicators vs manual review required vs not verified):
- Dependency audit status:
- External scanner records:
- Manual review still required:

## 8. Unverified areas and limitations

## 9. Residual risks

## 10. Recommendations

## 11. Limitations and disclaimer

Forge does not certify software as secure, bug-free, or production-ready. Passing selected checks proves only that those commands returned success in this environment at this time.
