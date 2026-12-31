# Evidence Engine and Audit Reports

Forge records what actually happened so reports can distinguish executed verification from assumptions and unverified gaps.

## Evidence records

`EvidenceCollector` (`scripts/forge_evidence.py`) records two kinds:

- `command` — external command executed, unavailable, or skipped.
- `analysis` — internal analysis (syntax, static scan, architecture, testing, quality, regression).

Fields per record:

- `id` (`EV-001`, ...), `kind`, `name`, `category`
- `status`: `PASS`, `FAIL`, `TIMEOUT`, `ERROR`, `UNAVAILABLE`, `SKIPPED` for commands; `COMPLETED`, `PARTIAL`, `PASS`, `FAIL`, `SKIPPED`, `UNAVAILABLE` for analyses
- `command`, `command_display`, `tool`, `tool_version`
- `return_code`, `duration_seconds`, `started_at`
- `output` (sanitized, redacted, head+tail truncated to 12,000 characters with an explicit marker)
- `summary`, `note`, `skip_reason`, `selected_by`, `caveats`
- `redacted`, `output_truncated` flags

Summary counters include total records, commands, analyses, passed, failed, timeouts, errors, unavailable, skipped, completed analyses, executed verification count, redacted records, and truncated records.

`executed_verification` counts executed commands plus Python syntax check (`PASS`/`FAIL`). Heuristic analyses alone do not count as verification.

## Execution safety

- Commands run with `subprocess.run(..., shell=False)` and argument arrays, `cwd=project root`, `stdin=DEVNULL`, timeout (default 300 s), merged stdout/stderr, UTF-8 with replacement, and environment `CI=1`, `NO_COLOR=1`, `FORCE_COLOR=0`, `GIT_TERMINAL_PROMPT=0`, `PYTHONIOENCODING=utf-8`.
- No dependency installation, restore, deploy, migration, or source modification is performed.
- Tool versions are probed with a bounded 5 s `<tool> --version` (or equivalent) call and cached per run.
- Python syntax is checked in-process with `compile(..., dont_inherit=True)`; no bytecode is written into the target project.

## Redaction and sanitization

Before storage/reporting, captured output is:

1. stripped of ANSI escape sequences and unsafe control characters (newlines/tabs preserved),
2. redacted for private key blocks, URL credentials, Bearer authorization values, AWS access key IDs, GitHub tokens, Slack tokens, Stripe/OpenAI-style keys, Google API keys, JWT-like tokens, and quoted secret assignments (`api_key`, `secret_key`, `access_token`, `password`, etc.),
3. truncated to 12,000 characters (5,000 head + marker + tail) if needed.

Static findings never include matched values. Reports escape Markdown table pipes and use dynamic-length code fences. Redaction is pattern-based and cannot guarantee every secret is caught; review reports before sharing.

## JSON report top-level keys

Backward-compatible keys from 0.2.0 remain: `tool`, `root`, `rules_engine`, `static_findings`, `checks`, `notes`, `limitations`.

Added in 0.3.0: `version`, `generated_at`, `outcome`, `profile`, `profile_requested`, `profile_auto`, `profile_reasons`, `profile_policy`, `static_scan`, `architecture`, `testing`, `quality`, `security`, `regression`, `evidence` (records, summary, tool_versions, environment), `unverified_areas`, `residual_risks`, `recommendations`.

Legacy `checks` entries from commands retain `name`, `command`, `status`, `duration_seconds`, `return_code`, `output`, `note`, and add `id`, `category`, `tool_version`, `skip_reason`, `redacted`, `output_truncated`.

## Markdown report

`build_audit_markdown` renders 11 sections:

1. Overall assessment (counts, no invented scores)
2. Architecture inspected
3. Scope, method, environment (profile policy, rules, tool versions)
4. Findings and review indicators (failed checks, static indicators, regression, testing gaps, quality)
5. Evidence and executed checks (command table + redacted output, internal analyses)
6. Testing results
7. Security review results
8. Unverified areas and limitations
9. Residual risks
10. Recommendations
11. Limitations and disclaimer

Reports explicitly state they are not a security certification. Any percentage shown for coverage comes only from an existing `coverage.xml` artifact and is labelled as such.

## Exit codes

- `0`: executed verification passed (`passed` or `passed_with_gaps`) or nothing needed verification; also `--list`
- `1`: any executed check failed, timed out, or errored (including syntax `FAIL`)
- `2`: code/manifest exists but no verification check was executed (`not_verified`)

## Limitations

- Recorded output may contain sensitive project data; redaction is heuristic.
- Tool version probing can fail for tools without a standard version flag (`tool_version` empty).
- Skipped/unavailable checks remain unverified; passing adjacent checks does not cover them.
- Python syntax check verifies syntax only, not imports, types, or runtime behaviour.
