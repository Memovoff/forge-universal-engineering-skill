# Testing and quality intelligence guidance

Forge's testing and quality modules are heuristic review aids. They help find gaps and priorities; they do not prove correctness or replace running real tests.

## Testing intelligence

`forge_testing.py` reports:

- test files, heuristic test case counts, detected frameworks, test types (unit/integration/e2e/load);
- weak-test indicators: empty test bodies, no direct assertion detected (may be delegated to helpers/mocks), constant assertions, skipped tests;
- untested critical-keyword modules: production modules whose path matches sensitive keywords (auth, payment, session, crypto, token, upload, admin, password, api, route, handler, db, model, migration, user, file, etc.) with no associated test found by import graph, naming, or identifier matching;
- missing negative-path indicators in tests associated with critical modules (`raises`/`rejects`/`throws`/4xx-5xx/error cases);
- real coverage only when an existing Cobertura `coverage.xml` artifact is present; Forge does not run coverage itself;
- recommended additional test types, gated by risk and stack. Small low/medium-risk projects are not told to add E2E or load tests.

`quick` profile uses `summary` depth (counts/frameworks only); `standard` and `full`/`critical` compute the gap analyses.

How to use it:

- Treat untested critical modules and weak-test indicators as prompts to read the module and its tests. Tests may exercise code indirectly or use helpers; verify before claiming a gap.
- Add missing negative/failure-path tests for critical behavior (invalid input, denied access, timeout, partial failure, recovery).
- For high-risk network/database/payment/UI flows, recommend integration/E2E tests where the risk justifies them; do not demand enterprise test pyramids for small scripts.
- Report which tests were actually run and their result; test presence is not proof of coverage.

## Quality intelligence

`forge_quality.py` reports structural and error-handling indicators:

- large functions/classes/files and many parameters (thresholds depend on depth: basic/full/strict);
- approximate branch complexity (not a language-standard cyclomatic metric);
- mutable default arguments;
- broad/bare exception handlers and swallowed exceptions (`except: pass`, `except Exception: return None`);
- empty `catch {}` blocks in JS/TS/Java/C#/C/C++/Go;
- exact normalized-line duplication across files (full/strict depth only).

How to use it:

- Read context before flagging style: long dispatch tables or generated-looking code may be intentional.
- Prioritise correctness risks (swallowed errors, mutable defaults, broad exception handling, accidental duplication) over cosmetic size metrics.
- Do not refactor unrelated code just to satisfy a threshold; mention follow-up work separately.
- Deep AST quality analysis applies to Python. Other languages receive file-size and empty-catch checks only; state that limitation.
- Test files are excluded from quality metrics.
