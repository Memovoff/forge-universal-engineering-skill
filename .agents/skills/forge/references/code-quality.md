# Maintainable code standard

- Prefer the simplest design that satisfies current requirements.
- Keep functions cohesive and abstractions justified by repeated behaviour or a clear boundary.
- Avoid premature generalization and speculative extension points.
- Use names that communicate intent and domain meaning.
- Keep error handling close to the operation that can fail.
- Catch specific exceptions where possible; do not hide failures with broad empty handlers.
- Remove dead code and unused dependencies when safe and in scope.
- Avoid comments that merely translate syntax into prose. Explain rationale, invariants, and non-obvious tradeoffs.
- Keep formatting consistent with repository tooling.
- Use types/contracts where they clarify interfaces and catch meaningful errors.
- Preserve API and data compatibility unless intentionally changed.
- Do not optimize without evidence; measure before and after for performance claims.
- Tests should assert behaviour and meaningful failure cases, not implementation details unnecessarily.
- Do not game coverage percentages with trivial tests.
- Treat generated code as code: review it, test it, and understand its lifecycle.

## Using Forge's quality indicators

`forge_quality.py` reports heuristic indicators at depth `basic` (Standard), `full` (Full), or `strict` (Critical):

- large functions/classes/files and many parameters;
- approximate branch complexity;
- mutable default arguments;
- broad/bare exception handlers and swallowed exceptions;
- empty catch blocks (JS/TS/Java/C#/Go/C/C++);
- exact normalized-line duplication (Full/Critical only).

Interpretation rules:
- These are review prompts, not style violations or proven defects. Read the code and project conventions before acting.
- Prioritise correctness risks (swallowed errors, mutable defaults, accidental duplication) over size metrics.
- Deep AST analysis is Python-only; other languages receive file length and empty-catch checks. State that limitation.
- Test files are excluded from quality metrics.
- Do not refactor unrelated code just to satisfy a threshold; note follow-up work separately.
- Do not invent a quality score or percentage from heuristic counts.
