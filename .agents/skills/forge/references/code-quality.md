# Maintainable code standard

- Prefer the simplest design that satisfies current requirements.
- Keep functions cohesive and abstractions justified by repeated behavior or a clear boundary.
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
- Tests should assert behavior and meaningful failure cases, not implementation details unnecessarily.
- Do not game coverage percentages with trivial tests.
- Treat generated code as code: review it, test it, and understand its lifecycle.
