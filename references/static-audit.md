# Built-in Static Audit

The dependency-free scanner checks bounded source/config files for selected patterns, including credential-like assignments, private-key markers, dynamic execution, unsafe YAML loading, shell-enabled subprocesses, unsafe HTML insertion, wildcard CORS, disabled TLS verification, debug flags, and selected container settings.

## Interpretation

- A finding is a review indicator, not a confirmed vulnerability.
- Absence of findings does not mean the project is secure.
- Pattern checks are intentionally limited and may miss aliases, wrappers, generated code, multiline constructs, and framework-specific behavior.
- Secret-like values are never included in the finding message. Treat any real exposed credential as compromised and rotate it.
- Inline suppressions use `forge:ignore RULE_ID` or `forge:ignore all`. Suppressions must be justified and reviewed; do not use them to hide real risks.
- The scanner skips common generated/dependency directories and bounds file size and total file count.

Use a dedicated SAST/SCA tool and manual review for higher assurance.
