# Built-in Static Audit

`scripts/forge_static.py` performs dependency-free pattern checks on bounded source/configuration files. Findings are review indicators, never confirmed vulnerabilities. Secret-like values are never included in findings.

## Rules

| ID | Severity | Confidence | Category | Quick subset | Indicator |
|---|---|---|---|---|---|
| SECRET001 | high | medium | secrets | yes | hard-coded credential-like assignment |
| SECRET002 | high | high | secrets | yes | private key material marker |
| SECRET003 | high | high | secrets | yes | AWS access key ID pattern |
| SECRET004 | high | high | secrets | yes | GitHub token pattern |
| SECRET005 | high | high | secrets | yes | Stripe live/test or `sk-...` API key pattern |
| SECRET006 | high | high | secrets | yes | Slack token pattern |
| SECRET007 | high | high | secrets | yes | Google API key pattern |
| SECRET008 | high | medium | secrets | no | hard-coded Bearer authorization value |
| PYSEC001 | high | medium | injection | yes | dynamic `eval(` |
| PYSEC002 | medium | medium | injection | yes | dynamic `exec(` |
| PYSEC003 | high | medium | deserialization | yes | `yaml.load(` |
| PYSEC004 | high | medium | injection | yes | subprocess with `shell=True` |
| PYSEC005 | medium | medium | deserialization | no | pickle load/loads |
| PYSEC006 | high | medium | injection | yes | `os.system(` |
| INJ001 | high | medium | injection | no | SQL query built with f-string/concatenation/percent formatting |
| INJ002 | medium | medium | injection | no | `child_process.exec/execSync` |
| WEBSEC001 | medium | medium | web | no | `dangerouslySetInnerHTML` |
| WEBSEC002 | medium | medium | web | no | wildcard CORS origin configuration |
| TLS001 | high | high | transport | yes | TLS verification disabled (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`) |
| CONFIG001 | medium | low | configuration | no | debug mode appears enabled |
| CONTAINER001 | high | high | container | yes | `privileged: true` |
| CONTAINER002 | medium | medium | container | no | Kubernetes `hostNetwork: true` |
| AUTH001 | high | medium | authentication | yes | JWT signature verification disabled / `algorithms: ["none"]` |
| FS001 | medium | low | filesystem | no | archive `extractall(` (verify Zip Slip protection) |

`quick` profile evaluates only the high-signal quick subset. `standard`, `full`, and `critical` evaluate all rules. Every finding includes remediation guidance in JSON/Markdown reports.

## Scan behavior

- Eligible files: source/config suffixes (`.py`, JS/TS, JSON, YAML, TOML, INI/CFG/CONF, C#/Java/Kotlin/Go/Rust/PHP/Ruby, Terraform, shell, PowerShell, SQL, XML, properties, Gradle) plus `Dockerfile*`, `Containerfile*`, `.env`, and `.env.*` (excluding `.env.example`, `.env.sample`, `.env.template`).
- Skips dependency/build/VCS/cache directories (`.git`, `.venv`, `node_modules`, `dist`, `build`, `target`, `.next`, caches, etc.).
- Does not follow symlinks (counts them in `scan_stats.skipped_symlink`).
- Bounds: 5,000 files, 512 KiB per file; larger files counted in `skipped_large`; truncation flagged.
- Comments (`#`, `//`, `*`, `<!--`) are skipped.
- Inline suppression: `forge:ignore RULE_ID`, `forge:ignore all` on the same line; `forge:ignore-next-line RULE_ID` on the preceding line. Suppressions must be justified and reviewed.
- Findings are sorted by severity, path, line, rule.
- `analyze_static(root, level)` returns `executed`, `depth`, `findings`, `summary`, `rules_evaluated`, `rules_total`, `scan_stats`, and limitations.

## Interpretation

- A finding is a review indicator, not a confirmed vulnerability.
- Absence of findings does not mean the project is secure.
- Pattern checks are intentionally limited and may miss aliases, wrappers, generated code, multiline constructs, data-flow/taint behaviour, and framework-specific semantics.
- Secret-like values are never included in finding messages or output. Treat any real exposed credential as compromised and rotate it.
- Use a dedicated SAST/SCA tool and manual review for higher assurance; `full`/`critical` profiles run installed external scanners and record unavailable ones.
