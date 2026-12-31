# Forge Rules Engine

The Rules Engine (`scripts/forge_rules.py`) builds a heuristic project profile and selects structured review guidance. It is not a full parser, threat model, or proof that a risk exists or has been eliminated.

## Context dimensions

`inspect_project(root)` returns a `ProjectContext` (serialized under `context` in reports):

- `languages` — supported stacks detected from manifests (`Python`, `JavaScript/TypeScript`, `C#/.NET`, `Java`, `Go`, `Rust`, `C/C++`).
- `frameworks` — config/manifest hints (Next.js, Vite, Angular, Nuxt, Django, Alembic, React, Vue, Express, FastAPI, Flask, SQLAlchemy, etc.).
- `infrastructure` — Docker, Kubernetes/Helm, GitHub Actions, Terraform.
- `detected_manifests`, `lockfiles`.
- `risk_level` (`low`, `medium`, `high`, `critical`) and `risk_reasons`.
- `size_class` (`small`, `medium`, `large`), `source_files`, `source_lines`, `test_files`, `test_frameworks`.
- `external_integrations` — detected partner/client names (stripe, telegram, openai, requests/axios/fetch, etc.).
- `handles_user_data` — heuristic personal-data keyword signal.
- `unsupported_stacks` — recognized manifests with no built-in tooling (PHP, Ruby).
- `scan_truncated`, `scan_limitations`.

Source metrics use a bounded, symlink-safe walk (5,000 code files, 256 KiB per file for signal scanning). Test files (`tests/`, `*.test.*`, `test_*.py`, etc.) are counted but excluded from production risk-signal scanning. Forge's own `forge_rules.py`/`forge_static.py` rule definitions are also excluded from risk signals.

### Size classes

- `small`: fewer than 40 non-test source files and fewer than 4,000 source lines.
- `medium`: fewer than 400 source files and fewer than 40,000 source lines.
- `large`: anything above, or when the scan was truncated.

## Risk signals

Signals are collected from non-comment lines of production code:

| Signal | Example indicators | Escalates risk alone? |
|---|---|---|
| `authentication or authorization` | authenticate/authorize/login/logout/jwt/oauth/rbac/permission/session | yes → high |
| `network-facing interfaces` | FastAPI/Flask/Express/createServer/listen/http.server/grpc.server/app.get/post/route controllers | yes → high |
| `file uploads or parsing` | upload_file/UploadFile/FileStorage/multipart/multer/deserialize/yaml.load/pickle.load/tarfile | yes → high |
| `cryptography or token handling` | bcrypt/argon2/fernet/cryptography/secret_key/access_token/jwt/encrypt/decrypt/hashlib/hmac | yes → high |
| `database or schema migrations` | alembic/prisma/sequelize/typeorm/sqlalchemy/migration/diesel/gorm/mongoose/knex | yes → high |
| `subprocess or command execution` | subprocess.*, child_process, os.system, exec/spawn, Command::new, Process.Start | yes → high |
| `payments or billing` | stripe/payment_intent/checkout_session/billing_portal/paypal/braintree | yes → high; with auth → critical |
| `file path handling with external input` | os.path.join/Path/open/send_file/readFile with request/params/filename-like arguments | yes → high |
| `template rendering` | render_template/jinja2/ejs/pug/Handlebars/template.render | yes → high |
| `external integrations or outbound network` | requests/httpx/axios/fetch/http.Get/reqwest and known integration names | yes → high |
| `personal data handling` | email/phone/username/user_id/full_name/address/ssn/passport/card/date_of_birth/medical/gdpr | no (recorded; raises review rule) |
| `debug mode enabled` | debug=true/1 | no (recorded; static CONFIG001 covers it) |

Risk level rules:

- `critical`: payment/billing **and** authentication/authorization signals.
- `high`: any high-risk signal above.
- `medium`: a supported project or unsupported stack was detected without high signals.
- `low`: no detected project/code markers.

The detected level is a starting point; when uncertain, escalate. Never use a low heuristic score to skip mandatory security boundaries.

## Rule selection

`select_rules(context)` returns rule IDs. `select_rule_details(context)` returns objects with `id`, `title`, `category`, `reference`, `summary`, and `rationale`. The catalog contains 28 rules across baseline, correctness, testing, security, privacy, infrastructure, architecture, quality, and regression categories.

Baseline rules (always selected):

- `repository-conventions-and-scope`
- `input-validation-and-error-handling`
- `tests-for-happy-and-failure-paths`
- `dependency-and-license-review`
- `evidence-based-reporting`
- `resource-management-and-error-path-review`

Conditional rules are added for each detected signal, for high/critical risk (`trust-boundary-review`, `secrets-and-configuration-review`, `abuse-case-and-threat-review`), for auth + data signals (`multi-tenant-isolation-review`), for infrastructure markers, for medium/large projects or high risk (testing coverage, code complexity, regression impact), and for polyglot/infrastructure projects (architecture boundaries).

Agents must verify whether each signal is real in the code; remove or deprioritise irrelevant guidance only with explicit rationale. Rules are review guidance, not proof that a risk exists or has been eliminated.

## Limitations

- Detection is heuristic and bounded; it can miss indirect/dynamic configuration, generated code, and files beyond size/count limits.
- External integrations and personal-data detection are keyword-based and can produce false positives.
- Risk signals are not vulnerability findings.
