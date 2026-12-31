#!/usr/bin/env python3
"""Project context, risk signals, and adaptive rule selection for Forge.

The engine is intentionally heuristic: it selects review guidance and informs
profile selection. It is not a parser, threat model, or proof that a risk
exists or has been eliminated.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import (  # noqa: E402
    CODE_SUFFIXES,
    VERSION,
    is_test_path,
    read_text,
    walk_files,
)

RISK_SCAN_MAX_FILES = 2000
RISK_SCAN_MAX_BYTES = 256_000

# Signal labels are stable strings used by rules and reports.
SIGNAL_AUTH = "authentication or authorization"
SIGNAL_NETWORK = "network-facing interfaces"
SIGNAL_UPLOAD = "file uploads or parsing"
SIGNAL_CRYPTO = "cryptography or token handling"
SIGNAL_DB = "database or schema migrations"
SIGNAL_SUBPROCESS = "subprocess or command execution"
SIGNAL_PAYMENTS = "payments or billing"
SIGNAL_FILEPATH = "file path handling with external input"
SIGNAL_TEMPLATE = "template rendering"
SIGNAL_EXTERNAL = "external integrations or outbound network"
SIGNAL_PERSONAL_DATA = "personal data handling"
SIGNAL_DEBUG = "debug mode enabled"

_SIGNAL_PATTERNS: dict[str, re.Pattern[str]] = {
    SIGNAL_AUTH: re.compile(
        r"\b(authenticate|authorization|authorize|login|logout|jwt|oauth|rbac|"
        r"permission_required|session_manager)\b|/auth(?:/|['\"])",
        re.I,
    ),
    SIGNAL_NETWORK: re.compile(
        r"\b(FastAPI|Flask|Express|createServer|listen|gin\.Default|http\.ListenAndServe|"
        r"actix_web|ASP\.NET|controllers?)\b|http\.server|grpc\.server|app\.(?:get|post|put|delete)\s*\(",
        re.I,
    ),
    SIGNAL_UPLOAD: re.compile(
        r"\b(upload_file|UploadFile|FileStorage|multipart|multer|deserialize|parse_qs)\b|"
        r"yaml\.load|pickle\.loads?|tarfile\.open",
        re.I,
    ),
    SIGNAL_CRYPTO: re.compile(
        r"\b(bcrypt|argon2|fernet|cryptography|secret_key|access_token|refresh_token|"
        r"jsonwebtoken|jose|encrypt|decrypt|hashlib|hmac)\b",
        re.I,
    ),
    SIGNAL_DB: re.compile(
        r"\b(alembic|prisma|sequelize|typeorm|sqlalchemy|migration|diesel|gorm|"
        r"entityframework|mongoose|knex|migrate)\b",
        re.I,
    ),
    SIGNAL_SUBPROCESS: re.compile(
        r"subprocess\.(run|Popen|call|check_call|check_output)|child_process|\b(spawn|exec)\s*\("
        r"|os\.system\s*\(|Command::new\s*\(|os/exec|Process\.Start",
        re.I,
    ),
    SIGNAL_PAYMENTS: re.compile(
        r"\b(stripe|payment_intent|checkout_session|billing_portal|paypal|braintree)\b",
        re.I,
    ),
    SIGNAL_FILEPATH: re.compile(
        r"(?:os\.path\.join|Path|open|send_file|sendfile|readFile|writeFile|createReadStream)\s*\([^)\n]*"
        r"(?:request|req\.|user_?input|params|query|filename)",
        re.I,
    ),
    SIGNAL_TEMPLATE: re.compile(
        r"\b(render_template|render_template_string|jinja2|ejs\.render|pug\.render|"
        r"Handlebars\.compile|template\.render)\b",
        re.I,
    ),
    SIGNAL_PERSONAL_DATA: re.compile(
        r"\b(email|e_mail|phone|phone_number|username|user_id|full_name|address|ssn|"
        r"passport|credit_card|card_number|date_of_birth|medical|personal_data|gdpr)\b",
        re.I,
    ),
    SIGNAL_DEBUG: re.compile(r"\bdebug\s*[:=]\s*(?:true|1|['\"]true['\"])\b", re.I),
}

_INTEGRATION_PATTERNS: dict[str, re.Pattern[str]] = {
    "stripe": re.compile(r"\bstripe\b", re.I),
    "paypal": re.compile(r"\bpaypal\b", re.I),
    "twilio": re.compile(r"\btwilio\b", re.I),
    "sendgrid": re.compile(r"\bsendgrid\b", re.I),
    "slack": re.compile(r"\bslack(?:[_sdk-]|\.com)", re.I),
    "discord": re.compile(r"\bdiscord\b", re.I),
    "telegram": re.compile(r"\btelegram\b|aiogram|python-telegram-bot", re.I),
    "openai": re.compile(r"\bopenai\b", re.I),
    "anthropic": re.compile(r"\banthropic\b", re.I),
    "aws": re.compile(r"\bboto3\b|\baws-sdk\b|\bAWS\b", re.I),
    "google-cloud": re.compile(r"\bgoogle\.cloud\b|\bgoogleapis\b", re.I),
    "firebase": re.compile(r"\bfirebase\b", re.I),
    "supabase": re.compile(r"\bsupabase\b", re.I),
    "redis": re.compile(r"\bredis\b", re.I),
    "kafka": re.compile(r"\bkafka\b", re.I),
    "rabbitmq": re.compile(r"\brabbitmq\b|\bamqp\b", re.I),
    "celery": re.compile(r"\bcelery\b", re.I),
    "smtp": re.compile(r"\bsmtplib\b|\bnodemailer\b", re.I),
    "http-client": re.compile(
        r"\brequests\.(?:get|post|put|delete|request)\b|\bhttpx\.(?:get|post|request)\b|"
        r"\baxios\.(?:get|post|request)\b|\bfetch\s*\(|\bhttp\.Get\b|\breqwest::",
        re.I,
    ),
}

_HIGH_RISK_SIGNALS = {
    SIGNAL_AUTH,
    SIGNAL_NETWORK,
    SIGNAL_UPLOAD,
    SIGNAL_CRYPTO,
    SIGNAL_DB,
    SIGNAL_SUBPROCESS,
    SIGNAL_PAYMENTS,
    SIGNAL_FILEPATH,
    SIGNAL_TEMPLATE,
    SIGNAL_EXTERNAL,
}

HIGH_RISK_TRIGGER_LABELS = sorted(_HIGH_RISK_SIGNALS)

_RULE_CATALOG: dict[str, dict[str, str]] = {
    "repository-conventions-and-scope": {
        "title": "Repository conventions and change scope",
        "category": "baseline",
        "reference": "SKILL.md",
        "summary": "Follow repository instructions and keep changes within the requested scope.",
    },
    "input-validation-and-error-handling": {
        "title": "Input validation and error handling",
        "category": "correctness",
        "reference": "references/security-review.md",
        "summary": "Validate untrusted input at boundaries and handle failures explicitly.",
    },
    "tests-for-happy-and-failure-paths": {
        "title": "Tests for happy and failure paths",
        "category": "testing",
        "reference": "references/risk-model.md",
        "summary": "Add or update meaningful tests for changed behavior, including failure paths.",
    },
    "dependency-and-license-review": {
        "title": "Dependency and license review",
        "category": "supply-chain",
        "reference": "references/dependencies-and-supply-chain.md",
        "summary": "Review dependency necessity, versions, advisories, and license compatibility.",
    },
    "evidence-based-reporting": {
        "title": "Evidence-based reporting",
        "category": "evidence",
        "reference": "references/report-format.md",
        "summary": "Report commands actually run, results, skipped checks, and residual risk.",
    },
    "resource-management-and-error-path-review": {
        "title": "Resource management and error paths",
        "category": "correctness",
        "reference": "references/code-quality.md",
        "summary": "Check resource cleanup, cancellation, timeouts, and exception handling.",
    },
    "trust-boundary-review": {
        "title": "Trust boundary review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Map untrusted inputs, privilege transitions, and data flows before concluding.",
    },
    "secrets-and-configuration-review": {
        "title": "Secrets and configuration review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Keep secrets out of source, logs, reports, and insecure defaults.",
    },
    "abuse-case-and-threat-review": {
        "title": "Abuse cases and threat review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Consider misuse cases, failure modes, and attacker-controlled inputs.",
    },
    "authentication-session-and-authorization-review": {
        "title": "Authentication, session, and authorization review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Verify authentication, session handling, and deny-by-default authorization.",
    },
    "network-exposure-cors-rate-limit-and-transport-review": {
        "title": "Network exposure, CORS, rate limits, and transport",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Review exposed endpoints, CORS policy, abuse controls, and TLS settings.",
    },
    "upload-parser-size-type-and-path-traversal-review": {
        "title": "Upload, parser, size limits, and path traversal review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Constrain size, type, and destination paths for uploaded or parsed data.",
    },
    "cryptographic-primitives-key-storage-and-token-lifetime-review": {
        "title": "Cryptography, key storage, and token lifetime review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Use vetted primitives, safe key storage, and bounded token lifetimes.",
    },
    "query-parameterization-migration-and-data-integrity-review": {
        "title": "Query parameterization, migrations, and data integrity",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Use parameterized queries and make migrations reversible and verifiable.",
    },
    "command-injection-process-isolation-and-timeout-review": {
        "title": "Command injection, process isolation, and timeouts",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Avoid shell construction from input and bound subprocess execution.",
    },
    "payment-integrity-idempotency-and-webhook-verification-review": {
        "title": "Payment integrity, idempotency, and webhook verification",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Verify payment state transitions, idempotency, and webhook signatures.",
    },
    "container-user-image-secret-and-network-policy-review": {
        "title": "Container user, image, secret, and network policy review",
        "category": "infrastructure",
        "reference": "references/security-review.md",
        "summary": "Review container privileges, image provenance, secrets, and network exposure.",
    },
    "ci-permissions-pinning-and-untrusted-input-review": {
        "title": "CI permissions, pinning, and untrusted input review",
        "category": "infrastructure",
        "reference": "references/security-review.md",
        "summary": "Minimize CI tokens, pin actions, and avoid executing untrusted PR input.",
    },
    "infrastructure-iam-state-and-public-exposure-review": {
        "title": "Infrastructure IAM, state, and public exposure review",
        "category": "infrastructure",
        "reference": "references/security-review.md",
        "summary": "Review IaC permissions, remote state, and public network/data exposure.",
    },
    "architecture-module-boundaries-and-deployment-topology-review": {
        "title": "Architecture boundaries and deployment topology",
        "category": "architecture",
        "reference": "references/architecture-review.md",
        "summary": "Review module dependencies, cycles, hotspots, and deployment topology.",
    },
    "file-access-and-path-traversal-review": {
        "title": "File access and path traversal review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Validate filesystem paths, permissions, symlink handling, and temporary files.",
    },
    "template-rendering-and-output-encoding-review": {
        "title": "Template rendering and output encoding review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Encode output for its context and avoid rendering untrusted templates.",
    },
    "external-integration-and-ssrf-review": {
        "title": "External integration and SSRF review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Validate outbound URLs, timeouts, credentials, and third-party response handling.",
    },
    "user-data-privacy-and-retention-review": {
        "title": "User data privacy and retention review",
        "category": "privacy",
        "reference": "references/security-review.md",
        "summary": "Minimize personal data collection and avoid leaking it through logs or errors.",
    },
    "multi-tenant-isolation-review": {
        "title": "Multi-user and tenant isolation review",
        "category": "security",
        "reference": "references/security-review.md",
        "summary": "Verify authorization and data scoping across users, accounts, and tenants.",
    },
    "test-coverage-negative-and-regression-review": {
        "title": "Test coverage, negative paths, and regression review",
        "category": "testing",
        "reference": "references/architecture-review.md",
        "summary": "Check critical functionality for missing, weak, and negative-path tests.",
    },
    "code-complexity-duplication-and-dead-code-review": {
        "title": "Code complexity, duplication, and dead code review",
        "category": "quality",
        "reference": "references/code-quality.md",
        "summary": "Review oversized units, duplication, swallowed errors, and unused modules.",
    },
    "regression-impact-and-dependency-graph-review": {
        "title": "Regression impact and dependency graph review",
        "category": "regression",
        "reference": "references/architecture-review.md",
        "summary": "Use affected modules, dependents, and tests to target regression checks.",
    },
}


@dataclass
class ProjectContext:
    languages: list[str]
    frameworks: list[str]
    app_type: str
    infrastructure: list[str]
    risk_level: str
    risk_reasons: list[str]
    detected_manifests: list[str]
    lockfiles: list[str]
    size_class: str = "small"
    source_files: int = 0
    source_lines: int = 0
    test_files: int = 0
    test_frameworks: list[str] = field(default_factory=list)
    external_integrations: list[str] = field(default_factory=list)
    handles_user_data: bool = False
    unsupported_stacks: list[str] = field(default_factory=list)
    scan_truncated: bool = False
    scan_limitations: list[str] = field(default_factory=list)


def _exists(root: Path, *names: str) -> bool:
    return any((root / name).exists() for name in names)


def _glob_exists(root: Path, *patterns: str) -> list[str]:
    matched: list[str] = []
    for pattern in patterns:
        if any(ch in pattern for ch in "*?["):
            for path in sorted(root.glob(pattern)):
                matched.append(path.relative_to(root).as_posix())
        elif (root / pattern).exists():
            matched.append(pattern)
    return matched


def _lockfiles(root: Path) -> list[str]:
    lock_names = (
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "requirements-lock.txt",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "Cargo.lock",
        "go.sum",
        "packages.lock.json",
        "pom.xml.lock",
        "gradle.lockfile",
    )
    return [name for name in lock_names if (root / name).exists()]


def _clean_line(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith(("#", "//", "*", "<!--"))


def inspect_project(root: Path) -> ProjectContext:
    """Inspect a project read-only and return a heuristic context profile."""
    root = root.resolve()
    languages: list[str] = []
    frameworks: list[str] = []
    infra: list[str] = []
    manifests: list[str] = []
    reasons: list[str] = []
    unsupported: list[str] = []

    stack_checks = {
        "Python": ("pyproject.toml", "requirements.txt", "requirements-dev.txt", "setup.py", "setup.cfg", "Pipfile"),
        "JavaScript/TypeScript": ("package.json", "tsconfig.json"),
        "C#/.NET": ("*.csproj", "*.sln"),
        "Java": ("pom.xml", "build.gradle", "build.gradle.kts"),
        "Go": ("go.mod",),
        "Rust": ("Cargo.toml",),
        "C/C++": ("CMakeLists.txt", "Makefile", "meson.build"),
    }
    for language, names in stack_checks.items():
        matched = _glob_exists(root, *names)
        if matched:
            languages.append(language)
            manifests.extend(matched)

    unsupported_checks = {
        "PHP": ("composer.json",),
        "Ruby": ("Gemfile",),
    }
    for language, names in unsupported_checks.items():
        if _glob_exists(root, *names):
            unsupported.append(language)

    # Framework detection from config files and manifest contents.
    framework_files = {
        "Next.js": ("next.config.js", "next.config.mjs", "next.config.ts"),
        "Vite": ("vite.config.js", "vite.config.ts", "vite.config.mjs"),
        "Angular": ("angular.json",),
        "Nuxt": ("nuxt.config.ts", "nuxt.config.js"),
        "Django": ("manage.py",),
        "Alembic": ("alembic.ini",),
    }
    for framework, names in framework_files.items():
        if _exists(root, *names):
            frameworks.append(framework)

    package_json_content = read_text(root / "package.json") if (root / "package.json").exists() else None
    package_data: dict = {}
    if package_json_content:
        try:
            parsed = json.loads(package_json_content)
            if isinstance(parsed, dict):
                package_data = parsed
        except json.JSONDecodeError:
            package_data = {}
    node_deps: set[str] = set()
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        value = package_data.get(section)
        if isinstance(value, dict):
            node_deps.update(str(key).lower() for key in value)
    known_node_frameworks = {
        "react": "React",
        "vue": "Vue",
        "svelte": "Svelte",
        "@angular/core": "Angular",
        "next": "Next.js",
        "nuxt": "Nuxt",
        "express": "Express",
        "fastify": "Fastify",
        "@nestjs/core": "NestJS",
        "koa": "Koa",
    }
    for dep, label in known_node_frameworks.items():
        if dep in node_deps and label not in frameworks:
            frameworks.append(label)

    python_manifest_text = ""
    for name in ("pyproject.toml", "requirements.txt", "requirements-dev.txt", "Pipfile"):
        text = read_text(root / name)
        if text:
            python_manifest_text += "\n" + text.lower()
    for dep, label in (
        ("fastapi", "FastAPI"),
        ("flask", "Flask"),
        ("django", "Django"),
        ("sqlalchemy", "SQLAlchemy"),
        ("pydantic", "Pydantic"),
        ("celery", "Celery"),
    ):
        if re.search(rf"\b{re.escape(dep)}\b", python_manifest_text) and label not in frameworks:
            frameworks.append(label)

    if _exists(root, "Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml"):
        infra.append("Docker")
    if _exists(root, "k8s", "kubernetes", "helm") or _glob_exists(root, "*.k8s.yaml"):
        infra.append("Kubernetes/Helm")
    if _exists(root, ".github/workflows"):
        infra.append("GitHub Actions")
    if _exists(root, "terraform", "main.tf") or _glob_exists(root, "*.tf"):
        infra.append("Terraform")

    locks = _lockfiles(root)

    # Bounded source walk for size metrics, test counts, and risk signals.
    walk = walk_files(
        root,
        suffixes=CODE_SUFFIXES,
        max_files=5000,
        max_bytes=RISK_SCAN_MAX_BYTES,
    )
    source_files = 0
    source_lines = 0
    test_files = 0
    scanned_signals = 0
    integrations: set[str] = set()
    test_text_signals: set[str] = set()
    test_frameworks: list[str] = []
    personal_data_hits = 0
    rust_inline_tests = False

    for path, rel in walk.files:
        content = read_text(path, RISK_SCAN_MAX_BYTES)
        if content is None:
            walk.stats.skipped_unreadable += 1
            continue
        is_test = is_test_path(rel)
        line_count = len(content.splitlines())
        if is_test:
            test_files += 1
            lowered = content.lower()
            if "import pytest" in lowered or "from pytest" in lowered:
                test_text_signals.add("pytest")
            if "import unittest" in lowered or "unittest.testcase" in lowered:
                test_text_signals.add("unittest")
            continue
        if path.name in {"forge_rules.py", "forge_static.py"}:
            # Rule/pattern definitions are not production behavior signals.
            continue
        source_files += 1
        source_lines += line_count
        scanned_signals += 1
        if rel.endswith(".rs") and "#[test]" in content:
            rust_inline_tests = True
        if scanned_signals > RISK_SCAN_MAX_FILES:
            break
        for line in content.splitlines():
            if not _clean_line(line):
                continue
            for label, pattern in _SIGNAL_PATTERNS.items():
                if label in reasons:
                    continue
                if label == SIGNAL_PERSONAL_DATA:
                    if pattern.search(line):
                        personal_data_hits += 1
                    continue
                if pattern.search(line):
                    reasons.append(label)
            for name, pattern in _INTEGRATION_PATTERNS.items():
                if name not in integrations and pattern.search(line):
                    integrations.add(name)

    if personal_data_hits >= 1:
        reasons.append(SIGNAL_PERSONAL_DATA)
    if integrations:
        reasons.append(SIGNAL_EXTERNAL)

    if walk.stats.truncated:
        size_class = "large"
    elif source_files < 40 and source_lines < 4000:
        size_class = "small"
    elif source_files < 400 and source_lines < 40_000:
        size_class = "medium"
    else:
        size_class = "large"

    # Test framework hints from manifests/config files.
    if "pytest" in test_text_signals or _exists(
        root, "pytest.ini", "conftest.py", "noxfile.py", "tox.ini"
    ) or (python_manifest_text and "pytest" in python_manifest_text) or (
        (root / "pyproject.toml").exists()
        and "[tool.pytest" in (read_text(root / "pyproject.toml") or "")
    ):
        test_frameworks.append("pytest")
    if "unittest" in test_text_signals:
        test_frameworks.append("unittest")
    if package_data:
        scripts = package_data.get("scripts") if isinstance(package_data.get("scripts"), dict) else {}
        test_script = str(scripts.get("test", "")).lower() if scripts else ""
        for dep, label in (
            ("jest", "jest"),
            ("vitest", "vitest"),
            ("mocha", "mocha"),
            ("ava", "ava"),
            ("@playwright/test", "playwright"),
            ("playwright", "playwright"),
            ("cypress", "cypress"),
        ):
            if dep in node_deps or (dep in test_script and label not in test_frameworks):
                if label not in test_frameworks:
                    test_frameworks.append(label)
        if test_script and not any(
            name in test_frameworks for name in ("jest", "vitest", "mocha", "ava", "playwright", "cypress")
        ):
            test_frameworks.append("node test script")
    if ("Java" in languages) and any(
        text and re.search(r"junit|testng", text, re.I)
        for text in (
            read_text(root / "pom.xml"),
            read_text(root / "build.gradle"),
            read_text(root / "build.gradle.kts"),
        )
    ):
        test_frameworks.append("JUnit/TestNG")
    if ("C#/.NET" in languages) and any(
        text and re.search(r"xunit|nunit|mstest", text, re.I)
        for text in [read_text(path, 128_000) for path in sorted(root.glob("*.csproj"))]
        if text
    ):
        test_frameworks.append("xUnit/NUnit/MSTest")
    if "Go" in languages and any(rel.endswith("_test.go") for _, rel in walk.files):
        test_frameworks.append("go test")
    if "Rust" in languages and (
        rust_inline_tests
        or any(
            "tests" in rel.split("/")[:-1] or "test" in rel.split("/")[:-1]
            for _, rel in walk.files
        )
    ):
        test_frameworks.append("cargo test")

    risk = "medium" if (languages or frameworks or unsupported) else "low"
    high_signals = [label for label in reasons if label in _HIGH_RISK_SIGNALS]
    if high_signals:
        risk = "high"
    if SIGNAL_PAYMENTS in reasons and SIGNAL_AUTH in reasons:
        risk = "critical"

    if len(languages) > 1:
        app_type = "polyglot / multi-component"
    elif frameworks:
        app_type = "application using " + ", ".join(frameworks)
    elif languages:
        app_type = "software project"
    else:
        app_type = "unknown / documentation or mixed repository"

    limitations: list[str] = []
    if walk.stats.truncated:
        limitations.append("Source scan reached the file cap; metrics reflect only the scanned subset.")
    if walk.stats.skipped_large:
        limitations.append(
            f"{walk.stats.skipped_large} code file(s) exceeded the per-file size limit and were skipped."
        )
    if walk.stats.skipped_symlink:
        limitations.append(
            f"{walk.stats.skipped_symlink} symlink(s) were not followed during project inspection."
        )
    if unsupported:
        limitations.append(
            "Unsupported ecosystems detected ("
            + ", ".join(unsupported)
            + "); no built-in build/test tooling is configured for them."
        )

    return ProjectContext(
        languages=languages,
        frameworks=frameworks,
        app_type=app_type,
        infrastructure=infra,
        risk_level=risk,
        risk_reasons=reasons,
        detected_manifests=sorted(set(manifests)),
        lockfiles=locks,
        size_class=size_class,
        source_files=source_files,
        source_lines=source_lines,
        test_files=test_files,
        test_frameworks=sorted(set(test_frameworks)),
        external_integrations=sorted(integrations),
        handles_user_data=SIGNAL_PERSONAL_DATA in reasons,
        unsupported_stacks=unsupported,
        scan_truncated=walk.stats.truncated,
        scan_limitations=limitations,
    )


def _select_with_reasons(context: ProjectContext) -> list[tuple[str, str]]:
    chosen: list[tuple[str, str]] = []

    def add(rule_id: str, rationale: str) -> None:
        if not any(existing == rule_id for existing, _ in chosen):
            chosen.append((rule_id, rationale))

    baseline = (
        "repository-conventions-and-scope",
        "input-validation-and-error-handling",
        "tests-for-happy-and-failure-paths",
        "dependency-and-license-review",
        "evidence-based-reporting",
        "resource-management-and-error-path-review",
    )
    for rule_id in baseline:
        add(rule_id, "always selected baseline rule")

    for reason in context.risk_reasons:
        if reason == SIGNAL_AUTH:
            add("authentication-session-and-authorization-review", f"signal detected: {reason}")
        elif reason == SIGNAL_NETWORK:
            add(
                "network-exposure-cors-rate-limit-and-transport-review",
                f"signal detected: {reason}",
            )
        elif reason == SIGNAL_UPLOAD:
            add(
                "upload-parser-size-type-and-path-traversal-review",
                f"signal detected: {reason}",
            )
        elif reason == SIGNAL_CRYPTO:
            add(
                "cryptographic-primitives-key-storage-and-token-lifetime-review",
                f"signal detected: {reason}",
            )
        elif reason == SIGNAL_DB:
            add(
                "query-parameterization-migration-and-data-integrity-review",
                f"signal detected: {reason}",
            )
        elif reason == SIGNAL_SUBPROCESS:
            add(
                "command-injection-process-isolation-and-timeout-review",
                f"signal detected: {reason}",
            )
        elif reason == SIGNAL_PAYMENTS:
            add(
                "payment-integrity-idempotency-and-webhook-verification-review",
                f"signal detected: {reason}",
            )
        elif reason == SIGNAL_FILEPATH:
            add("file-access-and-path-traversal-review", f"signal detected: {reason}")
        elif reason == SIGNAL_TEMPLATE:
            add("template-rendering-and-output-encoding-review", f"signal detected: {reason}")
        elif reason == SIGNAL_EXTERNAL:
            add("external-integration-and-ssrf-review", f"signal detected: {reason}")
        elif reason == SIGNAL_PERSONAL_DATA:
            add("user-data-privacy-and-retention-review", f"signal detected: {reason}")

    if context.risk_level in {"high", "critical"}:
        add("trust-boundary-review", f"risk level is {context.risk_level}")
        add("secrets-and-configuration-review", f"risk level is {context.risk_level}")
        add("abuse-case-and-threat-review", f"risk level is {context.risk_level}")
    if SIGNAL_AUTH in context.risk_reasons and (
        SIGNAL_DB in context.risk_reasons or context.handles_user_data
    ):
        add(
            "multi-tenant-isolation-review",
            "authentication/authorization and data handling signals are both present",
        )
    if "Docker" in context.infrastructure or "Kubernetes/Helm" in context.infrastructure:
        add(
            "container-user-image-secret-and-network-policy-review",
            "container infrastructure detected",
        )
    if "GitHub Actions" in context.infrastructure:
        add("ci-permissions-pinning-and-untrusted-input-review", "CI workflow detected")
    if "Terraform" in context.infrastructure:
        add(
            "infrastructure-iam-state-and-public-exposure-review",
            "Terraform infrastructure detected",
        )
    if len(context.languages) > 1 or context.infrastructure:
        add(
            "architecture-module-boundaries-and-deployment-topology-review",
            "multiple languages or infrastructure detected",
        )
    if context.size_class != "small" or context.risk_level in {"high", "critical"}:
        add(
            "test-coverage-negative-and-regression-review",
            f"size={context.size_class}, risk={context.risk_level}",
        )
        add(
            "code-complexity-duplication-and-dead-code-review",
            f"size={context.size_class}, risk={context.risk_level}",
        )
        add(
            "regression-impact-and-dependency-graph-review",
            f"size={context.size_class}, risk={context.risk_level}",
        )
    return chosen


def select_rules(context: ProjectContext) -> list[str]:
    """Return selected rule identifiers for a project context."""
    return [rule_id for rule_id, _ in _select_with_reasons(context)]


def select_rule_details(context: ProjectContext) -> list[dict[str, str]]:
    """Return selected rules with human-readable metadata and rationale."""
    details: list[dict[str, str]] = []
    for rule_id, rationale in _select_with_reasons(context):
        meta = _RULE_CATALOG.get(rule_id, {})
        details.append(
            {
                "id": rule_id,
                "title": meta.get("title", rule_id),
                "category": meta.get("category", "general"),
                "reference": meta.get("reference", "SKILL.md"),
                "summary": meta.get("summary", ""),
                "rationale": rationale,
            }
        )
    return details


def build_rules_report(root: Path, context: ProjectContext | None = None) -> dict:
    context = context or inspect_project(root)
    return {
        "engine": "Forge Rules Engine",
        "version": VERSION,
        "context": asdict(context),
        "selected_rules": select_rules(context),
        "selected_rule_details": select_rule_details(context),
        "rule_catalog_size": len(_RULE_CATALOG),
        "limitations": [
            "Context detection is heuristic and may miss indirect or dynamically configured behavior.",
            "Selected rules are review guidance, not proof that each risk exists or has been eliminated.",
            "Risk signals are based on bounded pattern scanning of production source files and manifests.",
        ],
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Inspect a project and select adaptive Forge rules.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--json", type=Path, help="Write the rules report as JSON")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    report = build_rules_report(root)
    import json as _json

    text = _json.dumps(report, indent=2, ensure_ascii=False)
    print(text)
    if args.json:
        args.json.resolve().write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
