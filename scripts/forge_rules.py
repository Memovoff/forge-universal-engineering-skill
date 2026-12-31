#!/usr/bin/env python3
"""Project context and adaptive rule selection for Forge.

This module is intentionally heuristic: it selects review guidance, not a
formal threat model or proof that a project is safe.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "target", ".next", ".pytest_cache", "__pycache__"}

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


def _exists(root: Path, *names: str) -> bool:
    return any((root / name).exists() for name in names)


def inspect_project(root: Path) -> ProjectContext:
    languages: list[str] = []
    frameworks: list[str] = []
    infra: list[str] = []
    manifests: list[str] = []
    locks: list[str] = []
    reasons: list[str] = []

    checks = {
        "Python": ("pyproject.toml", "requirements.txt", "setup.py", "Pipfile"),
        "JavaScript/TypeScript": ("package.json", "tsconfig.json"),
        "C#/.NET": ("*.csproj", "*.sln"),
        "Java": ("pom.xml", "build.gradle", "build.gradle.kts"),
        "Go": ("go.mod",),
        "Rust": ("Cargo.toml",),
        "C/C++": ("CMakeLists.txt", "Makefile", "meson.build"),
    }
    for language, names in checks.items():
        matched = [name for name in names if (list(root.glob(name)) if "*" in name else (root / name).exists())]
        if matched:
            languages.append(language)
            manifests.extend(matched)

    lock_names = ("poetry.lock", "uv.lock", "Pipfile.lock", "requirements-lock.txt", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "Cargo.lock", "go.sum", "packages.lock.json", "pom.xml.lock", "gradle.lockfile")
    locks = [name for name in lock_names if (root / name).exists()]

    if _exists(root, "next.config.js", "next.config.mjs", "next.config.ts"): frameworks.append("Next.js")
    if _exists(root, "vite.config.js", "vite.config.ts", "vite.config.mjs"): frameworks.append("Vite")
    if _exists(root, "angular.json"): frameworks.append("Angular")
    if _exists(root, "nuxt.config.ts", "nuxt.config.js"): frameworks.append("Nuxt")
    if _exists(root, "manage.py"): frameworks.append("Django")
    if _exists(root, "alembic.ini"): frameworks.append("Alembic")
    if _exists(root, "Dockerfile", "docker-compose.yml", "compose.yaml", "compose.yml"): infra.append("Docker")
    if _exists(root, "k8s", "kubernetes", "helm"): infra.append("Kubernetes/Helm")
    if _exists(root, ".github/workflows"): infra.append("GitHub Actions")
    if _exists(root, "terraform", "main.tf") or list(root.glob("*.tf")): infra.append("Terraform")

    # Inspect a bounded set of source/config files for risk signals; never print file contents.
    import re
    needles = {
        "authentication or authorization": re.compile(r"\b(authenticate|authorize|login|logout|jwt|oauth|rbac|permission_required)\b|/auth(?:/|['\"])", re.I),
        "network-facing interfaces": re.compile(r"\b(FastAPI|Flask|Express|createServer|listen)\b|http\.server|grpc\.server", re.I),
        "file uploads or parsing": re.compile(r"\b(upload_file|UploadFile|FileStorage|multipart|multer|deserialize)\b|yaml\.load", re.I),
        "cryptography or token handling": re.compile(r"\b(bcrypt|argon2|fernet|cryptography|secret_key|access_token)\b", re.I),
        "database or schema migrations": re.compile(r"\b(alembic|prisma|sequelize|typeorm|sqlalchemy|migration)\b", re.I),
        "subprocess or command execution": re.compile(r"subprocess\.(run|Popen|call|check_call)|child_process|\b(spawn|exec)\s*\(", re.I),
        "payments or billing": re.compile(r"\b(stripe|payment_intent|checkout_session|billing_portal)\b", re.I),
    }
    scanned = 0
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
            continue
        relative_parts = path.relative_to(root).parts
        if path.name in {"forge_rules.py", "forge_static.py"} or (relative_parts and relative_parts[0].lower() in {"test", "tests"}):
            continue  # Rule definitions and test fixtures are not production behavior signals.
        if path.suffix.lower() not in {".py", ".js", ".jsx", ".ts", ".tsx", ".cs", ".java", ".go", ".rs", ".php", ".rb"}:
            continue
        try:
            if path.stat().st_size > 256_000:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            continue
        scanned += 1
        if scanned > 1500:
            break
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*")):
                continue
            for label, pattern in needles.items():
                if pattern.search(line) and label not in reasons:
                    reasons.append(label)

    if "authentication or authorization" in reasons or "cryptography or token handling" in reasons:
        risk = "high"
    elif any(x in reasons for x in ("network-facing interfaces", "file uploads or parsing", "database or schema migrations", "subprocess or command execution", "payments or billing")):
        risk = "high"
    elif languages or frameworks:
        risk = "medium"
    else:
        risk = "low"

    if "payments or billing" in reasons or "cryptography or token handling" in reasons:
        risk = "critical" if "payments or billing" in reasons and "authentication or authorization" in reasons else risk

    if len(languages) > 1:
        app_type = "polyglot / multi-component"
    elif frameworks:
        app_type = "application using " + ", ".join(frameworks)
    elif languages:
        app_type = "software project"
    else:
        app_type = "unknown / documentation or mixed repository"

    return ProjectContext(languages, frameworks, app_type, infra, risk, reasons, sorted(set(manifests)), locks)


def select_rules(context: ProjectContext) -> list[str]:
    rules = [
        "repository-conventions-and-scope",
        "input-validation-and-error-handling",
        "tests-for-happy-and-failure-paths",
        "dependency-and-license-review",
        "evidence-based-reporting",
    ]
    if context.risk_level in {"high", "critical"}:
        rules += ["trust-boundary-review", "secrets-and-configuration-review", "abuse-case-and-threat-review"]
    if "authentication or authorization" in context.risk_reasons:
        rules += ["authentication-session-and-authorization-review"]
    if "network-facing interfaces" in context.risk_reasons:
        rules += ["network-exposure-cors-rate-limit-and-transport-review"]
    if "file uploads or parsing" in context.risk_reasons:
        rules += ["upload-parser-size-type-and-path-traversal-review"]
    if "cryptography or token handling" in context.risk_reasons:
        rules += ["cryptographic-primitives-key-storage-and-token-lifetime-review"]
    if "database or schema migrations" in context.risk_reasons:
        rules += ["query-parameterization-migration-and-data-integrity-review"]
    if "subprocess or command execution" in context.risk_reasons:
        rules += ["command-injection-process-isolation-and-timeout-review"]
    if "payments or billing" in context.risk_reasons:
        rules += ["payment-integrity-idempotency-and-webhook-verification-review"]
    if "Docker" in context.infrastructure or "Kubernetes/Helm" in context.infrastructure:
        rules += ["container-user-image-secret-and-network-policy-review"]
    if "GitHub Actions" in context.infrastructure:
        rules += ["ci-permissions-pinning-and-untrusted-input-review"]
    if "Terraform" in context.infrastructure:
        rules += ["infrastructure-iam-state-and-public-exposure-review"]
    if len(context.languages) > 1 or context.infrastructure:
        rules += ["architecture-module-boundaries-and-deployment-topology-review"]
    return list(dict.fromkeys(rules))


def build_rules_report(root: Path) -> dict:
    context = inspect_project(root)
    return {
        "engine": "Forge Rules Engine",
        "version": "0.2.0",
        "context": asdict(context),
        "selected_rules": select_rules(context),
        "limitations": [
            "Context detection is heuristic and may miss indirect or dynamically configured behavior.",
            "Selected rules are review guidance, not proof that each risk exists or has been eliminated.",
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
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.json:
        args.json.resolve().write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
