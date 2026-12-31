#!/usr/bin/env python3
"""Validate the Forge package structure, metadata, and version synchronization."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "AGENTS.md",
    "pyproject.toml",
    ".gitignore",
    ".github/workflows/ci.yml",
    ".github/copilot-instructions.md",
    "config/forge.example.toml",
    "adapters/claude/CLAUDE.md",
    "adapters/cursor/forge.mdc",
    "adapters/copilot/copilot-instructions.md",
    "adapters/gemini/GEMINI.md",
    "adapters/generic/AGENTS.md",
    "templates/audit-report.md",
    "templates/engineering-report.md",
    "references/rules-engine.md",
    "references/static-audit.md",
    "references/architecture-review.md",
    "references/adaptive-profiles.md",
    "references/evidence-and-reports.md",
    ".agents/skills/forge/SKILL.md",
    ".agents/skills/forge/references/code-quality.md",
    ".agents/skills/forge/references/dependencies-and-supply-chain.md",
    ".agents/skills/forge/references/report-format.md",
    ".agents/skills/forge/references/risk-model.md",
    ".agents/skills/forge/references/security-review.md",
    ".agents/skills/forge/references/architecture-review.md",
    ".agents/skills/forge/references/testing-and-quality.md",
    ".agents/skills/forge/references/evidence-and-reporting.md",
    ".agents/skills/forge/references/languages/python.md",
    ".agents/skills/forge/references/languages/javascript-typescript.md",
    ".agents/skills/forge/references/languages/java.md",
    ".agents/skills/forge/references/languages/csharp.md",
    ".agents/skills/forge/references/languages/go.md",
    ".agents/skills/forge/references/languages/rust.md",
    ".agents/skills/forge/references/languages/c-cpp.md",
    "scripts/validate_skill.py",
    "scripts/forge_core.py",
    "scripts/forge_profiles.py",
    "scripts/forge_rules.py",
    "scripts/forge_static.py",
    "scripts/forge_architecture.py",
    "scripts/forge_testing.py",
    "scripts/forge_quality.py",
    "scripts/forge_regression.py",
    "scripts/forge_security_intel.py",
    "scripts/forge_evidence.py",
    "scripts/forge_report.py",
    "scripts/forge_audit.py",
    "tests/test_validate_skill.py",
    "tests/test_core.py",
    "tests/test_rules_profiles.py",
    "tests/test_static.py",
    "tests/test_architecture.py",
    "tests/test_testing_quality.py",
    "tests/test_regression.py",
    "tests/test_audit_e2e.py",
    "tests/test_security_report.py",
]


def _read(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8")


def _version_checks(root: Path, errors: list[str]) -> str | None:
    try:
        pyproject = _read(root, "pyproject.toml")
    except OSError:
        return None
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject)
    if not match:
        errors.append("pyproject.toml is missing a project version")
        return None
    version = match.group(1)
    try:
        core = _read(root, "scripts/forge_core.py")
    except OSError:
        return version
    core_match = re.search(r'(?m)^VERSION\s*=\s*"([^"]+)"', core)
    if not core_match:
        errors.append("scripts/forge_core.py is missing VERSION")
    elif core_match.group(1) != version:
        errors.append(
            f"Version mismatch: pyproject.toml={version} but scripts/forge_core.py={core_match.group(1)}"
        )
    try:
        changelog = _read(root, "CHANGELOG.md")
        if not re.search(rf"(?m)^##\s+{re.escape(version)}\b", changelog):
            errors.append(f"CHANGELOG.md has no '## {version}' section")
    except OSError:
        pass
    try:
        readme = _read(root, "README.md")
        if version not in readme:
            errors.append(f"README.md does not mention the current version {version}")
    except OSError:
        pass
    return version


def validate_package(root: Path = ROOT) -> tuple[list[str], list[str]]:
    """Return ``(errors, warnings)`` for a Forge package tree."""
    root = Path(root).resolve()
    errors: list[str] = []
    warnings: list[str] = []

    for rel in REQUIRED_FILES:
        if not (root / rel).is_file():
            errors.append(f"Missing required file: {rel}")

    skill = root / ".agents" / "skills" / "forge" / "SKILL.md"
    if skill.is_file():
        content = skill.read_text(encoding="utf-8")
        if not content.startswith("---\n"):
            errors.append("SKILL.md must start with YAML frontmatter")
        else:
            end = content.find("\n---\n", 4)
            if end < 0:
                errors.append("SKILL.md frontmatter closing delimiter not found")
            else:
                front = content[4:end]
                for field in ("name:", "description:"):
                    if not re.search(rf"(?m)^{re.escape(field)}\s*\S", front):
                        errors.append(f"SKILL.md frontmatter missing {field[:-1]}")
                if len(content.splitlines()) > 500:
                    errors.append("SKILL.md exceeds 500 lines; move detail to references")

    license_path = root / "LICENSE"
    if license_path.is_file():
        license_text = license_path.read_text(encoding="utf-8")
        if "MIT License" not in license_text or "Permission is hereby granted" not in license_text:
            errors.append("LICENSE does not contain the expected MIT license text")

    version = _version_checks(root, errors)

    # Adapter guidance must stay consistent and point to the canonical skill.
    copilot_adapter = root / "adapters" / "copilot" / "copilot-instructions.md"
    copilot_repo = root / ".github" / "copilot-instructions.md"
    if copilot_adapter.is_file() and copilot_repo.is_file():
        if copilot_adapter.read_text(encoding="utf-8") != copilot_repo.read_text(encoding="utf-8"):
            errors.append(
                "adapters/copilot/copilot-instructions.md and .github/copilot-instructions.md differ"
            )
    for rel in (
        "adapters/claude/CLAUDE.md",
        "adapters/cursor/forge.mdc",
        "adapters/copilot/copilot-instructions.md",
        "adapters/gemini/GEMINI.md",
        "adapters/generic/AGENTS.md",
    ):
        path = root / rel
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            if "SKILL.md" not in text and ".agents/skills/forge" not in text:
                errors.append(f"{rel} does not reference the canonical Forge skill")

    # Compile every Python file in the package.
    for folder in ("scripts", "tests"):
        directory = root / folder
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.py")):
            try:
                compile(path.read_text(encoding="utf-8"), str(path), "exec", dont_inherit=True)
            except (SyntaxError, ValueError) as exc:
                errors.append(f"Python syntax error in {path.relative_to(root)}: {exc}")

    # Validate example TOML when the parser is available (Python 3.11+).
    config_path = root / "config" / "forge.example.toml"
    if config_path.is_file():
        try:
            import tomllib
        except ImportError:
            tomllib = None  # type: ignore[assignment]
        if tomllib is not None:
            try:
                tomllib.loads(config_path.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError as exc:
                errors.append(f"config/forge.example.toml is not valid TOML: {exc}")

    if not errors and version:
        warnings.append(f"Validated package version {version}")
    return errors, warnings


def main() -> int:
    root = ROOT
    errors, warnings = validate_package(root)
    if errors:
        print("Forge package validation: FAILED")
        for item in errors:
            print(f"- {item}")
        return 1
    print("Forge package validation: PASS")
    for item in warnings:
        print(item)
    print(f"Canonical skill: {(root / '.agents' / 'skills' / 'forge' / 'SKILL.md').relative_to(root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
