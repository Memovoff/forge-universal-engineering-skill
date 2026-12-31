#!/usr/bin/env python3
"""Validate the Forge repository or a self-contained installed skill bundle."""

from __future__ import annotations

import re
import sys
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from sync_skill_bundle import check_bundle  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SKILL_REL = Path(".agents/skills/forge")

SKILL_REFERENCE_FILES = [
    "references/code-quality.md",
    "references/dependencies-and-supply-chain.md",
    "references/report-format.md",
    "references/risk-model.md",
    "references/security-review.md",
    "references/architecture-review.md",
    "references/testing-and-quality.md",
    "references/evidence-and-reporting.md",
    "references/adaptive-profiles.md",
    "references/rules-engine.md",
    "references/static-audit.md",
    "references/languages/python.md",
    "references/languages/javascript-typescript.md",
    "references/languages/java.md",
    "references/languages/csharp.md",
    "references/languages/go.md",
    "references/languages/rust.md",
    "references/languages/c-cpp.md",
]

SCRIPT_FILES = [
    "scripts/validate_skill.py",
    "scripts/sync_skill_bundle.py",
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
]

SKILL_REQUIRED_FILES = [
    "SKILL.md",
    "LICENSE",
    "config/forge.example.toml",
    "templates/audit-report.md",
    "templates/engineering-report.md",
    *SKILL_REFERENCE_FILES,
    *SCRIPT_FILES,
]

REPO_REQUIRED_FILES = [
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "AGENTS.md",
    "pyproject.toml",
    ".gitignore",
    ".gitattributes",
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
    *[f"{SKILL_REL.as_posix()}/{rel}" for rel in SKILL_REQUIRED_FILES],
    "scripts/validate_skill.py",
    "scripts/sync_skill_bundle.py",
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
    "tests/test_skill_bundle.py",
    "tests/test_core.py",
    "tests/test_rules_profiles.py",
    "tests/test_static.py",
    "tests/test_architecture.py",
    "tests/test_testing_quality.py",
    "tests/test_regression.py",
    "tests/test_audit_e2e.py",
    "tests/test_security_report.py",
]

_PATH_REFERENCE_RE = re.compile(
    r"(?:references/[A-Za-z0-9_./-]+\.md|scripts/[A-Za-z0-9_./-]+\.py|"
    r"templates/[A-Za-z0-9_./-]+\.md|config/[A-Za-z0-9_./-]+\.toml)"
)


def _read(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8")


def _detect_mode(root: Path) -> str:
    if (root / "pyproject.toml").is_file() and (root / SKILL_REL / "SKILL.md").is_file():
        return "repository"
    if (
        (root / "SKILL.md").is_file()
        and (root / "scripts").is_dir()
        and (root / "references").is_dir()
    ):
        return "skill"
    return "repository"


def _frontmatter_version(front: str) -> str | None:
    metadata_match = re.search(r"(?ms)^metadata:\s*\n((?:[ \t]+.*(?:\n|$))+)", front)
    if not metadata_match:
        return None
    version_match = re.search(
        r"(?m)^[ \t]+version:\s*[\"']?([^\"'\s#]+)[\"']?",
        metadata_match.group(1),
    )
    return version_match.group(1) if version_match else None


def _check_toml(path: Path, label: str, errors: list[str]) -> None:
    if not path.is_file():
        return
    try:
        import tomllib
    except ImportError:
        tomllib = None  # type: ignore[assignment]
    if tomllib is None:
        return
    try:
        tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        errors.append(f"{label} is not valid TOML: {exc}")


def _config_version(path: Path) -> str | None:
    if not path.is_file():
        return None
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def _compile_python_directory(directory: Path, label_root: Path, errors: list[str]) -> None:
    if not directory.is_dir():
        return
    for path in sorted(directory.glob("*.py")):
        try:
            compile(path.read_text(encoding="utf-8"), str(path), "exec", dont_inherit=True)
        except (SyntaxError, ValueError) as exc:
            try:
                shown = path.relative_to(label_root)
            except ValueError:
                shown = path
            errors.append(f"Python syntax error in {shown}: {exc}")


def _check_skill_tree(
    skill_root: Path,
    expected_version: str | None,
    errors: list[str],
    *,
    mode: str,
) -> str | None:
    for rel in SKILL_REQUIRED_FILES:
        target = skill_root / rel
        if not target.is_file():
            if mode == "skill":
                errors.append(f"Missing required file: {rel}")
            else:
                errors.append(f"Missing required file: {(SKILL_REL / rel).as_posix()}")

    skill_md = skill_root / "SKILL.md"
    frontmatter_version: str | None = None
    if skill_md.is_file():
        content = skill_md.read_text(encoding="utf-8")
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
                frontmatter_version = _frontmatter_version(front)
                if not frontmatter_version:
                    errors.append("SKILL.md frontmatter metadata.version is missing")
                elif expected_version and frontmatter_version != expected_version:
                    errors.append(
                        f"Version mismatch: SKILL.md metadata.version={frontmatter_version} "
                        f"but expected {expected_version}"
                    )
                if len(content.splitlines()) > 500:
                    errors.append("SKILL.md exceeds 500 lines; move detail to references")
        # Every path referenced by the skill's own docs must exist in the skill tree.
        for markdown in [skill_md, *sorted((skill_root / "references").rglob("*.md"))]:
            if not markdown.is_file():
                continue
            text = markdown.read_text(encoding="utf-8")
            for match in sorted(set(_PATH_REFERENCE_RE.findall(text))):
                if not (skill_root / match).is_file():
                    errors.append(
                        f"{markdown.relative_to(skill_root).as_posix()} references missing path: {match}"
                    )

    license_path = skill_root / "LICENSE"
    if license_path.is_file():
        license_text = license_path.read_text(encoding="utf-8")
        if "MIT License" not in license_text or "Permission is hereby granted" not in license_text:
            errors.append("LICENSE does not contain the expected MIT license text")

    _check_toml(skill_root / "config" / "forge.example.toml", "config/forge.example.toml", errors)
    _compile_python_directory(skill_root / "scripts", skill_root, errors)
    return frontmatter_version


def _repo_version_checks(
    root: Path,
    skill_frontmatter_version: str | None,
    errors: list[str],
) -> str | None:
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
        core = ""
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
    config_version = _config_version(root / "config" / "forge.example.toml")
    if config_version is not None and config_version != version:
        errors.append(
            f"Version mismatch: config/forge.example.toml={config_version} but expected {version}"
        )
    if skill_frontmatter_version and skill_frontmatter_version != version:
        errors.append(
            f"Version mismatch: SKILL.md metadata.version={skill_frontmatter_version} "
            f"but pyproject.toml={version}"
        )
    return version


def _skill_version_checks(skill_root: Path, version: str | None, errors: list[str]) -> str | None:
    if not version:
        return None
    core_path = skill_root / "scripts" / "forge_core.py"
    if core_path.is_file():
        core_match = re.search(
            r'(?m)^VERSION\s*=\s*"([^"]+)"', core_path.read_text(encoding="utf-8")
        )
        if not core_match:
            errors.append("scripts/forge_core.py is missing VERSION")
        elif core_match.group(1) != version:
            errors.append(
                f"Version mismatch: SKILL.md metadata.version={version} "
                f"but scripts/forge_core.py={core_match.group(1)}"
            )
    config_version = _config_version(skill_root / "config" / "forge.example.toml")
    if config_version is not None and config_version != version:
        errors.append(
            f"Version mismatch: config/forge.example.toml={config_version} but SKILL.md={version}"
        )
    return version


def validate_package(root: Path = ROOT) -> tuple[list[str], list[str]]:
    """Return ``(errors, warnings)`` for a repository or installed skill tree."""
    root = Path(root).resolve()
    mode = _detect_mode(root)
    errors: list[str] = []
    warnings: list[str] = []

    if mode == "skill":
        skill_root = root
        frontmatter_version = _check_skill_tree(skill_root, None, errors, mode="skill")
        version = _skill_version_checks(skill_root, frontmatter_version, errors)
    else:
        skill_root = root / SKILL_REL
        for rel in REPO_REQUIRED_FILES:
            if not (root / rel).is_file():
                errors.append(f"Missing required file: {rel}")
        frontmatter_version = _check_skill_tree(skill_root, None, errors, mode="repository")
        version = _repo_version_checks(root, frontmatter_version, errors)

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

        errors.extend(check_bundle(root))
        _compile_python_directory(root / "scripts", root, errors)
        _compile_python_directory(root / "tests", root, errors)
        _check_toml(root / "config" / "forge.example.toml", "config/forge.example.toml", errors)

    if not errors and version:
        warnings.append(f"Validated package version {version}")
    return errors, warnings


def main() -> int:
    root = ROOT
    mode = _detect_mode(root)
    errors, warnings = validate_package(root)
    if errors:
        print("Forge package validation: FAILED")
        for item in errors:
            print(f"- {item}")
        return 1
    print("Forge package validation: PASS")
    for item in warnings:
        print(item)
    if mode == "skill":
        print(f"Installed skill root: {root}")
    else:
        print(f"Canonical skill: {(root / SKILL_REL / 'SKILL.md').relative_to(root)}")
        print("Bundled skill copy: synchronized")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
