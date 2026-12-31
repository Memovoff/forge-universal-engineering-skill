"""Tests for the self-contained installed-skill bundle."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from scripts.sync_skill_bundle import check_bundle
from scripts.validate_skill import validate_package

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / ".agents" / "skills" / "forge"


def _copy_project(tmp_path: Path) -> Path:
    destination = tmp_path / "forge"
    shutil.copytree(
        ROOT,
        destination,
        ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "*.pyc", ".ruff_cache"),
    )
    return destination


def test_repository_bundle_is_synchronized():
    assert check_bundle(ROOT) == []
    errors, warnings = validate_package(ROOT)
    assert errors == []
    assert any("0.3.1" in item for item in warnings)


def test_installed_skill_is_self_contained_and_valid():
    for rel in (
        "SKILL.md",
        "LICENSE",
        "config/forge.example.toml",
        "templates/audit-report.md",
        "templates/engineering-report.md",
        "scripts/forge_audit.py",
        "scripts/validate_skill.py",
        "scripts/sync_skill_bundle.py",
        "references/adaptive-profiles.md",
        "references/rules-engine.md",
        "references/static-audit.md",
    ):
        assert (SKILL_DIR / rel).is_file(), rel
    errors, warnings = validate_package(SKILL_DIR)
    assert errors == []
    assert any("0.3.1" in item for item in warnings)

    result = subprocess.run(
        [sys.executable, str(SKILL_DIR / "scripts" / "validate_skill.py")],
        cwd=str(SKILL_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Forge package validation: PASS" in result.stdout
    assert "Installed skill root" in result.stdout


def test_bundled_toolkit_runs_directly_from_skill_directory(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (project / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            str(SKILL_DIR / "scripts" / "forge_audit.py"),
            "--root",
            str(project),
            "--profile",
            "quick",
            "--list",
        ],
        cwd=str(SKILL_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Forge audit | profile=quick" in result.stdout
    assert "Selected checks" in result.stdout


def test_validator_detects_bundle_drift_and_stale_files(tmp_path: Path):
    project = _copy_project(tmp_path)
    bundled_core = project / ".agents" / "skills" / "forge" / "scripts" / "forge_core.py"
    bundled_core.write_text(
        bundled_core.read_text(encoding="utf-8") + "\n# local drift\n", encoding="utf-8"
    )
    errors, _ = validate_package(project)
    assert any("out of sync" in item and "forge_core.py" in item for item in errors)

    project2 = _copy_project(tmp_path / "second")
    stale = project2 / ".agents" / "skills" / "forge" / "scripts" / "stale.py"
    stale.write_text("x = 1\n", encoding="utf-8")
    errors2 = check_bundle(project2)
    assert any("Unexpected stale bundled file" in item for item in errors2)


def test_validator_detects_skill_metadata_version_and_link_errors(tmp_path: Path):
    skill_copy = tmp_path / "skill"
    shutil.copytree(SKILL_DIR, skill_copy)
    skill_md = skill_copy / "SKILL.md"
    original = skill_md.read_text(encoding="utf-8")

    skill_md.write_text(original.replace('version: "0.3.1"', 'version: "9.9.9"'), encoding="utf-8")
    errors, _ = validate_package(skill_copy)
    assert any("SKILL.md metadata.version=9.9.9" in item for item in errors)
    assert any("forge_core.py=0.3.1" in item for item in errors)

    skill_md.write_text(original.replace("metadata:\n  version: \"0.3.1\"\n", ""), encoding="utf-8")
    errors, _ = validate_package(skill_copy)
    assert any("metadata.version is missing" in item for item in errors)

    skill_md.write_text(original + "\nSee `references/missing-guide.md`.\n", encoding="utf-8")
    errors, _ = validate_package(skill_copy)
    assert any("missing path: references/missing-guide.md" in item for item in errors)


def test_sync_bundle_check_cli_passes_and_detects_drift(tmp_path: Path):
    ok = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "sync_skill_bundle.py"), "--check"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "Forge skill bundle check: PASS" in ok.stdout

    project = _copy_project(tmp_path)
    (project / "templates" / "audit-report.md").write_text("changed source\n", encoding="utf-8")
    failed = subprocess.run(
        [sys.executable, str(project / "scripts" / "sync_skill_bundle.py"), "--check"],
        cwd=str(project),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert failed.returncode == 1
    assert "Forge skill bundle check: FAILED" in failed.stdout
    assert "out of sync" in failed.stdout
