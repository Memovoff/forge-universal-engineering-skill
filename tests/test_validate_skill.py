"""Tests for the Forge package validator and package metadata."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_package_validator_passes():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "validate_skill.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout


def test_rules_engine_detects_high_risk_signals(tmp_path):
    from scripts.forge_rules import inspect_project, select_rules

    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    (tmp_path / "server.ts").write_text(
        "const token = process.env.ACCESS_TOKEN;\napp.post('/upload', handler);", encoding="utf-8"
    )
    context = inspect_project(tmp_path)
    assert context.languages
    assert context.risk_level == "high"
    assert "trust-boundary-review" in select_rules(context)


def test_static_scan_redacts_secret_values(tmp_path):
    from scripts.forge_static import findings_as_dicts

    prefix, suffix = "sk_live_example_", "secret_value_123"
    payload = f'API_KEY = "{prefix}{suffix}"\n'  # forge:ignore SECRET001 (synthetic fixture)
    (tmp_path / "settings.py").write_text(payload, encoding="utf-8")
    findings = findings_as_dicts(tmp_path)
    assert any(item["rule_id"] == "SECRET001" for item in findings)
    assert "sk_live_example_secret_value_123" not in str(findings)


def _copy_package(tmp_path: Path) -> Path:
    destination = tmp_path / "forge"
    shutil.copytree(
        ROOT,
        destination,
        ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "*.pyc", ".ruff_cache"),
    )
    return destination


def test_validator_detects_missing_files_and_version_mismatch(tmp_path):
    from scripts.validate_skill import validate_package

    errors, _ = validate_package(ROOT)
    assert errors == []

    missing = _copy_package(tmp_path / "missing")
    (missing / "scripts" / "forge_core.py").unlink()
    errors, _ = validate_package(missing)
    assert any("Missing required file: scripts/forge_core.py" in item for item in errors)

    mismatch = _copy_package(tmp_path / "mismatch")
    pyproject = mismatch / "pyproject.toml"
    pyproject.write_text(
        pyproject.read_text(encoding="utf-8").replace('version = "0.3.1"', 'version = "9.9.9"'),
        encoding="utf-8",
    )
    errors, _ = validate_package(mismatch)
    assert any("Version mismatch" in item for item in errors)
    assert any("CHANGELOG.md has no" in item for item in errors)
    assert any("README.md does not mention" in item for item in errors)


def test_validator_detects_adapter_divergence_and_bad_frontmatter(tmp_path):
    from scripts.validate_skill import validate_package

    adapter = _copy_package(tmp_path / "adapter")
    path = adapter / "adapters" / "copilot" / "copilot-instructions.md"
    path.write_text(path.read_text(encoding="utf-8") + "\nextra local rule\n", encoding="utf-8")
    errors, _ = validate_package(adapter)
    assert any("copilot-instructions.md" in item and "differ" in item for item in errors)

    front = _copy_package(tmp_path / "front")
    skill = front / ".agents" / "skills" / "forge" / "SKILL.md"
    content = skill.read_text(encoding="utf-8").replace("---\n", "", 1)
    skill.write_text(content, encoding="utf-8")
    errors, _ = validate_package(front)
    assert any("frontmatter" in item for item in errors)

    syntax = _copy_package(tmp_path / "syntax")
    (syntax / "scripts" / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    errors, _ = validate_package(syntax)
    assert any("Python syntax error" in item for item in errors)


def test_version_synchronization_in_real_repository():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    core = (ROOT / "scripts" / "forge_core.py").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    skill = (ROOT / ".agents" / "skills" / "forge" / "SKILL.md").read_text(encoding="utf-8")
    config = (ROOT / "config" / "forge.example.toml").read_text(encoding="utf-8")
    assert 'version = "0.3.1"' in pyproject
    assert 'VERSION = "0.3.1"' in core
    assert "## 0.3.1" in changelog
    assert "0.3.1" in readme
    assert 'version: "0.3.1"' in skill
    assert 'version = "0.3.1"' in config
    assert "MIT License" in (ROOT / "LICENSE").read_text(encoding="utf-8")


def test_example_config_is_valid_toml():
    tomllib = pytest.importorskip("tomllib")
    content = (ROOT / "config" / "forge.example.toml").read_text(encoding="utf-8")
    parsed = tomllib.loads(content)
    assert "forge" in parsed
    assert "audit" in parsed
