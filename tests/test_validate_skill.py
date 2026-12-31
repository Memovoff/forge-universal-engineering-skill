"""Smoke tests for the Forge package validator."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def test_package_validator_passes():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "validate_skill.py")],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_rules_engine_detects_high_risk_signals(tmp_path):
    from scripts.forge_rules import inspect_project, select_rules

    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    (tmp_path / "server.ts").write_text("const token = process.env.ACCESS_TOKEN;\napp.post('/upload', handler);", encoding="utf-8")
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
