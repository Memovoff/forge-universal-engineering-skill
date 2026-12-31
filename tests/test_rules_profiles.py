"""Tests for project context detection, rules, and adaptive profiles."""
from __future__ import annotations

from pathlib import Path

from scripts.forge_profiles import (
    PROFILE_ORDER,
    get_policy,
    policy_as_dict,
    recommend_profile,
    resolve_profile,
)
from scripts.forge_rules import (
    SIGNAL_AUTH,
    SIGNAL_EXTERNAL,
    SIGNAL_PAYMENTS,
    build_rules_report,
    inspect_project,
    select_rule_details,
    select_rules,
)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_detects_python_project_and_test_framework(tmp_path: Path):
    _write(tmp_path / "pyproject.toml", "[project]\nname='demo'\n[tool.pytest.ini_options]\n")
    _write(tmp_path / "app.py", "def add(a, b):\n    return a + b\n")
    _write(tmp_path / "tests" / "test_app.py", "import pytest\nfrom app import add\n")
    context = inspect_project(tmp_path)
    assert "Python" in context.languages
    assert "pytest" in context.test_frameworks
    assert context.test_files == 1
    assert context.size_class == "small"
    assert context.risk_level in {"medium", "high"}
    assert context.source_files == 1


def test_test_files_do_not_raise_production_risk(tmp_path: Path):
    _write(tmp_path / "pyproject.toml", "[project]\nname='demo'\n")
    _write(tmp_path / "app.py", "def run():\n    return 1\n")
    _write(tmp_path / "tests" / "test_security.py", "API_KEY = '" + "a" * 24 + "'\nstripe payment login\n")
    context = inspect_project(tmp_path)
    assert context.risk_level in {"low", "medium"}
    assert SIGNAL_AUTH not in context.risk_reasons
    assert SIGNAL_PAYMENTS not in context.risk_reasons


def test_risk_escalates_for_auth_and_payments(tmp_path: Path):
    _write(tmp_path / "package.json", '{"name": "demo", "dependencies": {"stripe": "1.0.0"}}')
    _write(
        tmp_path / "server.js",
        "app.post('/login', login);\nconst token = access_token;\nconst charge = stripe.payment_intent;\n",
    )
    context = inspect_project(tmp_path)
    assert SIGNAL_AUTH in context.risk_reasons
    assert SIGNAL_PAYMENTS in context.risk_reasons
    assert context.risk_level == "critical"
    rules = select_rules(context)
    assert "trust-boundary-review" in rules
    assert "authentication-session-and-authorization-review" in rules
    assert "payment-integrity-idempotency-and-webhook-verification-review" in rules
    details = select_rule_details(context)
    assert any(item["id"] == "trust-boundary-review" and item["rationale"] for item in details)


def test_external_integrations_detected(tmp_path: Path):
    _write(tmp_path / "requirements.txt", "requests\n")
    _write(tmp_path / "client.py", "import requests\n\ndef fetch():\n    return requests.get('https://example.test')\n")
    context = inspect_project(tmp_path)
    assert "http-client" in context.external_integrations
    assert SIGNAL_EXTERNAL in context.risk_reasons
    assert context.risk_level == "high"


def test_personal_data_and_multi_tenant_rule(tmp_path: Path):
    _write(tmp_path / "pyproject.toml", "[project]\nname='demo'\n")
    _write(
        tmp_path / "app.py",
        "import sqlite3\n\ndef login(email, password):\n    authorize(password)\n    return email\n",
    )
    context = inspect_project(tmp_path)
    assert context.handles_user_data is True
    assert SIGNAL_AUTH in context.risk_reasons
    rules = select_rules(context)
    assert "user-data-privacy-and-retention-review" in rules
    # No database signal without migration-ish tokens; rule should require auth + data-ish context.
    assert "repository-conventions-and-scope" in rules


def test_unsupported_stack_is_reported_not_silently_ignored(tmp_path: Path):
    _write(tmp_path / "composer.json", "{}")
    _write(tmp_path / "index.php", "<?php echo $_GET['x']; ?>\n")
    context = inspect_project(tmp_path)
    assert "PHP" in context.unsupported_stacks
    assert context.languages == []
    assert any("Unsupported ecosystems" in item for item in context.scan_limitations)
    report = build_rules_report(tmp_path)
    assert report["version"] == "0.3.0"
    assert report["selected_rule_details"]
    assert report["rule_catalog_size"] >= 20


def test_rules_report_accepts_precomputed_context(tmp_path: Path):
    _write(tmp_path / "pyproject.toml", "[project]\nname='demo'\n")
    context = inspect_project(tmp_path)
    report = build_rules_report(tmp_path, context)
    assert report["context"]["languages"] == ["Python"]


def test_size_classes(tmp_path: Path):
    _write(tmp_path / "pyproject.toml", "[project]\nname='demo'\n")
    _write(tmp_path / "a.py", "x = 1\n")
    assert inspect_project(tmp_path).size_class == "small"
    for index in range(45):
        _write(tmp_path / f"mod_{index}.py", "x = 1\n")
    assert inspect_project(tmp_path).size_class == "medium"


def test_profile_policies_really_differ():
    quick = get_policy("quick")
    standard = get_policy("standard")
    full = get_policy("full")
    critical = get_policy("critical")
    assert PROFILE_ORDER == ("quick", "standard", "full", "critical")
    assert quick["checks"]["typecheck"] == "off"
    assert quick["checks"]["security_scanners"] == "off"
    assert quick["checks"]["dependency_audit"] == "off"
    assert standard["checks"]["typecheck"] == "configured"
    assert standard["checks"]["dependency_audit"] == "changed"
    assert full["checks"]["typecheck"] == "available"
    assert full["checks"]["security_scanners"] == "available"
    assert full["checks"]["dependency_audit"] == "always"
    assert critical["checks"]["security_scanners"] == "extended"
    assert quick["analysis"]["quality"] == "off"
    assert standard["analysis"]["quality"] == "basic"
    assert full["analysis"]["quality"] == "full"
    assert critical["analysis"]["quality"] == "strict"
    assert full["quality_thresholds"]["function_lines"] < standard["quality_thresholds"]["function_lines"]
    assert critical["quality_thresholds"]["complexity"] < full["quality_thresholds"]["complexity"]
    assert policy_as_dict("quick")["name"] == "quick"


def test_recommend_profile_modes():
    small_low = {"risk_level": "medium", "size_class": "small", "languages": ["Python"], "infrastructure": [], "risk_reasons": []}
    profile, reasons = recommend_profile(small_low)
    assert profile == "quick" and reasons
    medium = {"risk_level": "medium", "size_class": "medium", "languages": ["Python"], "infrastructure": [], "risk_reasons": []}
    assert recommend_profile(medium)[0] == "standard"
    high = {"risk_level": "high", "size_class": "small", "languages": ["Python"], "infrastructure": [], "risk_reasons": [SIGNAL_AUTH]}
    assert recommend_profile(high)[0] == "full"
    critical = {"risk_level": "critical", "size_class": "small", "languages": ["Python"], "infrastructure": [], "risk_reasons": []}
    assert recommend_profile(critical)[0] == "critical"
    large = {"risk_level": "medium", "size_class": "large", "languages": ["Python"], "infrastructure": [], "risk_reasons": []}
    assert recommend_profile(large)[0] == "full"
    polyglot = {"risk_level": "medium", "size_class": "small", "languages": ["Python", "Go"], "infrastructure": [], "risk_reasons": []}
    assert recommend_profile(polyglot)[0] == "full"
    infra = {"risk_level": "medium", "size_class": "small", "languages": ["Python"], "infrastructure": ["Docker"], "risk_reasons": []}
    assert recommend_profile(infra)[0] == "full"


def test_recommend_profile_uses_change_scope():
    base = {"risk_level": "medium", "size_class": "small", "languages": ["Python"], "infrastructure": [], "risk_reasons": []}
    high_change = {"available": True, "risk_level": "high", "summary": {"total": 2}}
    profile, reasons = recommend_profile(base, high_change)
    assert profile == "full"
    assert any("regression risk" in reason for reason in reasons)
    critical_change = {"available": True, "risk_level": "critical", "summary": {"total": 2}}
    assert recommend_profile(base, critical_change)[0] == "critical"
    small_change = {"available": True, "risk_level": "low", "summary": {"total": 1}}
    assert recommend_profile(base, small_change)[0] == "quick"


def test_resolve_profile_explicit_and_auto():
    small = {"risk_level": "medium", "size_class": "small", "languages": ["Python"], "infrastructure": [], "risk_reasons": []}
    auto = resolve_profile("auto", small)
    assert auto["auto"] is True and auto["profile"] == "quick"
    explicit = resolve_profile("full", small)
    assert explicit["auto"] is False and explicit["profile"] == "full"
    assert "explicitly requested" in explicit["reasons"][0]
