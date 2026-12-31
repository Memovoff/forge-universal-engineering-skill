"""Tests for security intelligence, report safety, and Forge self-safety."""
from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

from scripts.forge_report import build_audit_markdown
from scripts.forge_rules import (
    SIGNAL_AUTH,
    SIGNAL_DB,
    SIGNAL_EXTERNAL,
    SIGNAL_NETWORK,
    SIGNAL_PAYMENTS,
    SIGNAL_PERSONAL_DATA,
    SIGNAL_SUBPROCESS,
)
from scripts.forge_security_intel import build_security_review

REPO_ROOT = Path(__file__).resolve().parents[1]


def _context(**overrides):
    values = {
        "risk_reasons": [
            SIGNAL_NETWORK,
            SIGNAL_AUTH,
            SIGNAL_DB,
            SIGNAL_PERSONAL_DATA,
            SIGNAL_PAYMENTS,
            SIGNAL_EXTERNAL,
            SIGNAL_SUBPROCESS,
        ],
        "external_integrations": ["stripe", "http-client"],
        "infrastructure": ["Docker"],
        "detected_manifests": ["pyproject.toml"],
        "lockfiles": ["uv.lock"],
        "unsupported_stacks": [],
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _static(**overrides):
    values = {
        "executed": True,
        "findings": [
            {
                "rule_id": "SECRET001",
                "severity": "high",
                "confidence": "medium",
                "category": "secrets",
                "path": "api/auth.py",
                "line": 12,
                "message": "Possible hard-coded credential.",
            },
            {
                "rule_id": "PYSEC004",
                "severity": "high",
                "confidence": "medium",
                "category": "injection",
                "path": "jobs/run.py",
                "line": 4,
                "message": "Subprocess uses shell=True.",
            },
            {
                "rule_id": "TLS001",
                "severity": "high",
                "confidence": "high",
                "category": "transport",
                "path": "client.py",
                "line": 8,
                "message": "TLS verification disabled.",
            },
        ],
    }
    values.update(overrides)
    return values


def test_security_review_maps_areas_and_evidence(tmp_path: Path):
    records = [
        {"id": "EV-001", "name": "pip-audit", "category": "dependencies", "status": "PASS", "skip_reason": ""},
        {"id": "EV-002", "name": "Bandit", "category": "security-scanner", "status": "FAIL", "skip_reason": ""},
    ]
    review = build_security_review(tmp_path, _context(), _static(), records)
    assert "confirmed vulnerabilities" in review["classification_policy"]
    boundary_names = " ".join(item["name"] for item in review["trust_boundaries"])
    assert "Network edge" in boundary_names
    assert "Authentication" in boundary_names
    assert "Payment" in boundary_names
    assert "Outbound network" in boundary_names
    areas = {item["id"]: item for item in review["areas"]}
    assert len(areas) == 11
    assert areas["multi_user_isolation"]["applicable"] is True
    assert areas["multi_user_isolation"]["manual_review_required"] is True
    assert areas["multi_user_isolation"]["status"] == "manual-review-required"
    assert areas["dependencies"]["status"] == "automated-check-passed"
    assert areas["dependencies"]["manual_review_required"] is True
    assert any("SECRET001" in item for item in areas["secrets_management"]["evidence"])
    assert any("PYSEC004" in item for item in areas["injection_vulnerabilities"]["evidence"])
    assert review["dependency_audit_status"] == "executed-passed"
    assert review["scanner_records"][0]["name"] == "Bandit"
    assert review["indicator_summary"]["total"] == 3
    assert review["indicator_summary"]["high_confidence_indicators"] == 1
    assert review["manual_review_required"]
    assert any("not confirmed vulnerabilities" in item or "does not confirm" in item for item in review["limitations"])


def test_security_review_handles_unavailable_missing_and_failed_dependency_checks(tmp_path: Path):
    unavailable_records = [
        {"id": "EV-003", "name": "pip-audit", "category": "dependencies", "status": "UNAVAILABLE", "skip_reason": "not installed"},
    ]
    review = build_security_review(tmp_path, _context(), _static(), unavailable_records)
    assert review["dependency_audit_status"] == "not-verified"
    areas = {item["id"]: item for item in review["areas"]}
    assert areas["dependencies"]["status"] == "not-verified"

    failing_records = [
        {"id": "EV-004", "name": "pip-audit", "category": "dependencies", "status": "FAIL", "skip_reason": ""},
    ]
    failed = build_security_review(tmp_path, _context(), _static(), failing_records)
    assert failed["dependency_audit_status"] == "executed-with-findings"
    assert {item["id"]: item for item in failed["areas"]}["dependencies"]["status"] == "automated-check-failed"

    no_records = build_security_review(tmp_path, _context(), _static(), [])
    assert no_records["dependency_audit_status"] == "not-run"
    assert {item["id"]: item for item in no_records["areas"]}["dependencies"]["status"] == "manual-review-required"

    no_manifests = build_security_review(
        tmp_path,
        _context(risk_reasons=[], detected_manifests=[], lockfiles=[], external_integrations=[]),
        _static(executed=False, findings=[]),
        [],
    )
    assert no_manifests["dependency_audit_status"] == "not-indicated"
    assert no_manifests["trust_boundaries"][0]["name"].startswith("No trust boundary")
    areas_no_manifests = {item["id"]: item for item in no_manifests["areas"]}
    assert areas_no_manifests["multi_user_isolation"]["applicable"] is False
    assert areas_no_manifests["secrets_management"]["status"] == "not-run"


def _sample_report() -> dict:
    return {
        "version": "0.3.0",
        "generated_at": "2026-01-01T00:00:00+00:00",
        "root": "/tmp/project|x",
        "profile": "full",
        "profile_requested": "full",
        "profile_policy": {
            "description": "Report test policy",
            "checks": {"typecheck": "available"},
            "analysis": {"quality": "full"},
        },
        "profile_reasons": ["reason with \x1b[31mansi\x1b[0m"],
        "rules_engine": {
            "context": {"risk_level": "high", "size_class": "small", "languages": ["Python"]},
            "selected_rule_details": [
                {"id": "trust-boundary-review", "category": "security", "rationale": "risk high"}
            ],
        },
        "outcome": {
            "status": "checks_failed",
            "exit_code": 1,
            "summary": "Summary | pipe\nsecond line",
        },
        "static_scan": {"depth": "full", "summary": {"by_severity": {"high": 1}}},
        "static_findings": [
            {
                "rule_id": "SECRET001",
                "severity": "high",
                "confidence": "medium",
                "path": "api/auth.py",
                "line": 12,
                "message": "Indicator | with pipe\x1b[0m",
                "remediation": "Rotate secret",
            }
        ],
        "architecture": {
            "depth": "full",
            "summary": {"modules": 2, "production_modules": 1, "test_modules": 1, "edges": 1, "cycles": 0, "entrypoints": 1},
            "entrypoints": [{"path": "app.py", "language": "Python", "kind": "__main__ guard"}],
            "cycles": [],
            "hotspots": [],
            "failure_points": [],
            "boundary_signals": [],
            "orphans": [],
            "skipped_analyses": [],
            "limitations": ["heuristic graph"],
        },
        "testing": {
            "summary": {"test_files": 1, "tests_detected": 1, "skipped_tests": 0},
            "test_types_detected": {"unit": 1},
            "counts_by_language": {"Python": 1},
            "test_gaps": [],
            "untested_critical_modules": [],
            "weak_tests": [],
            "missing_negative_path_indicators": [],
            "recommended_test_types": [],
            "coverage": {"parsed": False, "note": "not measured"},
            "limitations": ["heuristic tests"],
        },
        "quality": {"executed": True, "depth": "full", "summary": {"files_analyzed": 1, "findings": 0}, "findings": []},
        "security": {
            "trust_boundaries": [{"name": "Network edge", "indicators": [SIGNAL_NETWORK], "manual_review": "Review it"}],
            "areas": [
                {
                    "id": "secrets_management",
                    "area": "Secret management",
                    "status": "automated-indicators",
                    "manual_review_required": True,
                    "notes": "Check secrets",
                    "evidence": ["SECRET001 api/auth.py:12"],
                }
            ],
            "manual_review_required": [{"id": "secrets_management", "area": "Secret management"}],
            "indicator_summary": {"total": 1, "high_confidence_indicators": 0, "note": "indicators only"},
            "dependency_audit_status": "not-verified",
            "scanner_records": [{"name": "Bandit", "status": "UNAVAILABLE"}],
        },
        "regression": {
            "available": True,
            "mode": "working tree changes relative to HEAD",
            "base": None,
            "head_revision": "abc123",
            "summary": {"total": 1},
            "risk_level": "high",
            "risk_reasons": ["auth changed"],
            "changed_files": [{"path": "api/auth.py", "status": "modified", "categories": ["source", "security-sensitive"]}],
            "integration_impacts": [{"type": "interface", "paths": ["api/auth.py"], "why": "changed"}],
            "affected_tests": [{"path": "tests/test_auth.py", "covers": ["api/auth.py"]}],
            "recommended_verification": [{"action": "Run tests", "reason": "source changed"}],
            "churn": {"available": False, "reason": "not requested"},
        },
        "evidence": {
            "summary": {
                "executed_verification": 1,
                "passed": 0,
                "failed": 1,
                "timeouts": 0,
                "errors": 0,
                "unavailable": 1,
                "skipped": 0,
            },
            "environment": {
                "python": "3.12.0",
                "platform": "TestOS",
                "network_policy": "disabled",
                "git": "mode=worktree",
            },
            "tool_versions": {"python": "Python 3.12.0"},
            "records": [
                {
                    "id": "EV-001",
                    "kind": "command",
                    "name": "Python tests",
                    "category": "tests",
                    "status": "FAIL",
                    "return_code": 1,
                    "duration_seconds": 0.5,
                    "tool_version": "Python 3.12.0",
                    "command_display": "python -m pytest -q",
                    "output": "failure output\n```\nmarkdown fence inside output\n```\nend\x1b[0m",
                    "note": "Runs tests",
                    "skip_reason": "",
                    "redacted": True,
                    "output_truncated": False,
                },
                {
                    "id": "EV-002",
                    "kind": "command",
                    "name": "Bandit",
                    "category": "security-scanner",
                    "status": "UNAVAILABLE",
                    "return_code": None,
                    "duration_seconds": 0.0,
                    "tool_version": "",
                    "command_display": "bandit -q -r .",
                    "output": "",
                    "note": "",
                    "skip_reason": "bandit is not installed",
                    "redacted": False,
                    "output_truncated": False,
                },
                {
                    "id": "EV-003",
                    "kind": "analysis",
                    "name": "Testing intelligence",
                    "category": "testing",
                    "status": "COMPLETED",
                    "duration_seconds": 0.1,
                    "summary": "1 test file",
                    "note": "",
                },
            ],
        },
        "unverified_areas": ["Bandit unavailable\x1b[0m | gap"],
        "residual_risks": ["Security review incomplete"],
        "recommendations": ["Run Bandit | manual review"],
        "limitations": ["Heuristic report"],
    }


def test_markdown_report_sanitizes_and_escapes_dynamic_content():
    markdown = build_audit_markdown(_sample_report())
    assert "\x1b" not in markdown
    assert "\\|" in markdown
    assert "````text" in markdown  # dynamic fence longer than the backticks in output
    for heading in (
        "## 1. Overall assessment",
        "## 2. Architecture inspected",
        "## 3. Scope, method, and environment",
        "## 4. Findings and review indicators",
        "## 5. Evidence and executed checks",
        "## 6. Testing results",
        "## 7. Security review results",
        "## 8. Unverified areas and limitations",
        "## 9. Residual risks",
        "## 10. Recommendations",
        "## 11. Limitations and disclaimer",
    ):
        assert heading in markdown
    lowered = markdown.lower()
    assert "100% secure" not in lowered
    assert "not a security certification" in lowered
    assert "secret-like values redacted" in markdown


def test_markdown_report_handles_minimal_report():
    markdown = build_audit_markdown({"version": "0.3.0", "profile": "quick", "root": "."})
    assert "## 11. Limitations and disclaimer" in markdown
    assert "Architecture analysis was not run" in markdown


def test_forge_scripts_do_not_use_dangerous_execution_primitives():
    scripts_dir = REPO_ROOT / "scripts"
    dangerous_calls: list[str] = []
    for path in sorted(scripts_dir.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = ""
            if isinstance(func, ast.Name):
                name = func.id
            elif isinstance(func, ast.Attribute):
                owner = func.value.id if isinstance(func.value, ast.Name) else ""
                name = f"{owner}.{func.attr}" if owner else func.attr
            if name in {"eval", "exec", "os.system", "os.popen"}:
                dangerous_calls.append(f"{path.name}:{node.lineno} calls {name}")
            if name.startswith("subprocess."):
                for keyword in node.keywords:
                    if (
                        keyword.arg == "shell"
                        and isinstance(keyword.value, ast.Constant)
                        and keyword.value.value is True
                    ):
                        dangerous_calls.append(f"{path.name}:{node.lineno} uses shell=True")
    assert dangerous_calls == []
