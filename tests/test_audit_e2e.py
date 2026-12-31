"""End-to-end and planning tests for the Forge audit orchestrator."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import forge_audit
from scripts.forge_profiles import get_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
AUDIT_SCRIPT = REPO_ROOT / "scripts" / "forge_audit.py"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _isolated_env(tmp_path: Path) -> dict[str, str]:
    """Environment with an empty PATH so external tools are deterministically absent."""
    empty = tmp_path / "empty-bin"
    empty.mkdir(exist_ok=True)
    keep = {
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "COMSPEC",
        "PATHEXT",
        "LOCALAPPDATA",
        "APPDATA",
        "PYTHONIOENCODING",
    }
    env = {key: value for key, value in os.environ.items() if key.upper() in keep}
    env["PATH"] = str(empty)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_audit(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(AUDIT_SCRIPT), *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
        env=env or os.environ.copy(),
    )


def _issue_project(root: Path) -> str:
    secret = "sk_" + "live_" + "z" * 24
    _write(root / "pyproject.toml", "[project]\nname='issue-fixture'\n[tool.pytest.ini_options]\n")
    _write(root / "app" / "__init__.py", "")
    _write(
        root / "app" / "auth.py",
        f'API_KEY = "{secret}"\n\n'
        "def login(user):\n    return True\n\n"
        "def risky(user_input):\n    return ev" "al(user_input)\n",
    )
    _write(root / "app" / "payment.py", "def charge(amount):\n    return amount\n")
    _write(root / "app" / "service.py", "from app.auth import login\n\ndef service(user):\n    return login(user)\n")
    _write(
        root / "app" / "api.py",
        "from app.auth import login\nfrom app.service import service\n\ndef endpoint(user):\n    return service(user)\n",
    )
    _write(root / "app" / "worker.py", "from app.auth import login\n\ndef work(user):\n    return login(user)\n")
    _write(root / "app" / "settings.py", "DEBUG = Tru" "e\n")
    _write(root / "app" / "cycle_a.py", "from app import cycle_b\n\ndef a():\n    return 1\n")
    _write(root / "app" / "cycle_b.py", "from app import cycle_a\n\ndef b():\n    return 2\n")
    _write(root / "app" / "legacy.py", "VALUE = 1\n")
    _write(
        root / "tests" / "test_auth.py",
        "from app.auth import login\n\ndef test_login():\n    assert login('u') is True\n",
    )
    return secret


def test_quick_profile_end_to_end_with_known_issues(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    secret = _issue_project(project)
    json_path = tmp_path / "quick.json"
    report_path = tmp_path / "quick.md"
    result = _run_audit(
        ["--root", str(project), "--profile", "quick", "--json", str(json_path), "--report", str(report_path)],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["version"] == "0.3.1"
    assert report["profile"] == "quick"
    assert report["profile_policy"]["analysis"]["quality"] == "off"
    assert report["outcome"]["status"] == "passed_with_gaps"
    # Backward-compatible report keys.
    for key in ("tool", "profile", "root", "rules_engine", "static_findings", "checks", "notes", "limitations"):
        assert key in report
    legacy = report["checks"][0]
    for key in ("name", "command", "status", "duration_seconds", "return_code", "output", "note"):
        assert key in legacy
    rule_ids = {item["rule_id"] for item in report["static_findings"]}
    assert {"SECRET001", "SECRET005", "PYSEC001"}.issubset(rule_ids)
    assert "CONFIG001" not in rule_ids  # non-quick static rule
    assert report["static_scan"]["depth"] == "quick"
    assert report["quality"]["executed"] is False
    assert report["architecture"]["depth"] == "light"
    assert report["architecture"]["skipped_analyses"]
    assert report["testing"]["depth"] == "summary"
    assert report["testing"]["skipped_analyses"]
    assert report["regression"]["available"] is False  # isolated PATH hides git and no repo
    assert any(check["name"] == "Python tests" and check["status"] == "PASS" for check in report["checks"])
    assert report["evidence"]["summary"]["executed_verification"] >= 2
    assert report["residual_risks"]
    assert report["unverified_areas"]
    markdown = report_path.read_text(encoding="utf-8")
    for heading in (
        "## 1. Overall assessment",
        "## 2. Architecture inspected",
        "## 5. Evidence and executed checks",
        "## 6. Testing results",
        "## 7. Security review results",
        "## 8. Unverified areas and limitations",
        "## 9. Residual risks",
        "## 10. Recommendations",
        "## 11. Limitations and disclaimer",
    ):
        assert heading in markdown
    assert secret not in json_path.read_text(encoding="utf-8")
    assert secret not in markdown
    assert "not a security certification" in markdown


def test_full_profile_adds_analyses_and_unavailable_evidence(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _issue_project(project)
    json_path = tmp_path / "full.json"
    result = _run_audit(
        ["--root", str(project), "--profile", "full", "--no-network", "--json", str(json_path)],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["profile"] == "full"
    assert report["quality"]["executed"] is True
    assert report["architecture"]["depth"] == "full"
    assert report["architecture"]["hotspots"] or report["architecture"]["failure_points"]
    assert any(set(cycle) == {"app/cycle_a.py", "app/cycle_b.py"} for cycle in report["architecture"]["cycles"])
    assert report["testing"]["depth"] == "full"
    rule_ids = {item["rule_id"] for item in report["static_findings"]}
    assert "CONFIG001" in rule_ids
    untested = {item["path"] for item in report["testing"]["untested_critical_modules"]}
    assert "app/payment.py" in untested
    unavailable = {check["name"] for check in report["checks"] if check["status"] == "UNAVAILABLE"}
    assert "Mypy typecheck" in unavailable
    assert "Bandit" in unavailable
    assert "Ruff lint" in unavailable
    assert report["profile_policy"]["analysis"]["quality"] == "full"
    # Full profile must expose gaps rather than silently passing.
    assert any("Mypy typecheck" in gap for gap in report["unverified_areas"])


def test_failing_test_produces_nonzero_exit_and_failure_evidence(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _write(project / "pyproject.toml", "[project]\nname='fail'\n")
    _write(project / "tests" / "test_fail.py", "def test_fail():\n    assert False\n")
    json_path = tmp_path / "fail.json"
    report_path = tmp_path / "fail.md"
    result = _run_audit(
        ["--root", str(project), "--profile", "quick", "--json", str(json_path), "--report", str(report_path)],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert result.returncode == 1
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["outcome"]["status"] == "checks_failed"
    assert report["outcome"]["exit_code"] == 1
    failed = [check for check in report["checks"] if check["status"] == "FAIL"]
    assert failed and failed[0]["name"] == "Python tests"
    markdown = report_path.read_text(encoding="utf-8")
    assert "Failed, timed-out, or errored checks" in markdown
    assert "One or more executed checks failed" in markdown


def test_output_redaction_applies_to_command_evidence(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _write(project / "pyproject.toml", "[project]\nname='leak'\n")
    token = "sk_" + "live_" + "y" * 24
    test_source = (
        "def test_leak():\n"
        f"    print('API_KEY = \"{token}\"')\n"
        "    assert False\n"
    )
    _write(project / "tests" / "test_leak.py", test_source)
    json_path = tmp_path / "leak.json"
    report_path = tmp_path / "leak.md"
    result = _run_audit(
        ["--root", str(project), "--profile", "quick", "--json", str(json_path), "--report", str(report_path)],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert result.returncode == 1
    evidence = json.loads(json_path.read_text(encoding="utf-8"))
    test_check = next(check for check in evidence["checks"] if check["name"] == "Python tests")
    assert "REDACTED" in test_check["output"]
    assert token not in test_check["output"]
    assert token not in json_path.read_text(encoding="utf-8")
    assert token not in report_path.read_text(encoding="utf-8")
    assert "secret-like values redacted" in report_path.read_text(encoding="utf-8")


def test_no_syntax_or_verification_available_reports_not_verified(tmp_path: Path):
    project = tmp_path / "php-project"
    project.mkdir()
    _write(project / "composer.json", "{}")
    _write(project / "index.php", "<?php echo 'hi';\n")
    json_path = tmp_path / "php.json"
    result = _run_audit(
        ["--root", str(project), "--profile", "quick", "--json", str(json_path)],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert result.returncode == 2
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["outcome"]["status"] == "not_verified"
    assert report["outcome"]["exit_code"] == 2
    assert report["rules_engine"]["context"]["unsupported_stacks"] == ["PHP"]
    assert any("Unsupported ecosystem" in gap for gap in report["unverified_areas"])


def test_docs_only_directory_has_nothing_to_verify(tmp_path: Path):
    project = tmp_path / "docs"
    project.mkdir()
    _write(project / "README.md", "# Just docs\n")
    json_path = tmp_path / "docs.json"
    result = _run_audit(
        ["--root", str(project), "--profile", "quick", "--json", str(json_path)],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert result.returncode == 0
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["outcome"]["status"] == "nothing_to_verify"


def test_missing_pytest_is_recorded_as_unavailable_not_passed(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _write(project / "pyproject.toml", "[project]\nname='nopytest'\n")
    _write(project / "tests" / "test_ok.py", "def test_ok():\n    assert True\n")
    json_path = tmp_path / "nopytest.json"
    env = _isolated_env(tmp_path)
    result = subprocess.run(
        [
            sys.executable,
            "-S",
            str(AUDIT_SCRIPT),
            "--root",
            str(project),
            "--profile",
            "quick",
            "--json",
            str(json_path),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
        env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(json_path.read_text(encoding="utf-8"))
    tests = [check for check in report["checks"] if check["name"] == "Python tests"]
    assert tests and tests[0]["status"] == "UNAVAILABLE"
    assert "pytest module is not installed" in tests[0]["skip_reason"]
    assert report["outcome"]["status"] == "passed_with_gaps"
    assert any("Python tests" in gap and "UNAVAILABLE" in gap for gap in report["unverified_areas"])


def test_no_static_and_list_modes(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    _write(project / "pyproject.toml", "[project]\nname='flags'\n")
    _write(project / "tests" / "test_ok.py", "def test_ok():\n    assert True\n")
    json_path = tmp_path / "nostatic.json"
    result = _run_audit(
        ["--root", str(project), "--profile", "quick", "--no-static", "--json", str(json_path)],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["static_scan"]["executed"] is False
    assert report["static_findings"] == []
    assert any("--no-static" in gap for gap in report["unverified_areas"])

    listing = _run_audit(
        ["--root", str(project), "--profile", "quick", "--list"],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert listing.returncode == 0
    assert "Python tests" in listing.stdout
    assert "nothing executed" in listing.stdout.lower()


def test_auto_profile_recommendation_end_to_end(tmp_path: Path):
    simple = tmp_path / "simple"
    simple.mkdir()
    _write(simple / "pyproject.toml", "[project]\nname='simple'\n")
    _write(simple / "app.py", "def add(a, b):\n    return a + b\n")
    simple_list = _run_audit(
        ["--root", str(simple), "--profile", "auto", "--list"],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert simple_list.returncode == 0
    assert "profile=quick (requested: auto)" in simple_list.stdout

    risky = tmp_path / "risky"
    risky.mkdir()
    _write(risky / "pyproject.toml", "[project]\nname='risky'\n")
    _write(risky / "auth.py", "def login(user, password):\n    return user == 'admin'\n")
    risky_list = _run_audit(
        ["--root", str(risky), "--profile", "auto", "--list"],
        cwd=REPO_ROOT,
        env=_isolated_env(tmp_path),
    )
    assert risky_list.returncode == 0
    assert "profile=full (requested: auto)" in risky_list.stdout
    assert "Profile reason:" in risky_list.stdout


def test_plan_builder_profiles_and_network_policy_differ(tmp_path: Path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    _write(project / "pyproject.toml", "[project]\nname='plan'\n")
    _write(project / "requirements.txt", "requests\n")
    _write(project / "app.py", "def run():\n    return 1\n")
    _write(project / "tests" / "test_app.py", "def test_run():\n    assert True\n")
    context = forge_audit.inspect_project(project)
    regression_clean = {
        "available": True,
        "risk_level": "low",
        "summary": {"total": 0, "has_dependencies": False},
    }
    regression_changed = {
        "available": True,
        "risk_level": "medium",
        "summary": {"total": 1, "has_dependencies": True},
    }

    monkeypatch.setattr(forge_audit, "_which", lambda name: f"/fake/{name}")
    monkeypatch.setattr(forge_audit, "_module_available", lambda name: True)

    quick = get_policy("quick")
    quick["_no_network"] = False
    quick_plan = forge_audit.build_plan(project, context, regression_changed, quick)
    quick_names = {item.name for item in quick_plan.items}
    assert "Python tests" in quick_names
    assert "Mypy typecheck" not in quick_names
    assert "Bandit" not in quick_names
    assert "pip-audit" not in quick_names

    standard = get_policy("standard")
    standard["_no_network"] = False
    standard_clean = forge_audit.build_plan(project, context, regression_clean, standard)
    assert not any(item.name == "pip-audit" for item in standard_clean.items)
    standard_changed = forge_audit.build_plan(project, context, regression_changed, standard)
    pip_item = next(item for item in standard_changed.items if item.name == "pip-audit")
    assert pip_item.status == "available"
    assert pip_item.requires_network is True

    full = get_policy("full")
    full["_no_network"] = False
    full_plan = forge_audit.build_plan(project, context, regression_clean, full)
    full_names = {item.name for item in full_plan.items}
    assert {"Mypy typecheck", "Bandit", "pip-audit"}.issubset(full_names)

    full_no_network = get_policy("full")
    full_no_network["_no_network"] = True
    blocked = forge_audit.build_plan(project, context, regression_clean, full_no_network)
    pip_blocked = next(item for item in blocked.items if item.name == "pip-audit")
    assert pip_blocked.status == "skipped"
    assert "--no-network" in pip_blocked.skip_reason

    critical = get_policy("critical")
    critical["_no_network"] = False
    critical_plan = forge_audit.build_plan(project, context, regression_clean, critical)
    critical_names = {item.name for item in critical_plan.items}
    assert "Gitleaks secret history scan" in critical_names
    assert "Semgrep" not in critical_names  # no local semgrep config present


@pytest.mark.skipif(shutil.which("npm") is None, reason="npm is not installed")
def test_node_project_end_to_end(tmp_path: Path):
    project = tmp_path / "node-project"
    project.mkdir()
    _write(
        project / "package.json",
        json.dumps(
            {
                "name": "node-fixture",
                "version": "1.0.0",
                "scripts": {"test": "node -e \"console.log('node tests ok')\""},
            }
        ),
    )
    _write(project / "tests" / "smoke.test.js", "// test file marker\n")
    json_path = tmp_path / "node.json"
    result = _run_audit(
        ["--root", str(project), "--profile", "quick", "--json", str(json_path)],
        cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert "JavaScript/TypeScript" in report["rules_engine"]["context"]["languages"]
    test_check = next(check for check in report["checks"] if check["name"] == "Node tests")
    assert test_check["status"] == "PASS"
    assert "node tests ok" in test_check["output"]
