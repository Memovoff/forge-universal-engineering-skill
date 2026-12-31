"""Tests for testing and code quality intelligence."""
from __future__ import annotations

from pathlib import Path

from scripts.forge_architecture import analyze_architecture
from scripts.forge_quality import analyze_quality
from scripts.forge_rules import inspect_project
from scripts.forge_testing import analyze_testing


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _testing_project(root: Path) -> None:
    _write(root / "pyproject.toml", "[project]\nname='shop'\n[tool.pytest.ini_options]\n")
    _write(root / "services" / "__init__.py", "")
    _write(root / "services" / "auth.py", "def login(user, password):\n    return bool(user)\n")
    _write(root / "services" / "payment.py", "def charge(amount):\n    return amount\n")
    _write(root / "services" / "utils.py", "def add(a, b):\n    return a + b\n")
    _write(root / "services" / "models.py", "class UserRecord:\n    pass\n")
    _write(
        root / "tests" / "test_models.py",
        "from services.models import UserRecord\n\ndef test_model_exists():\n    assert UserRecord is not None\n",
    )
    _write(
        root / "tests" / "test_auth.py",
        "import pytest\nfrom services.auth import login\n\n"
        "def test_login_ok():\n    assert login('u', 'p')\n\n"
        "def test_login_rejects_empty():\n    with pytest.raises(ValueError):\n        login('', '')\n",
    )
    _write(
        root / "tests" / "test_utils.py",
        "from services.utils import add\n\n"
        "def test_empty():\n    pass\n\n"
        "def test_constant():\n    assert True\n\n"
        "def test_no_assertion():\n    add(1, 2)\n\n"
        "def test_good():\n    assert add(1, 2) == 3\n\n"
        "def test_skipped():\n    pytest.skip('later')\n",
    )


def test_testing_detects_tests_weak_tests_untested_critical_and_negative(tmp_path: Path):
    _testing_project(tmp_path)
    context = inspect_project(tmp_path)
    architecture = analyze_architecture(tmp_path, depth="light")
    report = analyze_testing(tmp_path, context, architecture=architecture, depth="standard")
    summary = report["summary"]
    assert summary["test_files"] == 3
    assert summary["tests_detected"] >= 8
    assert summary["tests_present"] is True
    assert summary["skipped_tests"] >= 1
    assert "pytest" in summary["test_frameworks"]
    weak_issues = {(item["path"], item["issue"]) for item in report["weak_tests"]}
    assert any("empty" in issue for _, issue in weak_issues)
    assert any("constant assertion" in issue for _, issue in weak_issues)
    assert any("no direct assertion" in issue for _, issue in weak_issues)
    untested = {item["path"] for item in report["untested_critical_modules"]}
    assert "services/payment.py" in untested
    assert "services/auth.py" not in untested
    assert any(item["path"] == "services/models.py" for item in report["missing_negative_path_indicators"])
    assert "tests/test_auth.py" in report["negative_path_test_files"]
    assert any("critical" in gap.lower() for gap in report["test_gaps"])


def test_testing_summary_depth_skips_deep_analyses(tmp_path: Path):
    _testing_project(tmp_path)
    context = inspect_project(tmp_path)
    report = analyze_testing(tmp_path, context, depth="summary")
    assert report["summary"]["test_files"] == 3
    assert report["summary"]["tests_detected"] >= 7
    assert report["weak_tests"] == []
    assert report["untested_critical_modules"] == []
    assert "weak_tests" in report["skipped_analyses"]
    assert report["coverage"]["parsed"] is False
    assert report["coverage"]["note"]


def test_coverage_xml_parsing_and_invalid_xml(tmp_path: Path):
    _testing_project(tmp_path)
    _write(
        tmp_path / "coverage.xml",
        '<?xml version="1.0" ?><coverage line-rate="0.65"><packages><package><classes>'
        '<class filename="services/payment.py" line-rate="0.25" />'
        '<class filename="services/auth.py" line-rate="0.95" />'
        "</classes></package></packages></coverage>",
    )
    context = inspect_project(tmp_path)
    report = analyze_testing(tmp_path, context, depth="standard")
    coverage = report["coverage"]
    assert coverage["available"] is True and coverage["parsed"] is True
    assert coverage["line_rate"] == 0.65
    assert coverage["lowest_line_rate_files"][0]["path"] == "services/payment.py"
    assert coverage["source"] == "coverage.xml"

    (tmp_path / "coverage.xml").write_text("<coverage><broken>", encoding="utf-8")
    report_bad = analyze_testing(tmp_path, context, depth="standard")
    assert report_bad["coverage"]["parsed"] is False
    assert "Could not parse" in report_bad["coverage"]["note"]


def test_testing_recommendations_are_gated_by_risk_and_framework(tmp_path: Path):
    _testing_project(tmp_path)
    _write(tmp_path / "server.py", "def api_handler():\n    return 1\n")
    context = inspect_project(tmp_path)
    context.risk_level = "high"
    context.risk_reasons = ["network-facing interfaces", "database or schema migrations"]
    context.frameworks = ["React"]
    context.languages = ["Python"]
    report = analyze_testing(tmp_path, context, depth="standard")
    rec_types = {item["type"] for item in report["recommended_test_types"]}
    assert "integration tests" in rec_types
    assert "e2e tests" in rec_types

    low_context = inspect_project(tmp_path)
    low_context.risk_level = "medium"
    low_context.risk_reasons = []
    low_context.frameworks = []
    low_report = analyze_testing(tmp_path, low_context, depth="standard")
    assert not any(
        item["type"] in {"integration tests", "e2e tests"}
        for item in low_report["recommended_test_types"]
    )


def test_testing_no_tests_project_reports_gap(tmp_path: Path):
    _write(tmp_path / "pyproject.toml", "[project]\nname='empty'\n")
    _write(tmp_path / "core.py", "def run():\n    return 1\n")
    context = inspect_project(tmp_path)
    report = analyze_testing(tmp_path, context, depth="standard")
    assert report["summary"]["test_files"] == 0
    assert any("No test files detected" in gap for gap in report["test_gaps"])
    assert report["recommended_test_types"]


def test_testing_js_and_go_weak_detection(tmp_path: Path):
    _write(tmp_path / "package.json", '{"name": "web", "devDependencies": {"jest": "29.0.0"}}')
    _write(
        tmp_path / "src" / "math.test.js",
        "test('adds', () => { expect(add(1, 2)).toBe(3); });\n"
        "test('constant', () => { expect(true).toBe(true); });\n"
        "test.skip('later', () => {});\n",
    )
    _write(tmp_path / "main.go", "package main\nfunc main() {}\n")
    _write(tmp_path / "go.mod", "module example.com/x\n")
    _write(tmp_path / "main_test.go", "package main\nimport \"testing\"\nfunc TestNothing(t *testing.T) {}\n")
    context = inspect_project(tmp_path)
    report = analyze_testing(tmp_path, context, depth="standard")
    assert report["summary"]["tests_detected"] >= 3
    issues = [item["issue"] for item in report["weak_tests"]]
    assert any("constant assertion" in issue for issue in issues)
    assert any("Go test file" in issue for issue in issues)
    assert report["summary"]["skipped_tests"] >= 1


def _quality_project(root: Path) -> None:
    lines = ["def huge(value):", "    total = 0"]
    for index in range(95):
        lines.append(f"    total += {index} + value")
    lines.append("    return total")
    complex_lines = ["def branches(x):"]
    for index in range(14):
        complex_lines.append(f"    if x == {index}:")
        complex_lines.append(f"        return {index}")
    complex_lines.append("    return -1")
    _write(root / "pyproject.toml", "[project]\nname='quality'\n")
    _write(
        root / "big.py",
        "\n".join(lines)
        + "\n\n"
        + "\n".join(complex_lines)
        + "\n\n"
        + "def many(a, b, c, d, e, f, g, h):\n    return a\n\n"
        + "def defaults(items=[]):\n    return items\n\n"
        + "def swallowed():\n    try:\n        work()\n    except Exception:\n        pass\n\n"
        + "def bare():\n    try:\n        work()\n    except:\n        return None\n",
    )
    _write(root / "empty_catch.js", "try { work(); } catch (error) { }\n")
    block = "\n".join(
        f"value_{i} = compute_something({i}) + base_offset({i})" for i in range(8)
    )
    _write(root / "dup_a.py", block + "\n")
    _write(root / "dup_b.py", block + "\n")
    _write(root / "tests" / "test_big.py", "def test_huge():\n    assert True\n")


def test_quality_detects_structural_and_error_handling_indicators(tmp_path: Path):
    _quality_project(tmp_path)
    report = analyze_quality(tmp_path, depth="full")
    by_category: dict[str, list[dict]] = {}
    for item in report["findings"]:
        by_category.setdefault(item["category"], []).append(item)
    for category in (
        "large-function",
        "high-complexity",
        "many-parameters",
        "mutable-default",
        "swallowed-exception",
        "empty-catch",
        "duplication",
    ):
        assert category in by_category, category
    assert any(item["path"].endswith("empty_catch.js") for item in by_category["empty-catch"])
    assert len({item["path"] for item in by_category["duplication"]}) == 1
    assert all(not item["path"].startswith("tests/") for item in report["findings"])
    assert report["thresholds"]["duplication"] is True
    assert report["summary"]["functions_analyzed"] >= 4


def test_quality_depths_differ_and_off_skips(tmp_path: Path):
    _quality_project(tmp_path)
    basic = analyze_quality(tmp_path, depth="basic")
    full = analyze_quality(tmp_path, depth="full")
    strict = analyze_quality(tmp_path, depth="strict")
    assert basic["executed"] is True
    assert basic["thresholds"]["duplication"] is False
    assert not any(item["category"] == "duplication" for item in basic["findings"])
    assert any(item["category"] == "duplication" for item in full["findings"])
    assert strict["summary"]["findings"] >= full["summary"]["findings"]
    assert strict["thresholds"]["function_lines"] < full["thresholds"]["function_lines"]
    off = analyze_quality(tmp_path, depth="off")
    assert off["executed"] is False
    assert off["findings"] == []
