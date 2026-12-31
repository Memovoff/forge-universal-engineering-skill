"""Tests for Forge heuristic static indicator scanning."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.forge_static import RULES, analyze_static, findings_as_dicts, scan_with_stats


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _secret(prefix: str, length: int = 24) -> str:
    return prefix + "q" * length


def test_secret_patterns_detected_and_values_suppressed(tmp_path: Path):
    samples = {
        "SECRET001": 'API_KEY = "' + _secret("", 20) + '"\n',
        "SECRET002": "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n",
        "SECRET003": "aws = '" + "AKIA" + "A" * 16 + "'\n",
        "SECRET004": "token = '" + "ghp_" + "b" * 36 + "'\n",
        "SECRET005": "stripe = '" + "sk_live_" + "c" * 24 + "'\n",
        "SECRET007": "google = '" + "AIza" + "d" * 35 + "'\n",
    }
    for rule_id, content in samples.items():
        (tmp_path / f"{rule_id}.py").write_text(content, encoding="utf-8")
    findings = findings_as_dicts(tmp_path, level="full")
    found_ids = {item["rule_id"] for item in findings}
    assert set(samples).issubset(found_ids)
    serialized = json.dumps(findings)
    for marker in ("A" * 16, "b" * 36, "c" * 24, "d" * 35, "q" * 20, "MIIB"):
        assert marker not in serialized


def test_quick_level_is_subset_of_full(tmp_path: Path):
    _write(tmp_path / "settings.py", "DEBUG = Tru" "e\n")
    _write(tmp_path / "app.py", "result = ev" "al('1+1')\n")
    quick = analyze_static(tmp_path, level="quick")
    full = analyze_static(tmp_path, level="full")
    quick_ids = {item["rule_id"] for item in quick["findings"]}
    full_ids = {item["rule_id"] for item in full["findings"]}
    assert "CONFIG001" not in quick_ids
    assert "CONFIG001" in full_ids
    assert quick_ids <= full_ids
    assert "PYSEC001" in quick_ids
    assert len(quick["rules_evaluated"]) < len(full["rules_evaluated"])
    assert quick["executed"] is True
    assert quick["summary"]["total"] == len(quick["findings"])


def test_ignore_comments_same_line_and_next_line(tmp_path: Path):
    _write(
        tmp_path / "a.py",
        "ev" "al('x')  # forge:ignore PYSEC001\n"
        "# forge:ignore-next-line PYSEC001\n"
        "ev" "al('y')\n"
        "ev" "al('z')\n"
        "ex" "ec('w')  # forge:ignore all\n",
    )
    findings = findings_as_dicts(tmp_path)
    eval_lines = [item["line"] for item in findings if item["rule_id"] == "PYSEC001"]
    assert eval_lines == [4]
    assert not any(item["rule_id"] == "PYSEC002" for item in findings)


def test_scans_dotenv_and_dockerfile_and_ignores_examples(tmp_path: Path):
    _write(tmp_path / ".env", 'SECRET_KEY="' + "z" * 20 + '"\n')
    _write(tmp_path / ".env.example", 'SECRET_KEY="' + "y" * 20 + '"\n')
    _write(tmp_path / "Dockerfile", "FROM scratch\n")
    _write(tmp_path / "deploy.yaml", "securityContext:\n  privileged: tru" "e\n")
    findings = findings_as_dicts(tmp_path)
    paths = {item["path"] for item in findings}
    assert ".env" in paths
    assert ".env.example" not in paths
    assert any(item["rule_id"] == "CONTAINER001" for item in findings)
    assert any(item["path"] == ".env" and item["rule_id"] == "SECRET001" for item in findings)


def test_scan_stats_and_limits(tmp_path: Path):
    for index in range(4):
        _write(tmp_path / f"f{index}.py", "ev" "al('x')\n" if index < 2 else "x = 1\n")
    result = scan_with_stats(tmp_path, max_files=2)
    assert result.scan.truncated is True
    assert len(result.findings) == 2
    result2 = scan_with_stats(tmp_path, max_bytes=3)
    assert result2.scan.skipped_large == 4
    assert result2.findings == []


def test_symlink_secret_outside_root_not_scanned(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("ev" "al('x')\n", encoding="utf-8")
    try:
        (project / "link.py").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this platform")
    result = scan_with_stats(project)
    assert result.findings == []
    assert result.scan.skipped_symlink == 1


def test_analyze_static_off_and_metadata(tmp_path: Path):
    _write(tmp_path / "a.py", "password = '" + "p" * 20 + "'\n")
    off = analyze_static(tmp_path, level="off")
    assert off["executed"] is False
    assert off["findings"] == []
    full = analyze_static(tmp_path, level="full")
    finding = full["findings"][0]
    assert finding["category"] == "secrets"
    assert finding["remediation"]
    assert any("not confirmed vulnerabilities" in item for item in full["limitations"])
    assert full["rules_total"] == len(RULES)


def test_new_injection_and_auth_rules(tmp_path: Path):
    _write(
        tmp_path / "app.py",
        "import os, pickle\npickle.loads(data)\nos.system('ls')\n"
        "cursor.execu" "te(f'SELECT * FROM users WHERE id={user_id}')\n"
        "jwt.decode(token, options={'verify_signatur" "e': False})\n"
        "cursor.execu" "te(f'SELECT 1')\n",
    )
    findings = findings_as_dicts(tmp_path)
    ids = {item["rule_id"] for item in findings}
    assert {"PYSEC005", "PYSEC006", "INJ001", "AUTH001"}.issubset(ids)
