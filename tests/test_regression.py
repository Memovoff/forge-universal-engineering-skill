"""Tests for regression control and change-impact mapping."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from scripts.forge_architecture import analyze_architecture
from scripts.forge_regression import enrich_with_architecture, inspect_changes

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        shell=False,
        env={
            **__import__("os").environ,
            "GIT_TERMINAL_PROMPT": "0",
        },
    )
    return completed.stdout.strip()


def _init_repo(root: Path) -> None:
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.name", "Forge Test")
    _git(root, "config", "user.email", "forge-test@example.invalid")
    _git(root, "config", "core.autocrlf", "false")


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD")


def _base_project(root: Path) -> None:
    _write(root / "pyproject.toml", "[project]\nname='reg-demo'\n")
    _write(root / "api" / "__init__.py", "")
    _write(root / "api" / "auth.py", "def login(user):\n    return bool(user)\n")
    _write(root / "app.py", "from api.auth import login\n\ndef run(user):\n    return login(user)\n")
    _write(
        root / "tests" / "test_auth.py",
        "from api.auth import login\n\ndef test_login():\n    assert login('u')\n",
    )


def test_sensitive_change_maps_dependents_tests_and_impacts(tmp_path: Path):
    _base_project(tmp_path)
    _init_repo(tmp_path)
    _commit(tmp_path, "initial")
    _write(tmp_path / "api" / "auth.py", "def login(user):\n    return bool(user) and len(user) > 0\n")
    raw = inspect_changes(tmp_path)
    assert raw["available"] is True
    assert raw["summary"]["total"] == 1
    assert raw["changed_files"][0]["path"] == "api/auth.py"
    assert raw["changed_files"][0]["status"] == "modified"
    assert "security-sensitive" in raw["changed_files"][0]["categories"]
    assert raw["risk_level"] == "high"

    architecture = analyze_architecture(tmp_path, depth="light")
    report = enrich_with_architecture(raw, architecture, None)
    assert report["changed_modules"] == ["api/auth.py"]
    assert "app.py" in report["direct_dependents"]
    affected = {item["path"] for item in report["affected_tests"]}
    assert "tests/test_auth.py" in affected
    impact_types = {item["type"] for item in report["integration_impacts"]}
    assert "interface-and-authorization-surface" in impact_types
    assert any("test suite" in item["action"] for item in report["recommended_verification"])
    assert any("security review" in item["action"] for item in report["recommended_verification"])


def test_docs_only_and_test_only_changes_are_low_risk(tmp_path: Path):
    _base_project(tmp_path)
    _write(tmp_path / "README.md", "# Demo\n")
    _init_repo(tmp_path)
    _commit(tmp_path, "initial")
    _write(tmp_path / "README.md", "# Demo\n\nMore docs.\n")
    docs = inspect_changes(tmp_path)
    assert docs["summary"]["docs_only"] is True
    assert docs["risk_level"] == "low"
    assert docs["summary"]["total"] == 1

    _git(tmp_path, "checkout", "--", "README.md")
    _write(
        tmp_path / "tests" / "test_auth.py",
        "from api.auth import login\n\ndef test_login():\n    assert login('u') is True\n",
    )
    tests = inspect_changes(tmp_path)
    assert tests["summary"]["tests_only"] is True
    assert tests["risk_level"] == "low"


def test_dependency_change_escalates_and_recommends_audit(tmp_path: Path):
    _base_project(tmp_path)
    _init_repo(tmp_path)
    _commit(tmp_path, "initial")
    _write(tmp_path / "package-lock.json", '{"lockfileVersion": 3}\n')
    report = inspect_changes(tmp_path)
    summary = report["summary"]
    assert summary["has_dependencies"] is True
    assert summary["has_lockfile_change"] is True
    assert report["risk_level"] == "high"
    enriched = enrich_with_architecture(report, None, None)
    actions = " ".join(item["action"] for item in enriched["recommended_verification"])
    assert "dependency audit" in actions.lower()


def test_base_comparison_includes_untracked_and_invalid_base(tmp_path: Path):
    _base_project(tmp_path)
    _init_repo(tmp_path)
    first = _commit(tmp_path, "initial")
    _write(tmp_path / "feature.py", "def added():\n    return 1\n")
    _commit(tmp_path, "feature")
    _write(tmp_path / "notes.txt", "untracked\n")
    report = inspect_changes(tmp_path, base=first)
    assert report["available"] is True
    statuses = {item["path"]: item["status"] for item in report["changed_files"]}
    assert statuses["feature.py"] == "added"
    assert statuses["notes.txt"] == "untracked"

    bad = inspect_changes(tmp_path, base="does-not-exist-rev")
    assert bad["available"] is False
    assert "do not match" in bad["reason"] or "failed" in bad["reason"]


def test_clean_repo_and_churn_and_non_git(tmp_path: Path):
    _base_project(tmp_path)
    _init_repo(tmp_path)
    _commit(tmp_path, "initial")
    clean = inspect_changes(tmp_path)
    assert clean["available"] is True
    assert clean["summary"]["total"] == 0
    assert clean["risk_level"] == "low"
    assert any("--base" in note for note in clean["notes"])

    _write(tmp_path / "app.py", "from api.auth import login\n\ndef run(user):\n    return login(user) and True\n")
    _commit(tmp_path, "change app")
    changed = inspect_changes(tmp_path, include_history=True)
    assert changed["churn"]["available"] is True
    top = {item["path"]: item["commits"] for item in changed["churn"]["top_changed_paths"]}
    assert top.get("app.py", 0) >= 1


def test_non_git_directory_is_unavailable(tmp_path: Path):
    plain = tmp_path / "plain"
    plain.mkdir()
    _write(plain / "x.py", "x = 1\n")
    unavailable = inspect_changes(plain)
    assert unavailable["available"] is False
    assert unavailable["risk_level"] == "unknown"
    assert unavailable["changed_files"] == []
    assert "not a Git repository" in unavailable["reason"]
    enriched = enrich_with_architecture(unavailable, None, None)
    assert enriched["available"] is False


def test_project_in_subdirectory_maps_paths_relative_to_project(tmp_path: Path):
    repo = tmp_path / "repo"
    _base_project(repo)
    sub = repo / "subproject"
    _write(sub / "pyproject.toml", "[project]\nname='sub'\n")
    _write(sub / "app.py", "x = 1\n")
    _init_repo(repo)
    _commit(repo, "initial")
    _write(sub / "app.py", "x = 2\n")
    _write(repo / "outside.txt", "change outside project\n")
    report = inspect_changes(sub)
    paths = [item["path"] for item in report["changed_files"]]
    assert paths == ["app.py"]


def test_deleted_file_status(tmp_path: Path):
    _base_project(tmp_path)
    _init_repo(tmp_path)
    _commit(tmp_path, "initial")
    (tmp_path / "app.py").unlink()
    report = inspect_changes(tmp_path)
    statuses = {item["path"]: item for item in report["changed_files"]}
    assert statuses["app.py"]["status"] == "deleted"
    assert statuses["app.py"]["exists"] is False
