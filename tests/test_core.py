"""Tests for Forge shared primitives."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from scripts.forge_core import (
    VERSION,
    format_command,
    is_test_path,
    redact_text,
    safe_write_text,
    sanitize_text,
    truncate_output,
    walk_files,
)


def test_version_is_0_3_0():
    assert VERSION == "0.3.0"


def test_walk_files_skips_disabled_dirs_and_bounds(tmp_path: Path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("print('a')\n", encoding="utf-8")
    (tmp_path / "src" / "b.py").write_text("print('b')\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.py").write_text("print('x')\n", encoding="utf-8")
    (tmp_path / "src" / "huge.py").write_text("x" * 100, encoding="utf-8")
    result = walk_files(tmp_path, suffixes={".py"}, max_files=10, max_bytes=50)
    paths = [rel for _, rel in result.files]
    assert paths == ["src/a.py", "src/b.py"]
    assert result.stats.skipped_large == 1

    limited = walk_files(tmp_path, suffixes={".py"}, max_files=1, max_bytes=50)
    assert [rel for _, rel in limited.files] == ["src/a.py"]
    assert limited.stats.truncated is True


def test_walk_files_does_not_follow_symlinks(tmp_path: Path):
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET = 1\n", encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / "ok.py").write_text("x = 1\n", encoding="utf-8")
    link = project / "link.py"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this platform")
    result = walk_files(project, suffixes={".py"})
    assert [rel for _, rel in result.files] == ["ok.py"]
    assert result.stats.skipped_symlink == 1


def test_test_path_detection():
    assert is_test_path("tests/test_auth.py") is True
    assert is_test_path("src/auth.test.ts") is True
    assert is_test_path("pkg/handler_test.go") is True
    assert is_test_path("src/auth.py") is False
    assert is_test_path("tests/conftest.py") is False


def test_redaction_covers_token_and_assignment_patterns():
    samples = [
        "prefix " + "AKIA" + "ABCDEFGHIJKLMNOP" + " suffix",
        "token=" + "ghp_" + "a" * 36,
        "github " + "github_pat_" + "b" * 30,
        "slack " + "xoxb-" + "1234567890-abcdef",
        "stripe " + "sk_live_" + "c" * 24,
        "openai " + "sk-" + "d" * 24,
        "google " + "AIza" + "e" * 35,
        "jwt eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
        "Authorization: Bearer " + "f" * 24,
        "postgres://user:" + "hunter2pass" + "@db.example/app",
        "-----BEGIN RSA " "PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
        'API_KEY = "' + "super_secret_value_123" + '"',
    ]
    for sample in samples:
        redacted, changed = redact_text(sample)
        assert changed is True, sample
        for marker in ("ABCDEFGHIJKLMNOP", "a" * 36, "b" * 30, "1234567890-abcdef", "c" * 24,
                       "d" * 24, "e" * 35, "a" * 12, "f" * 24, "hunter2pass", "MIIabc",
                       "super_secret_value_123"):
            assert marker not in redacted
    unchanged, changed = redact_text("API_KEY = os.environ['API_KEY']\n")
    assert changed is False
    assert unchanged == "API_KEY = os.environ['API_KEY']\n"


def test_sanitize_and_truncate():
    dirty = "\x1b[31merror\x1b[0m\x00 bad\r\nline\x07"
    clean = sanitize_text(dirty)
    assert "\x1b" not in clean
    assert "\x00" not in clean
    assert "\x07" not in clean
    assert "error" in clean and "\n" in clean

    long_text = "A" * 6000 + "B" * 6000 + "C" * 6000
    truncated, was_truncated = truncate_output(long_text, limit=200, head=50)
    assert was_truncated is True
    assert "truncated" in truncated
    assert truncated.startswith("A" * 50)
    assert truncated.endswith("C" * 50)
    short, flag = truncate_output("short")
    assert short == "short" and flag is False


def test_format_command_quotes_arguments():
    rendered = format_command(["python", "-m", "pytest", "a b"])
    assert '"a b"' in rendered
    assert rendered.startswith("python -m pytest")


def test_safe_write_text_creates_parent_and_overwrites(tmp_path: Path):
    target = tmp_path / "nested" / "report.md"
    result = safe_write_text(target, "first\n")
    assert result.exists() and target.read_text(encoding="utf-8") == "first\n"
    safe_write_text(target, "second\n")
    assert target.read_text(encoding="utf-8") == "second\n"
    with pytest.raises(IsADirectoryError):
        safe_write_text(tmp_path, "nope")
