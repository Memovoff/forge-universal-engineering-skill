#!/usr/bin/env python3
"""Shared primitives for Forge helpers.

This module is dependency-free and contains only safe, read-mostly utilities:
bounded project traversal, secret redaction, text sanitization, and atomic
report writing. It never executes project code.
"""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.3.1"

# Directories that never contain first-party source worth analysing.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        "target",
        "out",
        "coverage",
        "htmlcov",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".cache",
        "__pycache__",
        ".idea",
        ".vscode",
        ".terraform",
        "vendor",
        "Pods",
        ".gradle",
        ".kotlin",
        "bin",
        "obj",
    }
)

CODE_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".cs",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hh",
        ".hpp",
        ".php",
        ".rb",
        ".swift",
        ".scala",
        ".lua",
    }
)

TEXT_CONFIG_SUFFIXES = frozenset(
    {
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".properties",
        ".tf",
        ".tfvars",
        ".sh",
        ".bash",
        ".ps1",
        ".sql",
        ".gradle",
        ".lock",
    }
)

TEST_DIR_PARTS = frozenset({"test", "tests", "__tests__", "spec", "specs", "testing"})

TEST_FILE_PATTERNS = (
    re.compile(r"^test_.*\.py$"),
    re.compile(r"^.*_test\.py$"),
    re.compile(r"^conftest\.py$"),
    re.compile(r"^.*\.(?:test|spec)\.(?:js|jsx|ts|tsx|mjs|cjs)$"),
    re.compile(r"^.*_test\.go$"),
    re.compile(r"^.*(?:Test|Tests|IT)\.(?:java|kt|cs)$"),
)


def utc_now_iso() -> str:
    """Return the current UTC time in ISO-8601 form with second precision."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def is_test_path(rel_path: str) -> bool:
    """Heuristically decide whether a repository-relative POSIX path is a test file."""
    normalized = rel_path.replace("\\", "/")
    parts = normalized.split("/")
    name = parts[-1]
    if name == "conftest.py":
        return False
    if any(part.lower() in TEST_DIR_PARTS for part in parts[:-1]):
        return True
    return any(pattern.match(name) for pattern in TEST_FILE_PATTERNS)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


@dataclass
class WalkStats:
    """Counters describing what a bounded walk actually inspected."""

    matched: int = 0
    skipped_large: int = 0
    skipped_symlink: int = 0
    skipped_unreadable: int = 0
    truncated: bool = False
    max_files: int = 0
    max_bytes: int = 0


@dataclass
class WalkResult:
    files: list[tuple[Path, str]] = field(default_factory=list)
    stats: WalkStats = field(default_factory=WalkStats)


def walk_files(
    root: Path,
    *,
    suffixes: Iterable[str] | None = None,
    filename_predicate: Callable[[str], bool] | None = None,
    max_files: int = 5000,
    max_bytes: int = 512_000,
    skip_dirs: Iterable[str] | None = None,
) -> WalkResult:
    """Return bounded, deterministic project files without following symlinks.

    ``filename_predicate`` receives the file name (not the path). Files outside
    ``suffixes`` and files rejected by the predicate are ignored entirely. Files
    larger than ``max_bytes`` are counted in ``stats.skipped_large``. Once
    ``max_files`` matching files are collected, ``stats.truncated`` is set and
    traversal stops.
    """
    root = root.resolve()
    allowed = {suffix.lower() for suffix in suffixes} if suffixes is not None else None
    skip = set(SKIP_DIRS) | set(skip_dirs or ())
    result = WalkResult()
    result.stats.max_files = max_files
    result.stats.max_bytes = max_bytes

    if not root.is_dir():
        return result

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            candidate = current / name
            if name in skip:
                continue
            if candidate.is_symlink() or not _is_within(candidate, root):
                result.stats.skipped_symlink += 1
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            path = current / name
            if allowed is not None and path.suffix.lower() not in allowed:
                continue
            if filename_predicate is not None and not filename_predicate(name):
                continue
            if path.is_symlink():
                result.stats.skipped_symlink += 1
                continue
            try:
                stat = path.stat()
            except OSError:
                result.stats.skipped_unreadable += 1
                continue
            if not path.is_file():
                continue
            if stat.st_size > max_bytes:
                result.stats.skipped_large += 1
                continue
            if result.stats.matched >= max_files:
                result.stats.truncated = True
                return result
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                continue
            result.files.append((path, rel))
            result.stats.matched += 1

    return result


def read_text(path: Path, max_bytes: int = 512_000) -> str | None:
    """Read a text file safely, returning ``None`` when unavailable or too large."""
    try:
        if path.is_symlink() or path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_URL_CREDENTIAL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization)\s*[:=]\s*bearer\s+)([A-Za-z0-9._~+/=-]{12,})"
)
_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token"
    r"|client[_-]?secret|private[_-]?key|password|passwd|pwd)\b\s*[:=]\s*)(['\"]?)"
    r"([^\s'\",;]{8,})\2"
)
_PLACEHOLDER_PREFIXES = (
    "os.",
    "process.env",
    "env.",
    "getenv",
    "$",
    "<",
    "{",
    "your_",
    "your-",
    "example",
    "placeholder",
    "changeme",
    "redacted",
    "***",
)


def _redact_assignment(match: re.Match[str]) -> str:
    value = match.group(3)
    lowered = value.lower()
    if lowered.startswith(_PLACEHOLDER_PREFIXES) or value.startswith("[REDACTED"):
        return match.group(0)
    return f"{match.group(1)}{match.group(2)}[REDACTED]{match.group(2)}"


def redact_text(text: str) -> tuple[str, bool]:
    """Redact common secret forms from text. Returns ``(redacted_text, changed)``."""
    if not text:
        return text, False
    original = text
    text = _PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", text)
    text = _URL_CREDENTIAL_RE.sub(r"\1[REDACTED]\3", text)
    text = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", text)
    for pattern, replacement in _TOKEN_PATTERNS:
        text = pattern.sub(replacement, text)
    text = _SECRET_ASSIGN_RE.sub(_redact_assignment, text)
    return text, text != original


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def sanitize_text(text: str) -> str:
    """Remove ANSI escapes and unsafe control characters; normalize newlines."""
    text = strip_ansi(text or "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _CONTROL_RE.sub("", text)


def truncate_output(text: str, limit: int = 12_000, head: int = 5_000) -> tuple[str, bool]:
    """Keep head and tail of long output with an explicit truncation marker."""
    if len(text) <= limit:
        return text, False
    tail = max(limit - head, 0)
    omitted = len(text) - head - tail
    marker = f"\n... [output truncated: {omitted} characters omitted] ...\n"
    return text[:head] + marker + (text[-tail:] if tail else ""), True


def format_command(command: Iterable[str]) -> str:
    """Render an argument list for display without invoking a shell."""
    rendered: list[str] = []
    for arg in command:
        text = str(arg)
        if text and all(ch.isalnum() or ch in "._/:\\=+-@" for ch in text):
            rendered.append(text)
        else:
            escaped = text.replace('"', '\\"')
            rendered.append(f'"{escaped}"')
    return " ".join(rendered)


def safe_write_text(destination: Path, content: str) -> Path:
    """Write text atomically, replacing a symlink itself rather than its target."""
    destination = Path(destination)
    if destination.exists() and destination.is_dir():
        raise IsADirectoryError(f"Destination is a directory: {destination}")
    parent = destination.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        dir=str(parent), prefix=f".{destination.name}.", suffix=".tmp"
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(temp_path, destination)
    except BaseException:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return destination.absolute()


def relative_posix(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return path.name


def dedupe(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))
