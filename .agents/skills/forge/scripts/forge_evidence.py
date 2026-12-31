#!/usr/bin/env python3
"""Evidence collection for Forge.

Every executed command, unavailable tool, skipped check, and internal analysis
is recorded with its status, timestamps, duration, tool version, and redacted
output. Reports distinguish executed verification from unverified gaps.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import (  # noqa: E402
    VERSION,
    format_command,
    redact_text,
    sanitize_text,
    truncate_output,
    utc_now_iso,
)

EXECUTED_STATUSES = {"PASS", "FAIL", "TIMEOUT", "ERROR"}
GAP_STATUSES = {"UNAVAILABLE", "SKIPPED", "TIMEOUT", "ERROR"}
OUTPUT_LIMIT = 12_000


@dataclass
class EvidenceRecord:
    id: str
    kind: str
    name: str
    category: str
    status: str
    command: list[str] | None = None
    command_display: str = ""
    tool: str = ""
    tool_version: str = ""
    return_code: int | None = None
    duration_seconds: float = 0.0
    started_at: str = ""
    output: str = ""
    summary: str = ""
    note: str = ""
    skip_reason: str = ""
    redacted: bool = False
    output_truncated: bool = False
    selected_by: str = ""
    caveats: list[str] = field(default_factory=list)


_VERSION_ARGS: dict[str, list[str]] = {
    "python": ["--version"],
    "python3": ["--version"],
    "pytest": ["--version"],
    "ruff": ["--version"],
    "mypy": ["--version"],
    "bandit": ["--version"],
    "pip-audit": ["--version"],
    "semgrep": ["--version"],
    "gitleaks": ["version"],
    "npm": ["--version"],
    "pnpm": ["--version"],
    "yarn": ["--version"],
    "bun": ["--version"],
    "node": ["--version"],
    "dotnet": ["--version"],
    "mvn": ["-version"],
    "gradle": ["--version"],
    "go": ["version"],
    "cargo": ["--version"],
    "govulncheck": ["-version"],
    "cargo-audit": ["--version"],
    "tsc": ["--version"],
}


def _binary_name(command0: str) -> str:
    name = Path(str(command0)).name.lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name.endswith(".cmd") or name.endswith(".bat"):
        name = name[:-4]
    return name


def probe_tool_version(
    executable: str,
    cwd: Path,
    cache: dict[str, str] | None = None,
) -> str:
    """Detect a tool version safely with a short timeout; return '' on failure."""
    cache = cache if cache is not None else {}
    candidate = shutil.which(executable) or (executable if Path(executable).exists() else None)
    key = str(candidate or executable)
    if key in cache:
        return cache[key]
    if not candidate:
        cache[key] = ""
        return ""
    name = _binary_name(candidate)
    args = _VERSION_ARGS.get(name, ["--version"])
    try:
        completed = subprocess.run(
            [candidate, *args],
            cwd=str(cwd),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
            env={**os.environ, "NO_COLOR": "1", "GIT_TERMINAL_PROMPT": "0"},
        )
        text = sanitize_text(completed.stdout or "")
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        first, _ = redact_text(first)
        version = first[:160]
    except (OSError, subprocess.SubprocessError):
        version = ""
    cache[key] = version
    return version


@dataclass
class EvidenceSummary:
    total_records: int
    commands: int
    analyses: int
    passed: int
    failed: int
    timeouts: int
    errors: int
    unavailable: int
    skipped: int
    completed_analyses: int
    executed_verification: int
    redacted_records: int
    truncated_records: int


class EvidenceCollector:
    """Collects structured evidence for one audit run."""

    def __init__(self, root: Path, profile: str) -> None:
        self.root = root.resolve()
        self.profile = profile
        self.records: list[EvidenceRecord] = []
        self.tool_versions: dict[str, str] = {}
        self._counter = 0

    def _next_id(self) -> str:
        self._counter += 1
        return f"EV-{self._counter:03d}"

    def _record_command(
        self,
        *,
        name: str,
        command: list[str],
        category: str,
        status: str,
        duration_seconds: float,
        return_code: int | None,
        output: str,
        note: str,
        skip_reason: str,
        started_at: str,
        redacted: bool = False,
        output_truncated: bool = False,
        summary: str = "",
        tool_version: str = "",
        caveats: list[str] | None = None,
        kind: str = "command",
        tool: str | None = None,
    ) -> EvidenceRecord:
        record = EvidenceRecord(
            id=self._next_id(),
            kind=kind,
            name=name,
            category=category,
            status=status,
            command=list(command) if command else None,
            command_display=format_command(command) if command else "",
            tool=tool if tool is not None else (_binary_name(command[0]) if command else ""),
            tool_version=tool_version,
            return_code=return_code,
            duration_seconds=round(duration_seconds, 3),
            started_at=started_at,
            output=output,
            summary=summary,
            note=note,
            skip_reason=skip_reason,
            redacted=redacted,
            output_truncated=output_truncated,
            selected_by=self.profile,
            caveats=list(caveats or []),
        )
        self.records.append(record)
        return record

    def add_command(
        self,
        *,
        name: str,
        command: list[str],
        category: str,
        note: str = "",
        timeout: int = 300,
        env: dict[str, str] | None = None,
        caveats: list[str] | None = None,
    ) -> EvidenceRecord:
        """Execute one command with a timeout, capture redacted output, and record it."""
        started_at = utc_now_iso()
        start = time.monotonic()
        run_env = {
            **os.environ,
            "CI": "1",
            "NO_COLOR": "1",
            "FORCE_COLOR": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "PYTHONIOENCODING": "utf-8",
        }
        if env:
            run_env.update(env)
        version = probe_tool_version(command[0], self.root, self.tool_versions)
        raw_output = ""
        try:
            completed = subprocess.run(
                command,
                cwd=str(self.root),
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                env=run_env,
            )
            raw_output = completed.stdout or ""
            status = "PASS" if completed.returncode == 0 else "FAIL"
            return_code: int | None = completed.returncode
            final_note = note
        except subprocess.TimeoutExpired as exc:
            raw_output = exc.stdout or ""
            if isinstance(raw_output, bytes):
                raw_output = raw_output.decode("utf-8", errors="replace")
            status = "TIMEOUT"
            return_code = None
            final_note = f"Exceeded timeout of {timeout}s. {note}".strip()
        except OSError as exc:
            raw_output = ""
            status = "ERROR"
            return_code = None
            final_note = f"{exc}. {note}".strip()
        duration = time.monotonic() - start
        cleaned = sanitize_text(str(raw_output))
        redacted_text, was_redacted = redact_text(cleaned)
        output, was_truncated = truncate_output(redacted_text, OUTPUT_LIMIT)
        return self._record_command(
            name=name,
            command=command,
            category=category,
            status=status,
            duration_seconds=duration,
            return_code=return_code,
            output=output,
            note=final_note,
            skip_reason="",
            started_at=started_at,
            redacted=was_redacted,
            output_truncated=was_truncated,
            tool_version=version,
            caveats=caveats,
        )

    def add_unavailable(
        self,
        *,
        name: str,
        command: list[str],
        category: str,
        reason: str,
        note: str = "",
    ) -> EvidenceRecord:
        return self._record_command(
            name=name,
            command=command,
            category=category,
            status="UNAVAILABLE",
            duration_seconds=0.0,
            return_code=None,
            output="",
            note=note,
            skip_reason=reason,
            started_at=utc_now_iso(),
            summary=f"Not run: {reason}",
        )

    def add_skipped(
        self,
        *,
        name: str,
        command: list[str] | None,
        category: str,
        reason: str,
        note: str = "",
    ) -> EvidenceRecord:
        return self._record_command(
            name=name,
            command=command or [],
            category=category,
            status="SKIPPED",
            duration_seconds=0.0,
            return_code=None,
            output="",
            note=note,
            skip_reason=reason,
            started_at=utc_now_iso(),
            summary=f"Skipped: {reason}",
        )

    def add_analysis(
        self,
        *,
        name: str,
        category: str,
        status: str,
        summary: str,
        duration_seconds: float = 0.0,
        note: str = "",
        skip_reason: str = "",
        caveats: list[str] | None = None,
    ) -> EvidenceRecord:
        record = EvidenceRecord(
            id=self._next_id(),
            kind="analysis",
            name=name,
            category=category,
            status=status,
            duration_seconds=round(duration_seconds, 3),
            started_at=utc_now_iso(),
            summary=summary,
            note=note,
            skip_reason=skip_reason,
            selected_by=self.profile,
            caveats=list(caveats or []),
        )
        self.records.append(record)
        return record

    def summary(self) -> EvidenceSummary:
        records = self.records
        commands = [r for r in records if r.kind == "command"]
        analyses = [r for r in records if r.kind == "analysis"]
        executed_verification = len(
            [r for r in commands if r.status in EXECUTED_STATUSES]
        ) + len(
            [r for r in analyses if r.category == "syntax" and r.status in {"PASS", "FAIL"}]
        )
        return EvidenceSummary(
            total_records=len(records),
            commands=len(commands),
            analyses=len(analyses),
            passed=len([r for r in records if r.status == "PASS"]),
            failed=len([r for r in records if r.status == "FAIL"]),
            timeouts=len([r for r in records if r.status == "TIMEOUT"]),
            errors=len([r for r in records if r.status == "ERROR"]),
            unavailable=len([r for r in records if r.status == "UNAVAILABLE"]),
            skipped=len([r for r in records if r.status == "SKIPPED"]),
            completed_analyses=len([r for r in analyses if r.status in {"COMPLETED", "PARTIAL"}]),
            executed_verification=executed_verification,
            redacted_records=len([r for r in records if r.redacted]),
            truncated_records=len([r for r in records if r.output_truncated]),
        )

    def command_records(self) -> list[EvidenceRecord]:
        return [record for record in self.records if record.kind == "command"]

    def unverified_gaps(self) -> list[dict[str, str]]:
        gaps: list[dict[str, str]] = []
        for record in self.records:
            if record.status in GAP_STATUSES:
                gaps.append(
                    {
                        "evidence_id": record.id,
                        "name": record.name,
                        "category": record.category,
                        "status": record.status,
                        "reason": record.skip_reason or record.note or record.summary,
                    }
                )
        return gaps

    def to_dict(self) -> dict:
        summary = self.summary()
        return {
            "version": VERSION,
            "records": [asdict(record) for record in self.records],
            "summary": asdict(summary),
            "tool_versions": dict(sorted(self.tool_versions.items())),
        }
