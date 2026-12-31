#!/usr/bin/env python3
"""Conservative, dependency-free static checks for common risky code patterns.

Findings are indicators for human review, not confirmed vulnerabilities.
Secret-like values are never copied into output.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build", "target", ".next", ".pytest_cache", "__pycache__", ".idea", ".vscode"}
MAX_FILE_BYTES = 512_000
MAX_FILES = 5000

@dataclass
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    confidence: str = "medium"

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("SECRET001", "high", re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*['\"]([^'\"]{12,})['\"]"), "Possible hard-coded credential. Value suppressed; verify whether it is a real secret and rotate if exposed.", "medium"),
    ("SECRET002", "high", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key material marker found. Keep private keys out of source control.", "high"),
    ("PYSEC001", "high", re.compile(r"\beval\s*\("), "Dynamic eval call found. Confirm input cannot be controlled by an untrusted party.", "medium"),
    ("PYSEC002", "medium", re.compile(r"\bexec\s*\("), "Dynamic exec call found. Review whether execution of generated or untrusted code is necessary.", "medium"),
    ("PYSEC003", "high", re.compile(r"yaml\.load\s*\("), "yaml.load call found. Use safe loading for untrusted YAML and verify the loader explicitly.", "medium"),
    ("PYSEC004", "high", re.compile(r"subprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^\n]*shell\s*=\s*True"), "Subprocess uses shell=True. Review command construction and untrusted input handling.", "medium"),
    ("WEBSEC001", "medium", re.compile(r"dangerouslySetInnerHTML\s*="), "dangerouslySetInnerHTML found. Ensure content is sanitized with a context-appropriate sanitizer.", "medium"),
    ("WEBSEC002", "medium", re.compile(r"(?i)(?:allow_origins|cors_origins)\s*[:=]\s*\[?\s*['\"]\*['\"]"), "Wildcard CORS origin configuration found. Confirm this is intentional and credentials are not enabled.", "medium"),
    ("TLS001", "high", re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"), "TLS certificate verification appears disabled.", "high"),
    ("CONFIG001", "medium", re.compile(r"(?i)\bdebug\s*[:=]\s*(?:true|1|['\"]true['\"])") , "Debug mode appears enabled in a configuration/source file. Verify production settings.", "low"),
    ("CONTAINER001", "high", re.compile(r"(?i)\bprivileged\s*:\s*true\b"), "Container configuration appears to enable privileged mode.", "high"),
    ("CONTAINER002", "medium", re.compile(r"(?i)\bhostNetwork\s*:\s*true\b"), "Kubernetes host networking appears enabled. Confirm the exposure is required.", "medium"),
]


def scan(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    scanned = 0
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() not in {".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".cs", ".java", ".go", ".rs", ".php", ".rb", ".tf", ".sh"}:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        scanned += 1
        if scanned > MAX_FILES:
            break
        for line_no, line in enumerate(lines, 1):
            if "forge:ignore" in line:
                ignored = line.split("forge:ignore", 1)[1]
                if re.search(r"\ball\b", ignored, re.I) or any(rule_id in ignored for rule_id, *_ in RULES):
                    continue
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*", "<!--")):
                continue
            for rule_id, severity, pattern, message, confidence in RULES:
                if pattern.search(line):
                    findings.append(Finding(rule_id, severity, path.relative_to(root).as_posix(), line_no, message, confidence))
    return findings


def findings_as_dicts(root: Path) -> list[dict]:
    return [asdict(item) for item in scan(root)]
