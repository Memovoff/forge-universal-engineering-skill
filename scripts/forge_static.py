#!/usr/bin/env python3
"""Conservative, dependency-free static checks for common risky code patterns.

Findings are review indicators for human review, not confirmed vulnerabilities.
Secret-like values are never copied into output. Files are scanned read-only
and symlinks are not followed.
"""

from __future__ import annotations

import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import VERSION, WalkStats, read_text, walk_files  # noqa: E402

MAX_FILE_BYTES = 512_000
MAX_FILES = 5000

SCAN_SUFFIXES = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".cs",
        ".java",
        ".kt",
        ".go",
        ".rs",
        ".php",
        ".rb",
        ".tf",
        ".tfvars",
        ".sh",
        ".bash",
        ".ps1",
        ".sql",
        ".xml",
        ".properties",
        ".gradle",
    }
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Rule:
    rule_id: str
    severity: str
    confidence: str
    category: str
    pattern: re.Pattern[str]
    message: str
    quick: bool = False
    remediation: str = ""


@dataclass
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    confidence: str = "medium"
    category: str = "general"


RULES: list[Rule] = [
    Rule(
        "SECRET001",
        "high",
        "medium",
        "secrets",
        re.compile(
            r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|"
            r"auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|pwd)"
            r"\s*[:=]\s*['\"]([^'\"]{12,})['\"]"
        ),
        "Possible hard-coded credential. Value suppressed; verify whether it is a real secret and rotate if exposed.",
        quick=True,
        remediation="Move the value to a secret store or environment injection and rotate it if it was committed.",
    ),
    Rule(
        "SECRET002",
        "high",
        "high",
        "secrets",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        "Private key material marker found. Keep private keys out of source control.",
        quick=True,
        remediation="Remove the key from the repository, rotate it, and load keys from a protected secret store.",
    ),
    Rule(
        "SECRET003",
        "high",
        "high",
        "secrets",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AWS access key identifier pattern found. Value suppressed; verify and rotate if real.",
        quick=True,
        remediation="Revoke the key, use short-lived credentials or an instance role, and add secret scanning to CI.",
    ),
    Rule(
        "SECRET004",
        "high",
        "high",
        "secrets",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "GitHub token pattern found. Value suppressed; revoke the token if it is real.",
        quick=True,
        remediation="Revoke the token, use least-privilege GitHub App or fine-grained tokens, and scan history.",
    ),
    Rule(
        "SECRET005",
        "high",
        "high",
        "secrets",
        re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9_-]{20,}\b"),
        "API secret key pattern found. Value suppressed; verify and rotate if real.",
        quick=True,
        remediation="Rotate the key and load it from environment or a secret manager at runtime.",
    ),
    Rule(
        "SECRET006",
        "high",
        "high",
        "secrets",
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        "Slack token pattern found. Value suppressed; revoke it if real.",
        quick=True,
        remediation="Revoke the token and move it to a secret store.",
    ),
    Rule(
        "SECRET007",
        "high",
        "high",
        "secrets",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google API key pattern found. Value suppressed; restrict and rotate it if real.",
        quick=True,
        remediation="Rotate the key, restrict API and referrer scopes, and load it from configuration.",
    ),
    Rule(
        "SECRET008",
        "high",
        "medium",
        "secrets",
        re.compile(r"(?i)authorization['\"]?\s*[:=]\s*['\"]bearer\s+[A-Za-z0-9._~+/-]{16,}"),
        "Hard-coded Bearer authorization value found. Value suppressed; verify whether it is real.",
        remediation="Use runtime token injection and never commit bearer credentials.",
    ),
    Rule(
        "PYSEC001",
        "high",
        "medium",
        "injection",
        re.compile(r"\beval\s*\("),
        "Dynamic eval call found. Confirm input cannot be controlled by an untrusted party.",
        quick=True,
        remediation="Replace eval with explicit parsing or a restricted dispatcher.",
    ),
    Rule(
        "PYSEC002",
        "medium",
        "medium",
        "injection",
        re.compile(r"\bexec\s*\("),
        "Dynamic exec call found. Review whether execution of generated or untrusted code is necessary.",
        quick=True,
        remediation="Avoid dynamic code execution; use explicit functions or safe interpreters.",
    ),
    Rule(
        "PYSEC003",
        "high",
        "medium",
        "deserialization",
        re.compile(r"\byaml\.load\s*\("),
        "yaml.load call found. Use safe loading for untrusted YAML and verify the loader explicitly.",
        quick=True,
        remediation="Use yaml.safe_load or an explicit safe Loader.",
    ),
    Rule(
        "PYSEC004",
        "high",
        "medium",
        "injection",
        re.compile(r"subprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^\n]*shell\s*=\s*True"),
        "Subprocess uses shell=True. Review command construction and untrusted input handling.",
        quick=True,
        remediation="Pass an argument list with shell=False and validate all dynamic arguments.",
    ),
    Rule(
        "PYSEC005",
        "medium",
        "medium",
        "deserialization",
        re.compile(r"\b(?:pickle|_pickle|cPickle)\.loads?\s*\("),
        "pickle deserialization call found. Never unpickle untrusted data.",
        remediation="Use a safe data format such as JSON and validate the schema.",
    ),
    Rule(
        "PYSEC006",
        "high",
        "medium",
        "injection",
        re.compile(r"\bos\.system\s*\("),
        "os.system call found. Command construction may allow shell injection.",
        quick=True,
        remediation="Use subprocess with an argument array, shell=False, and a timeout.",
    ),
    Rule(
        "INJ001",
        "high",
        "medium",
        "injection",
        re.compile(
            r"(?i)(?:execute|executemany|raw)\s*\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%))"
        ),
        "SQL query appears to be built with string formatting or concatenation. Verify parameterization.",
        remediation="Use parameterized queries or framework query builders with bound parameters.",
    ),
    Rule(
        "INJ002",
        "medium",
        "medium",
        "injection",
        re.compile(r"\bchild_process\.(?:exec|execSync)\s*\("),
        "child_process.exec call found. Prefer execFile/spawn with an argument array.",
        remediation="Avoid shell interpolation and use spawn/execFile with fixed executables.",
    ),
    Rule(
        "WEBSEC001",
        "medium",
        "medium",
        "web",
        re.compile(r"dangerouslySetInnerHTML\s*="),
        "dangerouslySetInnerHTML found. Ensure content is sanitized with a context-appropriate sanitizer.",
        remediation="Render text normally or sanitize HTML with a maintained sanitizer library.",
    ),
    Rule(
        "WEBSEC002",
        "medium",
        "medium",
        "web",
        re.compile(r"(?i)(?:allow_origins|cors_origins)\s*[:=]\s*\[?\s*['\"]\*['\"]"),
        "Wildcard CORS origin configuration found. Confirm this is intentional and credentials are not enabled.",
        remediation="Restrict CORS to explicit trusted origins and avoid credentialed wildcard policies.",
    ),
    Rule(
        "TLS001",
        "high",
        "high",
        "transport",
        re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"),
        "TLS certificate verification appears disabled.",
        quick=True,
        remediation="Keep certificate verification enabled; configure a trusted CA bundle instead.",
    ),
    Rule(
        "CONFIG001",
        "medium",
        "low",
        "configuration",
        re.compile(r"(?i)\bdebug\s*[:=]\s*(?:true|1|['\"]true['\"])"),
        "Debug mode appears enabled in a configuration/source file. Verify production settings.",
        remediation="Disable debug mode in production and gate it behind an explicit development configuration.",
    ),
    Rule(
        "CONTAINER001",
        "high",
        "high",
        "container",
        re.compile(r"(?i)\bprivileged\s*:\s*true\b"),
        "Container configuration appears to enable privileged mode.",
        quick=True,
        remediation="Remove privileged mode and grant only the specific capabilities required.",
    ),
    Rule(
        "CONTAINER002",
        "medium",
        "medium",
        "container",
        re.compile(r"(?i)\bhostNetwork\s*:\s*true\b"),
        "Kubernetes host networking appears enabled. Confirm the exposure is required.",
        remediation="Use a normal pod network and explicit Service/Ingress exposure.",
    ),
    Rule(
        "AUTH001",
        "high",
        "medium",
        "authentication",
        re.compile(
            r"(?i)(?:verify_signature['\"]?\s*:\s*false|algorithms\s*[:=]\s*\[\s*['\"]none['\"]\s*\])"
        ),
        "JWT signature verification appears disabled or set to 'none'.",
        quick=True,
        remediation="Always verify token signatures with an explicit allowlist of algorithms.",
    ),
    Rule(
        "FS001",
        "medium",
        "low",
        "filesystem",
        re.compile(r"\.extractall\s*\("),
        "Archive extractall call found. Verify archive member paths cannot escape the target directory.",
        remediation="Validate each member path stays inside the destination and bound extracted size.",
    ),
]


def _eligible_filename(name: str) -> bool:
    lower = name.lower()
    suffix = Path(name).suffix.lower()
    if suffix in SCAN_SUFFIXES:
        return True
    if lower in {"dockerfile", "containerfile"} or lower.startswith(("dockerfile.", "containerfile.")):
        return True
    if lower == ".env":
        return True
    if lower.startswith(".env.") and not lower.endswith((".example", ".sample", ".template")):
        return True
    return False


def _parse_ignore_directive(line: str, prefix: str) -> tuple[bool, set[str]]:
    """Parse a suppression directive into ``(ignore_all, rule_ids)``."""
    marker = line.find(prefix)
    if marker < 0:
        return False, set()
    remainder = line[marker + len(prefix) :].strip()
    if re.match(r"(?i)^all\b", remainder):
        return True, set()
    return False, {token.upper() for token in re.findall(r"[A-Za-z]+[0-9]+", remainder)}


@dataclass
class StaticScanResult:
    findings: list[Finding] = field(default_factory=list)
    scan: WalkStats = field(default_factory=WalkStats)
    rules_evaluated: list[str] = field(default_factory=list)
    level: str = "full"
    skipped_large: int = 0


def scan_with_stats(
    root: Path,
    *,
    level: str = "full",
    rule_ids: list[str] | None = None,
    max_files: int = MAX_FILES,
    max_bytes: int = MAX_FILE_BYTES,
) -> StaticScanResult:
    """Scan a project and return findings plus explicit scan statistics."""
    root = root.resolve()
    selected = [rule for rule in RULES if level != "quick" or rule.quick]
    if rule_ids is not None:
        wanted = set(rule_ids)
        selected = [rule for rule in selected if rule.rule_id in wanted]
    walk = walk_files(
        root,
        suffixes=None,
        filename_predicate=_eligible_filename,
        max_files=max_files,
        max_bytes=max_bytes,
    )
    result = StaticScanResult(
        rules_evaluated=[rule.rule_id for rule in selected],
        level=level,
        scan=walk.stats,
        skipped_large=walk.stats.skipped_large,
    )

    for path, rel in walk.files:
        content = read_text(path, max_bytes)
        if content is None:
            walk.stats.skipped_unreadable += 1
            continue
        pending_active = False
        pending_all = False
        pending_ids: set[str] = set()
        for line_no, line in enumerate(content.splitlines(), 1):
            line_pending_active = pending_active
            line_pending_all = pending_all
            line_pending_ids = pending_ids
            pending_active = False
            pending_all = False
            pending_ids = set()

            if "forge:ignore-next-line" in line:
                pending_active = True
                pending_all, pending_ids = _parse_ignore_directive(
                    line, "forge:ignore-next-line"
                )
                continue

            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*", "<!--")):
                continue

            same_all = False
            same_ids: set[str] = set()
            if "forge:ignore" in line:
                same_all, same_ids = _parse_ignore_directive(line, "forge:ignore")

            for rule in selected:
                if not rule.pattern.search(line):
                    continue
                if line_pending_active and (line_pending_all or rule.rule_id in line_pending_ids):
                    continue
                if same_all or rule.rule_id in same_ids:
                    continue
                result.findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        path=rel,
                        line=line_no,
                        message=rule.message,
                        confidence=rule.confidence,
                        category=rule.category,
                    )
                )

    result.findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item.severity, 9),
            item.path,
            item.line,
            item.rule_id,
        )
    )
    return result


def scan(root: Path, level: str = "full") -> list[Finding]:
    """Return heuristic findings for ``root`` (compatibility helper)."""
    return scan_with_stats(root, level=level).findings


def findings_as_dicts(root: Path, level: str = "full") -> list[dict]:
    """Return heuristic findings as JSON-serializable dictionaries."""
    return [asdict(item) for item in scan(root, level=level)]


def analyze_static(root: Path, level: str = "full") -> dict:
    """Run the static indicator scan and return a structured report section."""
    if level in {"off", "none", ""}:
        return {
            "engine": "Forge Static Indicators",
            "version": VERSION,
            "depth": "off",
            "executed": False,
            "findings": [],
            "summary": {"total": 0, "by_severity": {}, "by_category": {}},
            "rules_evaluated": [],
            "scan_stats": {},
            "limitations": ["Static indicator scan was disabled for this run."],
        }
    level = "quick" if level == "quick" else "full"
    result = scan_with_stats(root, level=level)
    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for item in result.findings:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_category[item.category] = by_category.get(item.category, 0) + 1
    rules_by_id = {rule.rule_id: rule for rule in RULES}
    findings = []
    for item in result.findings:
        entry = asdict(item)
        rule = rules_by_id.get(item.rule_id)
        if rule:
            entry["remediation"] = rule.remediation
        findings.append(entry)
    return {
        "engine": "Forge Static Indicators",
        "version": VERSION,
        "depth": level,
        "executed": True,
        "findings": findings,
        "summary": {
            "total": len(result.findings),
            "by_severity": by_severity,
            "by_category": by_category,
        },
        "rules_evaluated": result.rules_evaluated,
        "rules_total": len(RULES),
        "scan_stats": asdict(result.scan),
        "limitations": [
            "Findings are pattern-based review indicators, not confirmed vulnerabilities.",
            "The scanner does not perform data-flow, taint, or runtime analysis.",
            "Absence of findings does not mean the code is secure.",
            "Secret-like values are suppressed from finding output; rotate any real exposed credential.",
            "Files larger than the size limit, symlinks, and skipped directories are not scanned.",
        ]
        + (["Quick depth evaluates only high-signal rules."] if level == "quick" else []),
    }


def main() -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Run Forge heuristic static indicator checks.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--level", choices=("quick", "full"), default="full")
    parser.add_argument("--json", type=Path, help="Write findings as JSON")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    report = analyze_static(root, level=args.level)
    text = json.dumps(report, indent=2, ensure_ascii=False)
    print(text)
    if args.json:
        args.json.resolve().write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
