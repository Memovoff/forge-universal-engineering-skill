#!/usr/bin/env python3
"""Code quality intelligence for Forge.

Dependency-free heuristics for oversized units, approximate complexity,
many-parameter functions, swallowed/broad exceptions, mutable defaults,
empty catch blocks, and exact normalized-line duplication. Findings are review
indicators, not style violations or proof of defects.
"""

from __future__ import annotations

import ast
import re
import sys
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import CODE_SUFFIXES, VERSION, is_test_path, read_text, walk_files  # noqa: E402
from forge_profiles import QUALITY_THRESHOLDS  # noqa: E402

MAX_QUALITY_FILES = 4000
MAX_QUALITY_BYTES = 512_000
MAX_REPORTED_FINDINGS = 120
MAX_DUPLICATE_FINDINGS = 10
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_BRANCH_NODES = (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)
_EMPTY_CATCH_RE = re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}", re.S)
_NON_TRIVIAL_MIN_LENGTH = 4


def _finding(
    category: str,
    severity: str,
    confidence: str,
    path: str,
    line: int,
    message: str,
    *,
    symbol: str = "",
    metric: Any = None,
    threshold: Any = None,
) -> dict[str, Any]:
    return {
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "path": path,
        "line": line,
        "symbol": symbol,
        "message": message,
        "metric": metric,
        "threshold": threshold,
    }


def _function_complexity(function: ast.AST) -> int:
    complexity = 1
    stack: list[ast.AST] = []
    if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        stack.extend(reversed(function.body))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, _BRANCH_NODES):
            complexity += 1
        elif isinstance(node, ast.BoolOp):
            complexity += max(len(node.values) - 1, 0)
        elif isinstance(node, ast.comprehension):
            complexity += 1 + len(node.ifs)
        elif isinstance(node, ast.Match):  # type: ignore[attr-defined]
            complexity += max(len(node.cases) - 1, 0)
        stack.extend(reversed(list(ast.iter_child_nodes(node))))
    return complexity


def _param_count(function: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    args = function.args
    names = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    count = len(names)
    if count and names[0].arg in {"self", "cls"}:
        decorators = {
            item.id if isinstance(item, ast.Name) else getattr(item, "attr", "")
            for item in function.decorator_list
        }
        if "staticmethod" not in decorators:
            count -= 1
    return count


def _is_swallowed_handler(handler: ast.ExceptHandler) -> bool:
    statements = [
        stmt
        for stmt in handler.body
        if not (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )
    ]
    if not statements:
        return True
    for stmt in statements:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
            continue
        if isinstance(stmt, ast.Return) and (
            stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)
        ):
            continue
        return False
    return True


def _broad_handler(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name) and handler.type.id in {"Exception", "BaseException"}:
        return True
    return False


def _analyze_python_file(
    rel: str,
    content: str,
    thresholds: dict[str, Any],
    parse_warnings: list[str],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    findings: list[dict[str, Any]] = []
    counts = {"functions": 0, "classes": 0}
    try:
        tree = ast.parse(content, filename=rel)
    except (SyntaxError, ValueError) as exc:
        parse_warnings.append(f"{rel}: Python parse error ({exc.__class__.__name__})")
        return findings, counts

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            counts["functions"] += 1
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            length = end - node.lineno + 1
            qualified = node.name
            if length > thresholds["function_lines"]:
                findings.append(
                    _finding(
                        "large-function",
                        "medium",
                        "high",
                        rel,
                        node.lineno,
                        f"Function '{qualified}' spans {length} lines (threshold {thresholds['function_lines']}).",
                        symbol=qualified,
                        metric=length,
                        threshold=thresholds["function_lines"],
                    )
                )
            complexity = _function_complexity(node)
            if complexity > thresholds["complexity"]:
                findings.append(
                    _finding(
                        "high-complexity",
                        "medium",
                        "high",
                        rel,
                        node.lineno,
                        f"Function '{qualified}' has approximate branch complexity {complexity} "
                        f"(threshold {thresholds['complexity']}).",
                        symbol=qualified,
                        metric=complexity,
                        threshold=thresholds["complexity"],
                    )
                )
            params = _param_count(node)
            if params > thresholds["max_params"]:
                findings.append(
                    _finding(
                        "many-parameters",
                        "low",
                        "high",
                        rel,
                        node.lineno,
                        f"Function '{qualified}' takes {params} parameters (threshold {thresholds['max_params']}).",
                        symbol=qualified,
                        metric=params,
                        threshold=thresholds["max_params"],
                    )
                )
            for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d]:
                if isinstance(default, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
                    findings.append(
                        _finding(
                            "mutable-default",
                            "low",
                            "high",
                            rel,
                            node.lineno,
                            f"Function '{qualified}' uses a mutable default argument.",
                            symbol=qualified,
                        )
                    )
                    break

        elif isinstance(node, ast.ClassDef):
            counts["classes"] += 1
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            length = end - node.lineno + 1
            methods = len([item for item in node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))])
            if length > thresholds["class_lines"] or methods > thresholds["class_methods"]:
                findings.append(
                    _finding(
                        "large-class",
                        "medium",
                        "high",
                        rel,
                        node.lineno,
                        f"Class '{node.name}' spans {length} lines with {methods} methods "
                        f"(thresholds {thresholds['class_lines']} lines / {thresholds['class_methods']} methods).",
                        symbol=node.name,
                        metric=length,
                        threshold=thresholds["class_lines"],
                    )
                )

        elif isinstance(node, ast.ExceptHandler):
            swallowed = _is_swallowed_handler(node)
            if _broad_handler(node):
                kind = "bare except" if node.type is None else "except Exception/BaseException"
                if swallowed:
                    message = f"{kind} swallows the exception without logging or handling ({rel}:{node.lineno})."
                    category = "swallowed-exception"
                else:
                    message = f"{kind} catches overly broad exceptions; confirm intentional handling."
                    category = "broad-exception"
                findings.append(
                    _finding(
                        category,
                        "medium",
                        "medium",
                        rel,
                        node.lineno,
                        message,
                        metric=kind,
                    )
                )
    return findings, counts


def _normalized_lines(content: str) -> list[str]:
    normalized: list[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        if stripped in {"}", "{", ");", "})", "else:", "try:", "end", ");", "],", "})"}:
            continue
        if len(stripped) < _NON_TRIVIAL_MIN_LENGTH:
            continue
        normalized.append(stripped)
    return normalized


def _detect_duplication(
    code_files: list[tuple[Path, str]],
    block_lines: int,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: dict[tuple[str, ...], tuple[str, int]] = {}
    reported_spans: dict[str, list[tuple[int, int]]] = {}
    for path, rel in code_files:
        if is_test_path(rel):
            continue
        content = read_text(path, MAX_QUALITY_BYTES)
        if content is None or content.count("\n") + 1 < block_lines:
            continue
        lines = _normalized_lines(content)
        if len(lines) < block_lines:
            continue
        # Keep a parallel map from normalized-line index to original 1-based line number.
        original_index: list[int] = []
        skipped_tokens = {"}", "{", ");", "})", "else:", "try:", "end", "],"}
        for original_no, raw_line in enumerate(content.splitlines(), 1):
            stripped = raw_line.strip()
            if (
                not stripped
                or stripped.startswith(("#", "//", "*", "/*"))
                or stripped in skipped_tokens
                or len(stripped) < _NON_TRIVIAL_MIN_LENGTH
            ):
                continue
            original_index.append(original_no)
        for start in range(0, len(lines) - block_lines + 1):
            window = tuple(lines[start : start + block_lines])
            line_no = original_index[start] if start < len(original_index) else start + 1
            spans = reported_spans.setdefault(rel, [])
            if any(low <= line_no <= high for low, high in spans):
                continue
            previous = seen.get(window)
            if previous is None:
                seen[window] = (rel, line_no)
                continue
            previous_path, previous_line = previous
            if previous_path == rel and abs(previous_line - line_no) < block_lines:
                continue
            if any(low <= previous_line <= high for low, high in reported_spans.get(previous_path, [])):
                continue
            findings.append(
                _finding(
                    "duplication",
                    "low",
                    "medium",
                    rel,
                    line_no,
                    f"Exact {block_lines}-line normalized block also appears at "
                    f"{previous_path}:{previous_line}; review for extraction (may be legitimate boilerplate).",
                    symbol=f"{previous_path}:{previous_line}",
                    metric=block_lines,
                )
            )
            spans.append((line_no, line_no + block_lines - 1))
            reported_spans.setdefault(previous_path, []).append(
                (previous_line, previous_line + block_lines - 1)
            )
            if len(findings) >= MAX_DUPLICATE_FINDINGS:
                return findings
    return findings


def analyze_quality(root: Path, depth: str = "basic") -> dict[str, Any]:
    """Analyse heuristic code quality signals at the requested depth."""
    root = root.resolve()
    started = time.monotonic()
    if depth not in QUALITY_THRESHOLDS:
        return {
            "engine": "Forge Quality Intelligence",
            "version": VERSION,
            "depth": depth,
            "executed": False,
            "thresholds": None,
            "summary": {
                "files_analyzed": 0,
                "functions_analyzed": 0,
                "classes_analyzed": 0,
                "findings": 0,
                "by_category": {},
                "by_severity": {},
            },
            "findings": [],
            "parse_warnings": [],
            "limitations": ["Quality analysis was disabled for this profile."],
        }
    thresholds = dict(QUALITY_THRESHOLDS[depth])
    walk = walk_files(
        root,
        suffixes=CODE_SUFFIXES,
        max_files=MAX_QUALITY_FILES,
        max_bytes=MAX_QUALITY_BYTES,
    )
    findings: list[dict[str, Any]] = []
    parse_warnings: list[str] = []
    functions = 0
    classes = 0
    files_analyzed = 0
    duplication_candidates: list[tuple[Path, str]] = []

    for path, rel in walk.files:
        if is_test_path(rel):
            continue
        content = read_text(path, MAX_QUALITY_BYTES)
        if content is None:
            continue
        files_analyzed += 1
        duplication_candidates.append((path, rel))
        line_count = len(content.splitlines())
        if line_count > thresholds["file_lines"]:
            findings.append(
                _finding(
                    "large-file",
                    "low",
                    "high",
                    rel,
                    1,
                    f"Source file spans {line_count} lines (threshold {thresholds['file_lines']}).",
                    metric=line_count,
                    threshold=thresholds["file_lines"],
                )
            )
        suffix = path.suffix.lower()
        if suffix == ".py":
            file_findings, counts = _analyze_python_file(rel, content, thresholds, parse_warnings)
            findings.extend(file_findings)
            functions += counts["functions"]
            classes += counts["classes"]
        elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".cs", ".cpp", ".cc", ".c", ".go"}:
            for match in _EMPTY_CATCH_RE.finditer(content):
                line = content.count("\n", 0, match.start()) + 1
                findings.append(
                    _finding(
                        "empty-catch",
                        "medium",
                        "high",
                        rel,
                        line,
                        "Empty catch block suppresses errors without handling or logging.",
                    )
                )

    if thresholds["duplication"]:
        findings.extend(_detect_duplication(duplication_candidates, thresholds["dup_block_lines"]))

    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 9),
            item["path"],
            item["line"],
            item["category"],
        )
    )
    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for item in findings:
        by_category[item["category"]] = by_category.get(item["category"], 0) + 1
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
    reported = findings[:MAX_REPORTED_FINDINGS]
    limitations = [
        "Complexity is an approximate branch count, not a language-standard cyclomatic complexity metric.",
        "Length, parameter, class, and duplication thresholds are configurable heuristics; context matters.",
        "Duplication compares exact normalized line windows only and may flag legitimate boilerplate.",
        "Test files are excluded from quality metrics; non-Python analysis is limited to file size and empty catch blocks.",
        "No semantic dead-code or dependency-usage analysis is performed here; see architecture and lint results.",
    ]
    if walk.stats.truncated:
        limitations.append("Quality scan reached its file cap; results may be partial.")
    if walk.stats.skipped_large:
        limitations.append(f"{walk.stats.skipped_large} code file(s) exceeded the size limit and were skipped.")
    if parse_warnings:
        limitations.append("Some Python files could not be parsed; see parse_warnings.")

    return {
        "engine": "Forge Quality Intelligence",
        "version": VERSION,
        "depth": depth,
        "executed": True,
        "duration_seconds": round(time.monotonic() - started, 3),
        "thresholds": thresholds,
        "summary": {
            "files_analyzed": files_analyzed,
            "functions_analyzed": functions,
            "classes_analyzed": classes,
            "findings": len(findings),
            "reported_findings": len(reported),
            "findings_truncated": len(findings) > len(reported),
            "by_category": dict(sorted(by_category.items())),
            "by_severity": dict(sorted(by_severity.items())),
        },
        "findings": reported,
        "parse_warnings": parse_warnings[:20],
        "limitations": limitations,
    }


def main() -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Analyse heuristic code quality signals.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--depth", choices=("basic", "full", "strict", "off"), default="basic")
    parser.add_argument("--json", type=Path, help="Write quality report as JSON")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    report = analyze_quality(root, depth=args.depth)
    if args.json:
        args.json.resolve().write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
