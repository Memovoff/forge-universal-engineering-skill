#!/usr/bin/env python3
"""Testing intelligence for Forge.

Detects test frameworks/files, weak or meaningless test indicators, critical
modules without associated tests, missing negative-path indicators, and
optional Cobertura coverage artifacts. All results are static heuristics and
never claim full coverage or absence of defects.
"""

from __future__ import annotations

import ast
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import CODE_SUFFIXES, VERSION, is_test_path, read_text, walk_files  # noqa: E402
from forge_rules import SIGNAL_DB, SIGNAL_NETWORK, SIGNAL_PAYMENTS  # noqa: E402

MAX_TEST_FILES = 2000
MAX_TEST_BYTES = 512_000
MAX_WEAK_FINDINGS = 60
MAX_COVERAGE_BYTES = 5_000_000

CRITICAL_KEYWORD_RE = re.compile(
    r"(auth|login|logout|session|permission|rbac|security|payment|billing|secret|crypto|"
    r"token|upload|admin|password|account|oauth|jwt|webhook|encrypt|decrypt|middleware|"
    r"route|handler|api|db|database|model|migration|user|file)",
    re.I,
)

_NEGATIVE_PATH_RE = re.compile(
    r"pytest\.raises|assertRaises|assert_raises|assertThrows|expectThrows|toThrow|"
    r"\.rejects\b|rejects\.|should_panic|wantErr|expectedError|expectError|"
    r"assertThrows|status(?:_code)?\s*(?:==|,)\s*[45]\d\d|status(?:_code)?\s+in\s+.*[45]\d\d|"
    r"assert\.(?:rejects|throws)|ThrowsAsync|Assert\.Throws|Should\(\)\.Throw|"
    r"expect\([^)]*\)\.to(?:Throw|Reject)|raises\(",
    re.I,
)


def _ctx(context: Any, key: str, default: Any = None) -> Any:
    if isinstance(context, dict):
        return context.get(key, default)
    return getattr(context, key, default)


def _call_name(node: ast.Call) -> str:
    function = node.func
    if isinstance(function, ast.Name):
        return function.id
    if isinstance(function, ast.Attribute):
        return function.attr
    return ""


def _decorator_name(node: ast.expr) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _python_has_assertion(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Assert):
            return True
        if isinstance(child, ast.Call):
            name = _call_name(child).lower()
            if re.match(r"^(assert\w*|raises|warns|fail|expect)$", name):
                return True
    return False


def _python_constant_assertion(node: ast.Assert) -> bool:
    test = node.test
    if isinstance(test, ast.Constant):
        return True
    if isinstance(test, ast.Compare):
        return all(isinstance(part, ast.Constant) for part in [test.left, *test.comparators])
    if isinstance(test, ast.BoolOp):
        return all(isinstance(value, ast.Constant) for value in test.values)
    return False


def _analyze_python_tests(
    rel: str, content: str, depth: str
) -> tuple[int, int, list[dict[str, Any]], bool, set[str], list[str]]:
    weak: list[dict[str, Any]] = []
    warnings: list[str] = []
    count = 0
    skipped = 0
    tokens = {token.lower() for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", content)}
    has_negative = bool(_NEGATIVE_PATH_RE.search(content))
    try:
        tree = ast.parse(content, filename=rel)
    except (SyntaxError, ValueError) as exc:
        warnings.append(f"{rel}: Python parse error ({exc.__class__.__name__})")
        count = len(re.findall(r"(?m)^\s*(?:async\s+)?def\s+test\w*\s*\(", content))
        return count, skipped, weak, has_negative, tokens, warnings

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test"):
            continue
        count += 1
        decorators = [_decorator_name(decorator) for decorator in node.decorator_list]
        if any("skip" in name.lower() or "xfail" in name.lower() for name in decorators):
            skipped += 1
            continue
        skip_call = False
        for child in ast.walk(node):
            if isinstance(child, ast.Call) and _call_name(child).lower() in {"skip", "skipif"}:
                if "pytest" in ast.unparse(child.func):
                    skip_call = True
                    break
        if skip_call:
            skipped += 1
            continue
        body = node.body
        meaningful = [
            stmt
            for stmt in body
            if not (
                isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            )
        ]
        if not meaningful or all(isinstance(stmt, ast.Pass) for stmt in meaningful):
            if depth != "summary":
                weak.append(
                    {
                        "path": rel,
                        "line": node.lineno,
                        "test": node.name,
                        "issue": "test body is empty",
                        "confidence": "high",
                    }
                )
            continue
        if depth == "summary":
            continue
        has_assertion = _python_has_assertion(node)
        if not has_assertion:
            weak.append(
                {
                    "path": rel,
                    "line": node.lineno,
                    "test": node.name,
                    "issue": "no direct assertion detected (may delegate to helpers or mocks)",
                    "confidence": "low",
                }
            )
        for child in ast.walk(node):
            if isinstance(child, ast.Assert) and _python_constant_assertion(child):
                weak.append(
                    {
                        "path": rel,
                        "line": child.lineno,
                        "test": node.name,
                        "issue": "constant assertion does not verify behavior",
                        "confidence": "medium",
                    }
                )
                break
    return count, skipped, weak, has_negative, tokens, warnings


def _line_from_index(content: str, index: int) -> int:
    return content.count("\n", 0, index) + 1


def _analyze_regex_tests(
    rel: str, content: str, language: str, depth: str
) -> tuple[int, int, list[dict[str, Any]], bool, set[str]]:
    weak: list[dict[str, Any]] = []
    tokens = {token.lower() for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", content)}
    has_negative = bool(_NEGATIVE_PATH_RE.search(content))
    count = 0
    skipped = 0

    if language == "JavaScript/TypeScript":
        count = len(re.findall(r"(?:^|[^\w.$])(?:it|test|specify)\s*\(", content))
        skipped = len(
            re.findall(
                r"(?:it|test|describe)\.skip\s*\(|(?:^|[^\w.])(?:xit|xtest|xdescribe)\s*\(",
                content,
            )
        )
        has_assertion = bool(
            re.search(r"\bexpect\s*\(|\bassert\s*[.(]|\bshould\b|\.should\b|strictEqual", content)
        )
        if depth != "summary" and count > 0:
            if not has_assertion:
                weak.append(
                    {
                        "path": rel,
                        "line": 1,
                        "test": "(file-level)",
                        "issue": "test file has test cases but no assertion-like call detected",
                        "confidence": "low",
                    }
                )
            for match in re.finditer(
                r"expect\s*\(\s*(?:true|false|\d+|['\"][^'\"]*['\"])\s*\)\s*\."
                r"(?:toBe|toEqual|toStrictEqual)\s*\(\s*(?:true|false|\d+|['\"][^'\"]*['\"])\s*\)",
                content,
            ):
                weak.append(
                    {
                        "path": rel,
                        "line": _line_from_index(content, match.start()),
                        "test": "(file-level)",
                        "issue": "constant assertion does not verify behavior",
                        "confidence": "medium",
                    }
                )
    elif language == "Go":
        count = len(re.findall(r"(?m)^\s*func\s+Test\w+\s*\(", content))
        skipped = len(re.findall(r"\bt\.Skip(?:f|Now)?\s*\(", content))
        if depth != "summary" and count > 0 and not re.search(
            r"\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\b", content
        ):
            weak.append(
                {
                    "path": rel,
                    "line": 1,
                    "test": "(file-level)",
                    "issue": "Go test file has no t.Error/t.Fatal-style failure call detected",
                    "confidence": "low",
                }
            )
    elif language == "Java":
        count = len(re.findall(r"@Test\b", content))
        skipped = len(re.findall(r"@(?:Ignore|Disabled)\b", content))
        if depth != "summary" and count > 0 and not re.search(
            r"\bassert\w*\s*\(|Assert\.|assertThat|verify\(|\.should\w*\(", content
        ):
            weak.append(
                {
                    "path": rel,
                    "line": 1,
                    "test": "(file-level)",
                    "issue": "Java test file has no assertion-like call detected",
                    "confidence": "low",
                }
            )
    elif language == "C#":
        count = len(re.findall(r"\[(?:Test|Fact|Theory|TestMethod)(?:\([^\]]*\))?\]", content))
        skipped = len(re.findall(r"\[(?:Ignore|Fact\s*\([^\]]*Skip\s*=|Theory\s*\([^\]]*Skip\s*=)", content))
        if depth != "summary" and count > 0 and not re.search(
            r"\bAssert\.|\.Should\w*\(|ShouldBe\(|Shouldly|FluentAssertions", content
        ):
            weak.append(
                {
                    "path": rel,
                    "line": 1,
                    "test": "(file-level)",
                    "issue": "C# test file has no assertion-like call detected",
                    "confidence": "low",
                }
            )
    elif language == "Rust":
        count = len(re.findall(r"#\[test\]", content))
        skipped = len(re.findall(r"#\[ignore\b", content))
        if depth != "summary" and count > 0 and not re.search(
            r"\bassert!|\bassert_eq!|\bassert_ne!|\bdebug_assert|should_panic|\bpanic!", content
        ):
            weak.append(
                {
                    "path": rel,
                    "line": 1,
                    "test": "(file-level)",
                    "issue": "Rust test block has no assertion/panic macro detected",
                    "confidence": "low",
                }
            )
    return count, skipped, weak, has_negative, tokens


def _language_of(rel: str) -> str:
    suffix = Path(rel).suffix.lower()
    if suffix in {".py", ".pyi"}:
        return "Python"
    if suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        return "JavaScript/TypeScript"
    if suffix == ".go":
        return "Go"
    if suffix == ".rs":
        return "Rust"
    if suffix == ".java":
        return "Java"
    if suffix == ".cs":
        return "C#"
    return "Other"


def _path_test_type(rel: str) -> str:
    lower = rel.lower()
    parts = set(lower.split("/")[:-1])
    name = lower.split("/")[-1]
    if "e2e" in parts or ".e2e." in name or "end_to_end" in name:
        return "e2e"
    if "integration" in parts or "integration" in name:
        return "integration"
    if "load" in parts or lower.startswith(("locustfile", "k6")) or "load_test" in name or name.endswith(".jmx"):
        return "load"
    return "unit"


def _parse_coverage(root: Path) -> dict[str, Any]:
    candidates = [root / "coverage.xml", root / "coverage" / "coverage.xml"]
    path = next((candidate for candidate in candidates if candidate.is_file()), None)
    if path is None:
        return {
            "available": False,
            "parsed": False,
            "note": "No Cobertura coverage.xml report found; Forge did not run coverage measurement.",
        }
    try:
        if path.stat().st_size > MAX_COVERAGE_BYTES:
            return {
                "available": True,
                "parsed": False,
                "source": path.relative_to(root).as_posix(),
                "note": "Coverage report exceeds size limit and was not parsed.",
            }
        tree = ET.parse(path)
    except (OSError, ET.ParseError) as exc:
        return {
            "available": True,
            "parsed": False,
            "source": path.relative_to(root).as_posix(),
            "note": f"Could not parse coverage artifact: {exc.__class__.__name__}",
        }
    root_element = tree.getroot()
    try:
        line_rate = float(root_element.attrib.get("line-rate", ""))
    except ValueError:
        line_rate = None
    files: list[dict[str, Any]] = []
    for element in root_element.iter():
        if element.tag.endswith("class") and "filename" in element.attrib:
            try:
                rate = float(element.attrib.get("line-rate", ""))
            except ValueError:
                continue
            files.append({"path": element.attrib["filename"], "line_rate": rate})
    files.sort(key=lambda item: (item["line_rate"], item["path"]))
    below = [item for item in files if item["line_rate"] < 0.8][:10]
    return {
        "available": True,
        "parsed": True,
        "source": path.relative_to(root).as_posix(),
        "line_rate": line_rate,
        "classes_reported": len(files),
        "lowest_line_rate_files": below,
        "note": "Values come from the existing coverage.xml artifact; Forge did not execute coverage itself.",
    }


def _coverage_available(root: Path) -> bool:
    return any(
        (root / candidate).is_file()
        for candidate in ("coverage.xml", "coverage/coverage.xml")
    )


def analyze_testing(
    root: Path,
    context: Any,
    architecture: dict[str, Any] | None = None,
    depth: str = "standard",
) -> dict[str, Any]:
    """Analyse tests and testing gaps using static heuristics."""
    root = root.resolve()
    started = time.monotonic()
    walk = walk_files(
        root,
        suffixes=CODE_SUFFIXES,
        max_files=MAX_TEST_FILES * 2,
        max_bytes=MAX_TEST_BYTES,
    )
    test_files: list[str] = []
    tokens_by_test: dict[str, set[str]] = {}
    negative_test_files: set[str] = set()
    weak_findings: list[dict[str, Any]] = []
    counts_by_language: dict[str, int] = {}
    skipped_tests = 0
    total_tests = 0
    parse_warnings: list[str] = []
    test_types: dict[str, int] = {}

    for path, rel in walk.files:
        content = read_text(path, MAX_TEST_BYTES)
        if content is None:
            continue
        suffix = path.suffix.lower()
        language = _language_of(rel)
        is_test = is_test_path(rel)
        if suffix == ".rs" and "#[test]" in content:
            is_test = True
        if not is_test:
            continue
        if len(test_files) >= MAX_TEST_FILES:
            break
        test_files.append(rel)
        test_type = _path_test_type(rel)
        test_types[test_type] = test_types.get(test_type, 0) + 1

        if language == "Python":
            count, skipped, weak, has_neg, tokens, warnings = _analyze_python_tests(
                rel, content, depth
            )
            parse_warnings.extend(warnings)
        elif language in {"JavaScript/TypeScript", "Go", "Java", "C#", "Rust"}:
            count, skipped, weak, has_neg, tokens = _analyze_regex_tests(
                rel, content, language, depth
            )
        else:
            count, skipped, weak, has_neg, tokens = 0, 0, [], bool(
                _NEGATIVE_PATH_RE.search(content)
            ), set()
        total_tests += count
        skipped_tests += skipped
        counts_by_language[language] = counts_by_language.get(language, 0) + count
        tokens_by_test[rel] = tokens
        if has_neg:
            negative_test_files.add(rel)
        weak_findings.extend(weak)

    frameworks = list(_ctx(context, "test_frameworks", []) or [])
    if "playwright" in {name.lower() for name in frameworks} or "cypress" in {
        name.lower() for name in frameworks
    }:
        test_types["e2e"] = max(test_types.get("e2e", 0), 1)
    if "selenium" in {name.lower() for name in frameworks}:
        test_types["e2e"] = max(test_types.get("e2e", 0), 1)
    test_types = dict(sorted(test_types.items()))

    risk = str(_ctx(context, "risk_level", "medium"))
    reasons = list(_ctx(context, "risk_reasons", []) or [])
    integrations = list(_ctx(context, "external_integrations", []) or [])
    test_gaps: list[str] = []
    if not test_files:
        if int(_ctx(context, "source_files", 0) or 0) > 0:
            test_gaps.append("No test files detected for a project containing source files.")
    if test_files and total_tests == 0:
        test_gaps.append("Test files were detected but no test cases could be counted heuristically.")

    coverage: dict[str, Any]
    untested_critical: list[dict[str, Any]] = []
    missing_negative: list[dict[str, Any]] = []
    skipped_analyses: list[str] = []
    critical_modules_count = 0

    if depth == "summary":
        skipped_analyses = [
            "weak_tests",
            "untested_critical_modules",
            "missing_negative_path_indicators",
            "coverage_parsing",
        ]
        coverage = {
            "available": _coverage_available(root),
            "parsed": False,
            "note": "Coverage artifact parsing skipped at summary depth.",
        }
    else:
        coverage = _parse_coverage(root)
        if architecture is None:
            from forge_architecture import analyze_architecture

            architecture = analyze_architecture(root, depth="light")
        nodes = {item["id"]: item for item in architecture.get("graph", {}).get("nodes", [])}
        prod_nodes = [node_id for node_id, item in nodes.items() if not item.get("test")]
        test_file_set = set(test_files)

        covered_by_edge: dict[str, set[str]] = {}
        for edge in architecture.get("graph", {}).get("edges", []):
            source, target = edge["source"], edge["target"]
            if source in test_file_set and target in nodes and not nodes[target].get("test"):
                covered_by_edge.setdefault(target, set()).add(source)

        critical_modules: list[tuple[str, list[str]]] = []
        for node_id in sorted(prod_nodes):
            matches = sorted({match.lower() for match in CRITICAL_KEYWORD_RE.findall(node_id)})
            if matches:
                critical_modules.append((node_id, matches))
        critical_modules_count = len(critical_modules)

        for node_id, matches in critical_modules:
            stem = Path(node_id).stem.lower()
            associated = set(covered_by_edge.get(node_id, set()))
            if len(stem) >= 3 and stem not in {"index", "main", "app", "__init__", "utils", "util"}:
                for test_file in test_files:
                    if stem in Path(test_file).stem.lower() or stem in tokens_by_test.get(test_file, set()):
                        associated.add(test_file)
            if not associated:
                untested_critical.append(
                    {
                        "path": node_id,
                        "matched_keywords": matches,
                        "confidence": "heuristic",
                        "note": "No associated test file found by import graph, naming, or identifier match.",
                    }
                )
            else:
                if not any(test_file in negative_test_files for test_file in associated):
                    missing_negative.append(
                        {
                            "path": node_id,
                            "test_files": sorted(associated)[:5],
                            "note": "Associated tests contain no negative-path indicator (raises/rejects/4xx-5xx/error case).",
                            "confidence": "low",
                        }
                    )

        if test_files and not negative_test_files:
            test_gaps.append(
                "No negative-path test indicators (raises/rejects/4xx-5xx/error cases) were detected in test files."
            )
        if untested_critical:
            test_gaps.append(
                f"{len(untested_critical)} source module(s) matching critical keywords have no associated tests detected."
            )
        weak_findings = weak_findings[:MAX_WEAK_FINDINGS]

    recommended: list[dict[str, str]] = []
    if not test_files:
        recommended.append(
            {
                "type": "focused tests",
                "reason": "Source code exists without detected tests; start with critical behavior and failure paths.",
            }
        )
    if risk in {"high", "critical"}:
        if SIGNAL_NETWORK in reasons and SIGNAL_DB in reasons and test_types.get("integration", 0) == 0:
            recommended.append(
                {
                    "type": "integration tests",
                    "reason": "Network-facing code with database/migration signals warrants boundary and persistence tests.",
                }
            )
        if SIGNAL_PAYMENTS in reasons and test_types.get("integration", 0) == 0:
            recommended.append(
                {
                    "type": "integration tests",
                    "reason": "Payment/billing code requires idempotency, webhook, and failure-path verification.",
                }
            )
        ui_frameworks = {"react", "vue", "angular", "next.js", "nuxt", "svelte"}
        detected_frameworks = {name.lower() for name in _ctx(context, "frameworks", []) or []}
        if detected_frameworks & ui_frameworks and test_types.get("e2e", 0) == 0:
            recommended.append(
                {
                    "type": "e2e tests",
                    "reason": "High-risk UI application without detected end-to-end tests; cover critical user flows.",
                }
            )
        if integrations and test_types.get("integration", 0) == 0 and not any(
            item["type"] == "integration tests" for item in recommended
        ):
            recommended.append(
                {
                    "type": "integration tests",
                    "reason": "External integrations detected; verify timeout, error, and contract behavior at boundaries.",
                }
            )

    duration = time.monotonic() - started
    summary = {
        "test_files": len(test_files),
        "tests_detected": total_tests,
        "skipped_tests": skipped_tests,
        "test_frameworks": frameworks,
        "tests_present": bool(test_files),
        "weak_test_findings": len(weak_findings),
        "critical_modules_heuristic": critical_modules_count,
        "untested_critical_modules": len(untested_critical),
        "missing_negative_path_indicators": len(missing_negative),
        "negative_path_test_files": len(negative_test_files),
        "test_types": test_types,
    }
    limitations = [
        "Test presence, counts, and weak-test detection are static heuristics and may miss helper-based assertions or indirect coverage.",
        "Associated coverage is inferred from import edges, naming conventions, and identifier tokens, not runtime execution.",
        "Critical-module classification is keyword-based and may include or exclude modules incorrectly.",
        "Forge does not execute coverage measurement; coverage values, when present, come from an existing coverage.xml artifact.",
        "Passing or present tests do not prove correctness, and missing tests do not by themselves prove a defect.",
    ]
    if walk.stats.truncated:
        limitations.append("Test file scan reached its file cap; results may be partial.")
    if walk.stats.skipped_large:
        limitations.append(
            f"{walk.stats.skipped_large} code file(s) exceeded the size limit and were not analysed for tests."
        )

    return {
        "engine": "Forge Testing Intelligence",
        "version": VERSION,
        "depth": depth,
        "duration_seconds": round(duration, 3),
        "summary": summary,
        "test_files": test_files[:200],
        "counts_by_language": dict(sorted(counts_by_language.items())),
        "test_types_detected": test_types,
        "weak_tests": weak_findings,
        "untested_critical_modules": untested_critical[:20],
        "missing_negative_path_indicators": missing_negative[:20],
        "test_gaps": test_gaps,
        "recommended_test_types": recommended,
        "negative_path_test_files": sorted(negative_test_files)[:50],
        "coverage": coverage,
        "parse_warnings": parse_warnings[:20],
        "skipped_analyses": skipped_analyses,
        "limitations": limitations,
    }


def main() -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Analyse testing gaps for a project.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--depth", choices=("summary", "standard", "full"), default="standard")
    parser.add_argument("--json", type=Path, help="Write testing report as JSON")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    from forge_rules import inspect_project

    context = inspect_project(root)
    report = analyze_testing(root, context, depth=args.depth)
    if args.json:
        args.json.resolve().write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
