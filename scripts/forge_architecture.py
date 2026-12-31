#!/usr/bin/env python3
"""Heuristic architecture intelligence for Forge.

Builds a bounded, language-aware import/dependency graph from source files and
derives structural review indicators: entrypoints, cycles, fan-in/fan-out
hotspots, articulation points, unreferenced modules, and layering signals.

This is static, heuristic analysis. Dynamic imports, generated code, framework
magic, and runtime wiring are not resolved and are reported as limitations.
"""

from __future__ import annotations

import ast
import math
import posixpath
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import VERSION, is_test_path, read_text, walk_files  # noqa: E402

MAX_ARCH_FILES = 3000
MAX_ARCH_BYTES = 512_000
GRAPH_EDGE_OUTPUT_LIMIT = 10_000

SOURCE_SUFFIXES = frozenset(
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
        ".cs",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hh",
        ".hpp",
    }
)

LANG_BY_SUFFIX = {
    ".py": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".cs": "C#",
    ".c": "C/C++",
    ".cc": "C/C++",
    ".cpp": "C/C++",
    ".cxx": "C/C++",
    ".h": "C/C++",
    ".hh": "C/C++",
    ".hpp": "C/C++",
}

UI_PARTS = {"ui", "frontend", "components", "component", "pages", "views", "styles", "public", "static", "templates"}
API_PARTS = {"api", "routes", "route", "handlers", "handler", "controllers", "controller", "endpoints", "endpoint", "views"}
DATA_PARTS = {"models", "model", "db", "database", "repositories", "repository", "migrations", "schema", "schemas", "storage", "dao"}
SERVICE_PARTS = {"services", "service", "domain", "core", "usecases", "usecase", "business", "logic"}
INFRA_PARTS = {"scripts", "script", "infra", "deploy", "ops", "config", "configs", "tools", "cli"}

_JS_IMPORT_RE = re.compile(
    r"""(?m)^\s*import\s+(?:[^;'"]*?\s+from\s+)?['"]([^'"]+)['"]""",
    re.S,
)
_JS_EXPORT_FROM_RE = re.compile(
    r"""(?m)^\s*export\s+[^;'"]*?\s+from\s+['"]([^'"]+)['"]""",
    re.S,
)
_JS_REQUIRE_RE = re.compile(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_JS_DYNAMIC_RE = re.compile(r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")


@dataclass
class NodeInfo:
    path: str
    language: str
    loc: int
    is_test: bool
    layer: str
    entrypoint: bool = False
    entry_reason: str = ""
    package: str = ""


@dataclass
class RawImport:
    kind: str
    line: int = 0
    module: str = ""
    level: int = 0
    names: list[str] = field(default_factory=list)
    spec: str = ""


def _line_of(content: str, index: int) -> int:
    return content.count("\n", 0, index) + 1


def _layer_for(rel: str, is_test: bool) -> str:
    if is_test:
        return "test"
    parts = [part.lower() for part in rel.split("/")[:-1]]
    stem = Path(rel).stem.lower()
    name = Path(rel).name.lower()
    if any(part in UI_PARTS for part in parts) or name.endswith((".tsx", ".jsx", ".css")):
        return "ui"
    if any(part in DATA_PARTS for part in parts) or stem in {"models", "database", "db"}:
        return "data"
    if any(part in API_PARTS for part in parts) or stem in {"server", "app", "routes", "views", "handlers"}:
        return "api"
    if any(part in SERVICE_PARTS for part in parts) or stem in {"services", "service", "domain"}:
        return "service"
    if any(part in INFRA_PARTS for part in parts) or stem in {"main", "cli", "config", "settings"}:
        return "infrastructure"
    return "other"


def _python_parts(rel: str) -> tuple[list[str], list[str]]:
    """Return ``(module_parts, package_parts)`` for a Python file path."""
    raw = list(Path(rel).with_suffix("").parts)
    if raw and raw[0] in {"src", "lib", "python"} and len(raw) > 1:
        raw = raw[1:]
    if raw and raw[-1] == "__init__":
        module_parts = raw[:-1]
        package_parts = list(module_parts)
    else:
        module_parts = raw
        package_parts = raw[:-1]
    return module_parts, package_parts


class _ArchBuilder:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.nodes: dict[str, NodeInfo] = {}
        self.raw_imports: dict[str, list[RawImport]] = {}
        self.parse_warnings: list[dict[str, Any]] = []
        self.python_module_map: dict[str, str] = {}
        self.python_package_parts: dict[str, list[str]] = {}
        self.go_dir_nodes: dict[str, list[str]] = {}
        self.go_module = ""
        self.java_packages: dict[str, list[str]] = {}
        self.java_class_map: dict[str, str] = {}
        self.csharp_namespaces: dict[str, list[str]] = {}
        self.package_json: dict[str, Any] = {}
        self.external_packages: set[str] = set()
        self.unresolved_specifiers: set[str] = set()
        self.edges: list[dict[str, Any]] = []
        self._edge_keys: set[tuple[str, str, str]] = set()
        self.scan_stats: dict[str, Any] = {}

    # -- pass 1: discover files and extract raw imports/metadata -----------
    def discover(self) -> None:
        package_path = self.root / "package.json"
        if package_path.exists():
            import json

            try:
                parsed = json.loads(read_text(package_path) or "{}")
                if isinstance(parsed, dict):
                    self.package_json = parsed
            except json.JSONDecodeError:
                self.package_json = {}
        go_mod = read_text(self.root / "go.mod")
        if go_mod:
            match = re.search(r"(?m)^\s*module\s+(\S+)", go_mod)
            if match:
                self.go_module = match.group(1).strip('"')

        walk = walk_files(
            self.root,
            suffixes=SOURCE_SUFFIXES,
            max_files=MAX_ARCH_FILES,
            max_bytes=MAX_ARCH_BYTES,
        )
        self.scan_stats = {
            "scanned_files": walk.stats.matched,
            "skipped_large": walk.stats.skipped_large,
            "skipped_symlink": walk.stats.skipped_symlink,
            "truncated": walk.stats.truncated,
        }

        for path, rel in walk.files:
            content = read_text(path, MAX_ARCH_BYTES)
            if content is None:
                continue
            language = LANG_BY_SUFFIX.get(path.suffix.lower(), "Other")
            loc = len(content.splitlines())
            is_test = is_test_path(rel)
            node = NodeInfo(
                path=rel,
                language=language,
                loc=loc,
                is_test=is_test,
                layer=_layer_for(rel, is_test),
            )
            self.nodes[rel] = node
            self.raw_imports[rel] = []

            if language == "Python":
                self._extract_python(node, content)
            elif language in {"JavaScript", "TypeScript"}:
                self._extract_js(node, content)
            elif language == "Go":
                self._extract_go(node, content)
            elif language == "Rust":
                self._extract_rust(node, content)
            elif language == "Java":
                self._extract_java(node, content)
            elif language == "C#":
                self._extract_csharp(node, content)
            elif language == "C/C++":
                self._extract_cpp(node, content)

        self._mark_manifest_entrypoints()

    def _warn(self, rel: str, message: str, line: int = 0) -> None:
        if len(self.parse_warnings) < 30:
            self.parse_warnings.append({"path": rel, "line": line, "message": message})

    def _extract_python(self, node: NodeInfo, content: str) -> None:
        try:
            tree = ast.parse(content, filename=node.path)
        except (SyntaxError, ValueError) as exc:
            line = getattr(exc, "lineno", 0) or 0
            self._warn(node.path, f"Python parse error: {exc.__class__.__name__}", line)
            if node.path.endswith(".py") and not node.is_test:
                module_parts, package_parts = _python_parts(node.path)
                dotted = ".".join(module_parts)
                if dotted:
                    self.python_module_map.setdefault(dotted, node.path)
                self.python_package_parts[node.path] = package_parts
            if re.search(r"if\s+__name__\s*==\s*['\"]__main__['\"]", content):
                node.entrypoint = True
                node.entry_reason = "__main__ guard"
            return

        module_parts, package_parts = _python_parts(node.path)
        if not node.is_test and node.path.endswith(".py"):
            dotted = ".".join(module_parts)
            if dotted:
                self.python_module_map.setdefault(dotted, node.path)
            self.python_package_parts[node.path] = package_parts
        if not node.is_test:
            name = Path(node.path).name
            if name in {"main.py", "app.py", "manage.py", "wsgi.py", "asgi.py", "__main__.py"}:
                node.entrypoint = True
                node.entry_reason = node.entry_reason or f"conventional entrypoint file name ({name})"
        for statement in ast.walk(tree):
            if isinstance(statement, ast.Import):
                for alias in statement.names:
                    self.raw_imports[node.path].append(
                        RawImport(kind="python", line=statement.lineno, module=alias.name)
                    )
            elif isinstance(statement, ast.ImportFrom):
                names = [alias.name for alias in statement.names]
                self.raw_imports[node.path].append(
                    RawImport(
                        kind="python",
                        line=statement.lineno,
                        module=statement.module or "",
                        level=statement.level or 0,
                        names=names,
                    )
                )
            elif isinstance(statement, ast.If):
                test = statement.test
                if (
                    isinstance(test, ast.Compare)
                    and isinstance(test.left, ast.Name)
                    and test.left.id == "__name__"
                    and any(
                        isinstance(comp, ast.Constant) and comp.value == "__main__"
                        for comp in test.comparators
                    )
                ):
                    node.entrypoint = True
                    node.entry_reason = "__main__ guard"

    def _extract_js(self, node: NodeInfo, content: str) -> None:
        seen_spans: set[tuple[int, str]] = set()
        for regex in (_JS_IMPORT_RE, _JS_EXPORT_FROM_RE, _JS_REQUIRE_RE, _JS_DYNAMIC_RE):
            for match in regex.finditer(content):
                spec = match.group(1)
                key = (_line_of(content, match.start()), spec)
                if key in seen_spans:
                    continue
                seen_spans.add(key)
                self.raw_imports[node.path].append(
                    RawImport(kind="js", line=key[0], spec=spec)
                )
        if node.is_test:
            return
        rel = node.path
        lower = rel.lower()
        name = Path(rel).name.lower()
        if lower.startswith(("pages/", "app/")) and name not in {"layout.tsx", "layout.jsx", "layout.ts"}:
            node.entrypoint = True
            node.entry_reason = "framework route/page file (pages/ or app/)"
        elif lower.startswith("routes/") or "/routes/" in lower:
            node.entrypoint = True
            node.entry_reason = "route module under routes/"
        elif name in {"server.js", "server.ts", "app.js", "app.ts", "main.js", "main.ts", "cli.js", "cli.ts"}:
            node.entrypoint = True
            node.entry_reason = "conventional Node entrypoint file name"
        elif lower in {"index.js", "index.ts", "index.mjs", "src/index.js", "src/index.ts"}:
            node.entrypoint = True
            node.entry_reason = "root index module candidate"

    def _extract_go(self, node: NodeInfo, content: str) -> None:
        package_match = re.search(r"(?m)^\s*package\s+(\w+)", content)
        if package_match:
            node.package = package_match.group(1)
        if node.package == "main" and re.search(r"(?m)^\s*func\s+main\s*\(", content):
            node.entrypoint = True
            node.entry_reason = "package main with func main"
        directory = posixpath.dirname(node.path)
        self.go_dir_nodes.setdefault(directory, []).append(node.path)
        for match in re.finditer(r"(?ms)^\s*import\s*\((.*?)\)", content):
            line = _line_of(content, match.start())
            for item in re.finditer(r'"([^"]+)"', match.group(1)):
                self.raw_imports[node.path].append(
                    RawImport(kind="go", line=line, spec=item.group(1))
                )
        for match in re.finditer(r'(?m)^\s*import\s+(?:[\w.]+\s+)?"([^"]+)"', content):
            self.raw_imports[node.path].append(
                RawImport(kind="go", line=_line_of(content, match.start()), spec=match.group(1))
            )

    def _extract_rust(self, node: NodeInfo, content: str) -> None:
        if not node.is_test:
            if node.path.endswith("src/main.rs") or (
                node.path.endswith("main.rs") and "fn main(" in content
            ):
                node.entrypoint = True
                node.entry_reason = "Rust main.rs entrypoint"
            elif node.path.startswith("src/bin/") and node.path.endswith(".rs"):
                node.entrypoint = True
                node.entry_reason = "Rust src/bin binary target"
        for match in re.finditer(r"(?m)^\s*(?:pub\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", content):
            self.raw_imports[node.path].append(
                RawImport(kind="rust", line=_line_of(content, match.start()), spec=match.group(1))
            )
        for match in re.finditer(r"(?m)^\s*(?:pub\s+)?use\s+([^;]+);", content):
            spec = match.group(1).strip()
            if "{" in spec:
                spec = spec.split("{", 1)[0].strip()
            spec = spec.strip("{").strip()
            if not spec:
                continue
            self.raw_imports[node.path].append(
                RawImport(kind="rust-use", line=_line_of(content, match.start()), spec=spec)
            )

    def _extract_java(self, node: NodeInfo, content: str) -> None:
        package_match = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", content)
        if package_match:
            node.package = package_match.group(1)
            if not node.is_test:
                self.java_packages.setdefault(node.package, []).append(node.path)
                self.java_class_map[f"{node.package}.{Path(node.path).stem}"] = node.path
        if not node.is_test and re.search(r"\bstatic\s+void\s+main\s*\(", content):
            node.entrypoint = True
            node.entry_reason = "Java static main method"
        for match in re.finditer(r"(?m)^\s*import\s+(static\s+)?([\w.]+(?:\.\*)?)\s*;", content):
            self.raw_imports[node.path].append(
                RawImport(
                    kind="java",
                    line=_line_of(content, match.start()),
                    spec=match.group(2),
                    names=["static"] if match.group(1) else [],
                )
            )

    def _extract_csharp(self, node: NodeInfo, content: str) -> None:
        namespaces = re.findall(r"(?m)^\s*namespace\s+([\w.]+)", content)
        if namespaces and not node.is_test:
            node.package = namespaces[0]
            for namespace in namespaces:
                self.csharp_namespaces.setdefault(namespace, []).append(node.path)
        if not node.is_test:
            if re.search(r"\bstatic\s+(?:async\s+)?(?:void|int|Task(?:<int>)?)\s+Main\s*\(", content):
                node.entrypoint = True
                node.entry_reason = "C# static Main method"
            elif Path(node.path).name.lower() == "program.cs":
                node.entrypoint = True
                node.entry_reason = "conventional Program.cs entrypoint candidate"
        for match in re.finditer(r"(?m)^\s*using\s+(?:static\s+)?([\w.]+)\s*;", content):
            self.raw_imports[node.path].append(
                RawImport(kind="csharp", line=_line_of(content, match.start()), spec=match.group(1))
            )

    def _extract_cpp(self, node: NodeInfo, content: str) -> None:
        if not node.is_test and re.search(r"\bint\s+main\s*\(", content):
            node.entrypoint = True
            node.entry_reason = "C/C++ main function"
        for match in re.finditer(r'(?m)^\s*#\s*include\s*"([^"]+)"', content):
            self.raw_imports[node.path].append(
                RawImport(kind="cpp", line=_line_of(content, match.start()), spec=match.group(1))
            )

    def _mark_manifest_entrypoints(self) -> None:
        if not self.package_json:
            return
        candidates: list[str] = []
        main_field = self.package_json.get("main")
        if isinstance(main_field, str):
            candidates.append(main_field)
        bin_field = self.package_json.get("bin")
        if isinstance(bin_field, str):
            candidates.append(bin_field)
        elif isinstance(bin_field, dict):
            candidates.extend(str(value) for value in bin_field.values())
        for candidate in candidates:
            clean = candidate.lstrip("./").replace("\\", "/")
            if clean in self.nodes:
                node = self.nodes[clean]
                node.entrypoint = True
                node.entry_reason = "package.json main/bin field"

    # -- pass 2: resolve imports to internal edges -------------------------
    def _add_edge(self, source: str, target: str, kind: str, line: int) -> None:
        if not target or source == target or target not in self.nodes:
            return
        key = (source, target, kind)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append({"source": source, "target": target, "kind": kind, "line": line})

    def resolve(self) -> None:
        for source in sorted(self.raw_imports):
            for item in self.raw_imports[source]:
                if item.kind == "python":
                    self._resolve_python(source, item)
                elif item.kind == "js":
                    self._resolve_js(source, item)
                elif item.kind == "go":
                    self._resolve_go(source, item)
                elif item.kind in {"rust", "rust-use"}:
                    self._resolve_rust(source, item)
                elif item.kind == "java":
                    self._resolve_java(source, item)
                elif item.kind == "csharp":
                    self._resolve_csharp(source, item)
                elif item.kind == "cpp":
                    self._resolve_cpp(source, item)

    def _resolve_python(self, source: str, item: RawImport) -> None:
        base: list[str] = []
        if item.level > 0:
            package_parts = self.python_package_parts.get(source, [])
            keep = len(package_parts) - (item.level - 1)
            if keep < 0:
                return
            base = list(package_parts[:keep])
            if item.module:
                base.extend(part for part in item.module.split(".") if part)
        else:
            base = [part for part in item.module.split(".") if part] if item.module else []

        resolved_children: list[str] = []
        for name in item.names:
            if name == "*":
                continue
            candidate = ".".join(base + [name])
            target = self.python_module_map.get(candidate)
            if target and target != source:
                resolved_children.append(target)
        if resolved_children:
            for target in resolved_children:
                self._add_edge(source, target, "python-import", item.line)
            return
        if base:
            target = self.python_module_map.get(".".join(base))
            if target:
                self._add_edge(source, target, "python-import", item.line)

    def _resolve_js(self, source: str, item: RawImport) -> None:
        spec = item.spec
        if spec.startswith("."):
            base_dir = posixpath.dirname(source)
            joined = posixpath.normpath(posixpath.join(base_dir, spec))
            candidates: list[str] = []
            if Path(joined).suffix:
                candidates.append(joined)
                if joined.endswith(".js"):
                    candidates.extend(
                        [joined[:-3] + ".ts", joined[:-3] + ".tsx", joined[:-3] + ".jsx"]
                    )
            else:
                for ext in _JS_EXTENSIONS:
                    candidates.append(joined + ext)
                for ext in _JS_EXTENSIONS:
                    candidates.append(posixpath.join(joined, "index" + ext))
            for candidate in candidates:
                if candidate in self.nodes:
                    self._add_edge(source, candidate, "js-import", item.line)
                    return
            self.unresolved_specifiers.add(f"{source} -> {spec}")
            return
        if spec.startswith(("/", "@/")):
            self.unresolved_specifiers.add(f"{source} -> {spec}")
            return
        package = spec.split("/")[0]
        if spec.startswith("@") and "/" in spec:
            package = "/".join(spec.split("/")[:2])
        if package and not package.startswith("node:"):
            self.external_packages.add(package)

    def _resolve_go(self, source: str, item: RawImport) -> None:
        path = item.spec
        if self.go_module and path.startswith(self.go_module):
            rest = path[len(self.go_module) :].lstrip("/")
            target_dir = rest if rest else ""
            for target in self.go_dir_nodes.get(target_dir, []):
                self._add_edge(source, target, "go-import", item.line)
            return
        first = path.split("/")[0]
        if "." in first and path != self.go_module:
            self.external_packages.add(path)

    def _rust_candidates(self, base_dir: str, segments: list[str]) -> list[str]:
        candidates: list[str] = []
        for length in range(len(segments), 0, -1):
            prefix = segments[:length]
            if not prefix:
                continue
            joined = posixpath.join(base_dir, *prefix) if base_dir else "/".join(prefix)
            joined = joined.replace("//", "/").lstrip("/")
            candidates.append(joined + ".rs")
            candidates.append(posixpath.join(joined, "mod.rs"))
        return candidates

    def _resolve_rust(self, source: str, item: RawImport) -> None:
        source_dir = posixpath.dirname(source)
        if item.kind == "rust":
            candidates = [
                posixpath.join(source_dir, item.spec + ".rs") if source_dir else item.spec + ".rs",
                posixpath.join(source_dir, item.spec, "mod.rs") if source_dir else item.spec + "/mod.rs",
            ]
            for candidate in candidates:
                target = candidate.replace("//", "/").lstrip("/")
                if target in self.nodes:
                    self._add_edge(source, target, "rust-mod", item.line)
                    return
            self.unresolved_specifiers.add(f"{source} -> mod {item.spec}")
            return
        spec = item.spec.strip()
        segments = [part for part in spec.split("::") if part and part != "*"]
        if not segments:
            return
        if segments[0] == "crate":
            base_dir = "src"
            segments = segments[1:]
        elif segments[0] == "self":
            base_dir = source_dir
            segments = segments[1:]
        elif segments[0] == "super":
            base_dir = source_dir
            while segments and segments[0] in {"super", "self"}:
                if segments[0] == "super":
                    base_dir = posixpath.dirname(base_dir)
                segments = segments[1:]
        else:
            base_dir = "src"
        if not segments:
            return
        for candidate in self._rust_candidates(base_dir, segments):
            if candidate in self.nodes:
                self._add_edge(source, candidate, "rust-use", item.line)
                return
        first = segments[0]
        if first not in {"std", "core", "alloc", "crate", "self", "super"}:
            self.external_packages.add(first)

    def _resolve_java(self, source: str, item: RawImport) -> None:
        path = item.spec
        if item.names and item.names[0] == "static":
            path = path.rsplit(".", 1)[0] if "." in path else path
        if path.endswith(".*"):
            package = path[:-2]
            for target in self.java_packages.get(package, []):
                self._add_edge(source, target, "java-import", item.line)
            return
        parts = path.split(".")
        for length in range(len(parts), 0, -1):
            candidate = ".".join(parts[:length])
            target = self.java_class_map.get(candidate)
            if target:
                self._add_edge(source, target, "java-import", item.line)
                return
        if parts and parts[0] not in {"java", "javax", "kotlin", "org", "com", "net", "io"}:
            self.external_packages.add(".".join(parts[:3]))

    def _resolve_csharp(self, source: str, item: RawImport) -> None:
        if item.spec.split(".")[0] in {"System", "Microsoft", "Newtonsoft"}:
            return
        for target in self.csharp_namespaces.get(item.spec, []):
            self._add_edge(source, target, "csharp-using", item.line)

    def _resolve_cpp(self, source: str, item: RawImport) -> None:
        include = item.spec
        source_dir = posixpath.dirname(source)
        candidates = [
            posixpath.normpath(posixpath.join(source_dir, include)),
            posixpath.normpath(include),
            posixpath.normpath(posixpath.join("include", include)),
            posixpath.normpath(posixpath.join("src", include)),
        ]
        for candidate in candidates:
            if candidate in self.nodes:
                self._add_edge(source, candidate, "c-include", item.line)
                return
        self.unresolved_specifiers.add(f"{source} -> {include}")


def _scc(nodes: list[str], adj: dict[str, set[str]], radj: dict[str, set[str]]) -> list[list[str]]:
    visited: set[str] = set()
    order: list[str] = []
    for start in nodes:
        if start in visited:
            continue
        visited.add(start)
        stack: list[tuple[str, Any]] = [(start, iter(sorted(adj[start])))]
        while stack:
            node, iterator = stack[-1]
            try:
                nxt = next(iterator)
            except StopIteration:
                order.append(node)
                stack.pop()
                continue
            if nxt not in visited:
                visited.add(nxt)
                stack.append((nxt, iter(sorted(adj[nxt]))))
    assigned: set[str] = set()
    components: list[list[str]] = []
    for start in reversed(order):
        if start in assigned:
            continue
        component: list[str] = []
        stack = [start]
        assigned.add(start)
        while stack:
            node = stack.pop()
            component.append(node)
            for nxt in sorted(radj[node]):
                if nxt not in assigned:
                    assigned.add(nxt)
                    stack.append(nxt)
        components.append(sorted(component))
    return components


def _articulation_points(nodes: list[str], undirected: dict[str, set[str]]) -> set[str]:
    disc: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    points: set[str] = set()
    timer = 0
    for start in nodes:
        if start in disc:
            continue
        disc[start] = low[start] = timer
        timer += 1
        parent[start] = None
        stack: list[tuple[str, Any]] = [(start, iter(sorted(undirected[start])))]
        while stack:
            node, iterator = stack[-1]
            try:
                nxt = next(iterator)
            except StopIteration:
                stack.pop()
                p = parent[node]
                if p is not None:
                    low[p] = min(low[p], low[node])
                    if parent.get(p) is not None and low[node] >= disc[p]:
                        points.add(p)
                continue
            if nxt not in disc:
                parent[nxt] = node
                disc[nxt] = low[nxt] = timer
                timer += 1
                stack.append((nxt, iter(sorted(undirected[nxt]))))
            elif nxt != parent.get(node):
                low[node] = min(low[node], disc[nxt])
        children = [nxt for nxt in undirected[start] if parent.get(nxt) == start]
        if len(children) > 1:
            points.add(start)
    return points


def analyze_architecture(root: Path, depth: str = "full") -> dict[str, Any]:
    """Analyse project architecture heuristically and return a structured report."""
    root = root.resolve()
    builder = _ArchBuilder(root)
    builder.discover()
    builder.resolve()

    nodes = builder.nodes
    node_ids = sorted(nodes)
    adj: dict[str, set[str]] = {node: set() for node in node_ids}
    radj: dict[str, set[str]] = {node: set() for node in node_ids}
    for edge in builder.edges:
        adj[edge["source"]].add(edge["target"])
        radj[edge["target"]].add(edge["source"])

    production = [node for node in node_ids if not nodes[node].is_test]
    production_set = set(production)
    components = _scc(node_ids, adj, radj)
    cycles = [
        component
        for component in components
        if len(component) > 1 or (len(component) == 1 and component[0] in adj[component[0]])
    ]
    cycles.sort(key=lambda comp: (-len(comp), comp))

    entrypoints = [
        {
            "path": node.path,
            "language": node.language,
            "kind": node.entry_reason or "entrypoint candidate",
        }
        for node in (nodes[path] for path in node_ids)
        if node.entrypoint and not node.is_test
    ]

    fan_in = {node: len(radj[node]) for node in node_ids}
    fan_out = {node: len(adj[node]) for node in node_ids}

    skipped_analyses: list[str] = []
    hotspots: list[dict[str, Any]] = []
    failure_points: list[dict[str, Any]] = []
    orphans: list[dict[str, Any]] = []
    boundary_signals: list[dict[str, Any]] = []

    if depth == "full":
        threshold = max(3, math.ceil(len(production) * 0.1))
        cycle_nodes = {node for component in cycles for node in component}
        candidates = [
            node
            for node in production
            if fan_in[node] >= threshold or fan_out[node] >= max(6, threshold * 2)
        ]
        candidates.sort(key=lambda node: (-(fan_in[node] * 2 + fan_out[node]), node))
        for node in candidates[:10]:
            reasons = []
            if fan_in[node] >= threshold:
                reasons.append(f"imported by {fan_in[node]} modules")
            if fan_out[node] >= max(6, threshold * 2):
                reasons.append(f"imports {fan_out[node]} modules")
            if node in cycle_nodes:
                reasons.append("part of a dependency cycle")
            hotspots.append(
                {
                    "path": node,
                    "fan_in": fan_in[node],
                    "fan_out": fan_out[node],
                    "layer": nodes[node].layer,
                    "reasons": reasons,
                    "confidence": "heuristic",
                }
            )

        undirected: dict[str, set[str]] = {node: set() for node in production}
        for edge in builder.edges:
            source, target = edge["source"], edge["target"]
            if source in production_set and target in production_set:
                undirected[source].add(target)
                undirected[target].add(source)
        points = _articulation_points(production, undirected)
        ordered_points = sorted(points, key=lambda node: (-fan_in[node], node))
        for node in ordered_points[:10]:
            failure_points.append(
                {
                    "path": node,
                    "fan_in": fan_in[node],
                    "fan_out": fan_out[node],
                    "reason": "articulation point in the production import graph",
                    "confidence": "heuristic",
                }
            )

        for node in production:
            info = nodes[node]
            if info.entrypoint:
                continue
            if fan_in[node] == 0:
                kind = "isolated" if fan_out[node] == 0 else "not-imported"
                orphans.append(
                    {
                        "path": node,
                        "kind": kind,
                        "fan_out": fan_out[node],
                        "note": (
                            "no resolved internal imports or importers; may be an entrypoint, "
                            "dynamically loaded module, or unused code"
                        ),
                    }
                )
        orphans = orphans[:20]

        for edge in builder.edges:
            source, target = edge["source"], edge["target"]
            if source not in production_set or target not in production_set:
                continue
            source_layer = nodes[source].layer
            target_layer = nodes[target].layer
            signal = ""
            if source_layer == "ui" and target_layer == "data":
                signal = "UI layer imports a data-layer module directly; verify business rules and authorization are not bypassed."
            elif source_layer == "data" and target_layer in {"ui", "api"}:
                signal = "Data layer depends on UI/API layer; possible layering inversion."
            elif source_layer == "service" and target_layer in {"ui", "api"}:
                signal = "Service layer depends on UI/API layer; possible layering inversion."
            elif source_layer == "infrastructure" and target_layer == "ui":
                signal = "Infrastructure/CLI module imports UI module; verify this dependency direction."
            if signal and len(boundary_signals) < 20:
                boundary_signals.append(
                    {
                        "source": source,
                        "target": target,
                        "kind": edge["kind"],
                        "source_layer": source_layer,
                        "target_layer": target_layer,
                        "message": signal,
                        "confidence": "low",
                    }
                )
    else:
        skipped_analyses = ["hotspots", "failure_points", "orphans", "boundary_signals"]

    graph_nodes = [
        {
            "id": node,
            "language": nodes[node].language,
            "loc": nodes[node].loc,
            "layer": nodes[node].layer,
            "entrypoint": nodes[node].entrypoint,
            "test": nodes[node].is_test,
        }
        for node in node_ids
    ]
    graph_edges = builder.edges[:GRAPH_EDGE_OUTPUT_LIMIT]
    summary = {
        "modules": len(node_ids),
        "production_modules": len(production),
        "test_modules": len(node_ids) - len(production),
        "edges": len(builder.edges),
        "languages": _language_counts(nodes),
        "layers": _layer_counts(nodes),
        "cycles": len(cycles),
        "entrypoints": len(entrypoints),
        "external_packages": len(builder.external_packages),
        "unresolved_specifiers": len(builder.unresolved_specifiers),
        "parse_warnings": len(builder.parse_warnings),
        "orphans": len(orphans),
        "boundary_signals": len(boundary_signals),
        "graph_edges_truncated": len(builder.edges) > GRAPH_EDGE_OUTPUT_LIMIT,
    }

    limitations = [
        "Dependency edges are statically extracted import/include approximations, not runtime call graphs.",
        "Dynamic imports, dependency injection, framework routing magic, monorepo path aliases, and generated code may be missed or misattributed.",
        "Layer labels are inferred from path names and file names only; boundary signals are low-confidence review prompts, not confirmed violations.",
        "Directory structure is not treated as proof of architecture; confirm component responsibilities manually.",
        "Hotspot and articulation-point thresholds are heuristics; interpret them in project context.",
    ]
    if builder.scan_stats.get("truncated"):
        limitations.append(
            f"File cap reached ({MAX_ARCH_FILES}); architecture is based on a partial file set."
        )
    if builder.scan_stats.get("skipped_large"):
        limitations.append(
            f"{builder.scan_stats['skipped_large']} source file(s) exceeded the size limit and were skipped."
        )
    if builder.scan_stats.get("skipped_symlink"):
        limitations.append(
            f"{builder.scan_stats['skipped_symlink']} symlink(s) were not followed during architecture analysis."
        )
    if depth != "full":
        limitations.append(
            "Light architecture depth skipped hotspot, failure-point, orphan, and boundary analyses."
        )

    return {
        "engine": "Forge Architecture Intelligence",
        "version": VERSION,
        "depth": depth,
        "summary": summary,
        "entrypoints": entrypoints[:50],
        "graph": {"nodes": graph_nodes, "edges": graph_edges},
        "cycles": cycles[:30],
        "hotspots": hotspots,
        "failure_points": failure_points,
        "orphans": orphans,
        "boundary_signals": boundary_signals,
        "external_packages": sorted(builder.external_packages)[:100],
        "unresolved_specifiers": sorted(builder.unresolved_specifiers)[:30],
        "parse_warnings": builder.parse_warnings[:30],
        "skipped_analyses": skipped_analyses,
        "scan_stats": builder.scan_stats,
        "limitations": limitations,
    }


def _language_counts(nodes: dict[str, NodeInfo]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in nodes.values():
        counts[node.language] = counts.get(node.language, 0) + 1
    return dict(sorted(counts.items()))


def _layer_counts(nodes: dict[str, NodeInfo]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in nodes.values():
        counts[node.layer] = counts.get(node.layer, 0) + 1
    return dict(sorted(counts.items()))


def to_mermaid(report: dict[str, Any], max_nodes: int = 80) -> str:
    """Render the architecture graph as a Mermaid flowchart (bounded)."""
    graph = report.get("graph", {})
    nodes = sorted(graph.get("nodes", []), key=lambda item: item["id"])
    selected = nodes[:max_nodes]
    selected_ids = {item["id"] for item in selected}
    aliases = {item["id"]: f"n{index}" for index, item in enumerate(selected)}
    lines = ["graph LR"]
    if len(nodes) > max_nodes:
        lines.append(f"  %% truncated: showing {max_nodes} of {len(nodes)} modules")
    for item in selected:
        label = item["id"].replace('"', "'")
        suffix = " (entry)" if item.get("entrypoint") else ""
        if item.get("test"):
            suffix = " (test)"
        lines.append(f'  {aliases[item["id"]]}["{label}{suffix}"]')
    for edge in graph.get("edges", []):
        source, target = edge.get("source"), edge.get("target")
        if source in selected_ids and target in selected_ids:
            lines.append(f"  {aliases[source]} --> {aliases[target]}")
    return "\n".join(lines) + "\n"


def main() -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Analyse project architecture heuristically.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--depth", choices=("light", "full"), default="full")
    parser.add_argument("--json", type=Path, help="Write architecture report as JSON")
    parser.add_argument("--mermaid", action="store_true", help="Print a Mermaid graph instead of a summary")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    report = analyze_architecture(root, depth=args.depth)
    if args.mermaid:
        print(to_mermaid(report), end="")
    else:
        summary = report["summary"]
        print(
            "Forge Architecture | "
            f"modules={summary['modules']} production={summary['production_modules']} "
            f"edges={summary['edges']} cycles={summary['cycles']} "
            f"entrypoints={summary['entrypoints']}"
        )
        if report["entrypoints"]:
            print("Entrypoints:")
            for item in report["entrypoints"]:
                print(f"  - {item['path']} ({item['kind']})")
        if report["cycles"]:
            print("Cycles:")
            for index, cycle in enumerate(report["cycles"], 1):
                print(f"  {index}. {' -> '.join(cycle)}")
        if report["hotspots"]:
            print("Hotspots:")
            for item in report["hotspots"]:
                print(
                    f"  - {item['path']} (in={item['fan_in']}, out={item['fan_out']}): "
                    + "; ".join(item["reasons"])
                )
        if report["parse_warnings"]:
            print(f"Parse warnings: {len(report['parse_warnings'])}")
        for limitation in report["limitations"][:3]:
            print(f"Limitation: {limitation}")
    if args.json:
        text = json.dumps(report, indent=2, ensure_ascii=False)
        args.json.resolve().write_text(text + "\n", encoding="utf-8")
        print(f"Architecture JSON written: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
