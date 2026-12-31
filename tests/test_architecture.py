"""Tests for Forge architecture intelligence."""
from __future__ import annotations

from pathlib import Path

from scripts.forge_architecture import analyze_architecture, to_mermaid


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _python_project(root: Path) -> None:
    _write(root / "pyproject.toml", "[project]\nname='arch-demo'\n")
    _write(root / "app" / "__init__.py", "")
    _write(
        root / "app" / "main.py",
        "from services import auth\nfrom services import report\nfrom ui import dashboard\n\n"
        "if __name__ == '__main__':\n    auth.check()\n",
    )
    _write(root / "app" / "cli.py", "from services import report\n\ndef run():\n    return report.build()\n")
    _write(root / "services" / "__init__.py", "")
    _write(
        root / "services" / "auth.py",
        "from services import session\nfrom models.user import User\n\ndef check():\n    return True\n",
    )
    _write(root / "services" / "session.py", "from services.auth import check\n\ndef current():\n    return check()\n")
    _write(root / "services" / "report.py", "from services.auth import check\n\ndef build():\n    return check()\n")
    _write(root / "models" / "__init__.py", "")
    _write(root / "models" / "user.py", "class User:\n    pass\n")
    _write(root / "ui" / "__init__.py", "")
    _write(root / "ui" / "dashboard.py", "from models.user import User\n\ndef render():\n    return User()\n")
    _write(root / "api" / "__init__.py", "")
    _write(root / "api" / "routes.py", "def handler():\n    return 'ok'\n")
    _write(root / "data" / "__init__.py", "")
    _write(root / "data" / "db.py", "from api.routes import handler\n\ndef load():\n    return handler()\n")
    _write(root / "orphan.py", "VALUE = 1\n")


def test_python_architecture_graph_cycles_hotspots_and_boundaries(tmp_path: Path):
    _python_project(tmp_path)
    report = analyze_architecture(tmp_path, depth="full")
    summary = report["summary"]
    assert summary["modules"] == 16
    assert summary["edges"] >= 9
    assert summary["cycles"] == 1
    cycle = set(report["cycles"][0])
    assert cycle == {"services/auth.py", "services/session.py"}
    entry_paths = {item["path"] for item in report["entrypoints"]}
    assert "app/main.py" in entry_paths
    assert "app/cli.py" not in entry_paths
    hotspots = {item["path"]: item for item in report["hotspots"]}
    assert "services/auth.py" in hotspots
    assert hotspots["services/auth.py"]["fan_in"] >= 3
    assert "services/auth.py" in {item["path"] for item in report["failure_points"]}
    orphan_paths = {item["path"]: item["kind"] for item in report["orphans"]}
    assert orphan_paths.get("orphan.py") == "isolated"
    boundary_pairs = {(item["source"], item["target"]) for item in report["boundary_signals"]}
    assert ("ui/dashboard.py", "models/user.py") in boundary_pairs
    assert ("data/db.py", "api/routes.py") in boundary_pairs
    node_map = {item["id"]: item for item in report["graph"]["nodes"]}
    assert node_map["ui/dashboard.py"]["layer"] == "ui"
    assert node_map["models/user.py"]["layer"] == "data"
    assert node_map["app/main.py"]["entrypoint"] is True
    edges = {(item["source"], item["target"]) for item in report["graph"]["edges"]}
    assert ("app/main.py", "services/auth.py") in edges


def test_light_depth_skips_deeper_analyses(tmp_path: Path):
    _python_project(tmp_path)
    report = analyze_architecture(tmp_path, depth="light")
    assert report["cycles"]
    assert report["entrypoints"]
    assert report["hotspots"] == []
    assert report["failure_points"] == []
    assert report["orphans"] == []
    assert report["boundary_signals"] == []
    assert "hotspots" in report["skipped_analyses"]
    assert any("Light architecture depth" in item for item in report["limitations"])


def test_js_ts_imports_cycles_external_and_unresolved_alias(tmp_path: Path):
    _write(tmp_path / "package.json", '{"name": "web", "dependencies": {"react": "18.0.0"}}')
    _write(
        tmp_path / "src" / "index.ts",
        "import React from 'react';\n"
        "import { add } from './lib/util';\n"
        "import Button from './components/Button';\n"
        "import('@/alias/module');\n"
        "export const app = () => add(1, 2);\n",
    )
    _write(tmp_path / "src" / "lib" / "util.ts", "export function add(a: number, b: number) { return a + b; }\n")
    _write(tmp_path / "src" / "lib" / "cycleA.ts", "import './cycleB';\nexport const a = 1;\n")
    _write(tmp_path / "src" / "lib" / "cycleB.ts", "import './cycleA';\nexport const b = 1;\n")
    _write(tmp_path / "src" / "components" / "Button.tsx", "export default function Button() { return null; }\n")
    report = analyze_architecture(tmp_path, depth="full")
    edges = {(item["source"], item["target"]) for item in report["graph"]["edges"]}
    assert ("src/index.ts", "src/lib/util.ts") in edges
    assert ("src/index.ts", "src/components/Button.tsx") in edges
    assert any(set(cycle) == {"src/lib/cycleA.ts", "src/lib/cycleB.ts"} for cycle in report["cycles"])
    assert "react" in report["external_packages"]
    assert any("@/alias/module" in item for item in report["unresolved_specifiers"])
    entry_paths = {item["path"] for item in report["entrypoints"]}
    assert "src/index.ts" in entry_paths


def test_go_java_csharp_rust_cpp_resolution(tmp_path: Path):
    # Go
    _write(tmp_path / "go.mod", "module example.com/app\n\ngo 1.21\n")
    _write(
        tmp_path / "main.go",
        'package main\n\nimport (\n    "fmt"\n    "example.com/app/internal/svc"\n)\n\nfunc main() { fmt.Println(svc.Name()) }\n',
    )
    _write(tmp_path / "internal" / "svc" / "service.go", 'package svc\n\nfunc Name() string { return "svc" }\n')
    report = analyze_architecture(tmp_path, depth="light")
    edges = {(item["source"], item["target"]) for item in report["graph"]["edges"]}
    assert ("main.go", "internal/svc/service.go") in edges
    assert "main.go" in {item["path"] for item in report["entrypoints"]}

    # Rust
    (tmp_path / "main.go").unlink()
    _write(tmp_path / "Cargo.toml", "[package]\nname='demo'\nversion='0.1.0'\n")
    _write(tmp_path / "src" / "main.rs", "mod util;\nuse crate::util::helper;\nfn main() { helper(); }\n")
    _write(tmp_path / "src" / "util.rs", "pub fn helper() {}\n")
    report = analyze_architecture(tmp_path, depth="light")
    edges = {(item["source"], item["target"]) for item in report["graph"]["edges"]}
    assert ("src/main.rs", "src/util.rs") in edges
    assert "src/main.rs" in {item["path"] for item in report["entrypoints"]}

    # Java
    _write(
        tmp_path / "src" / "main" / "java" / "com" / "example" / "App.java",
        "package com.example;\nimport com.example.service.UserService;\n"
        "public class App {\n  public static void main(String[] args) { new UserService(); }\n}\n",
    )
    _write(
        tmp_path / "src" / "main" / "java" / "com" / "example" / "service" / "UserService.java",
        "package com.example.service;\npublic class UserService {}\n",
    )
    report = analyze_architecture(tmp_path, depth="light")
    edges = {(item["source"], item["target"]) for item in report["graph"]["edges"]}
    assert (
        "src/main/java/com/example/App.java",
        "src/main/java/com/example/service/UserService.java",
    ) in edges
    assert "src/main/java/com/example/App.java" in {item["path"] for item in report["entrypoints"]}

    # C#
    _write(tmp_path / "Program.cs", "using MyApp.Services;\nclass Program { static void Main() { } }\n")
    _write(
        tmp_path / "Services" / "UserService.cs",
        "namespace MyApp.Services { public class UserService { } }\n",
    )
    report = analyze_architecture(tmp_path, depth="light")
    edges = {(item["source"], item["target"]) for item in report["graph"]["edges"]}
    assert ("Program.cs", "Services/UserService.cs") in edges

    # C++
    _write(tmp_path / "src" / "main.cpp", '#include "util.hpp"\nint main() { return 0; }\n')
    _write(tmp_path / "src" / "util.hpp", "int helper();\n")
    report = analyze_architecture(tmp_path, depth="light")
    edges = {(item["source"], item["target"]) for item in report["graph"]["edges"]}
    assert ("src/main.cpp", "src/util.hpp") in edges


def test_python_syntax_error_reported_without_aborting(tmp_path: Path):
    _write(tmp_path / "good.py", "def ok():\n    return 1\n")
    _write(tmp_path / "broken.py", "def oops(:\n    pass\n")
    report = analyze_architecture(tmp_path, depth="light")
    assert report["summary"]["parse_warnings"] == 1
    assert report["parse_warnings"][0]["path"] == "broken.py"
    assert report["summary"]["modules"] == 2


def test_mermaid_export_and_truncation(tmp_path: Path):
    _python_project(tmp_path)
    report = analyze_architecture(tmp_path, depth="light")
    diagram = to_mermaid(report)
    assert diagram.startswith("graph LR")
    assert "-->" in diagram
    assert "app/main.py" in diagram
    truncated = to_mermaid(report, max_nodes=2)
    assert "truncated" in truncated
    labels = [line for line in truncated.splitlines() if "-->" in line]
    assert len(labels) <= 1
