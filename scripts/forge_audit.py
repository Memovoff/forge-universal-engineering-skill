#!/usr/bin/env python3
"""
Forge local audit command runner.

This helper detects common project manifests and runs selected, installed tools.
It does not install packages, deploy, mutate source files, or guarantee security.
Run only in repositories whose build/test scripts you trust.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence

from forge_rules import build_rules_report
from forge_static import findings_as_dicts

@dataclass
class Check:
    name: str
    command: list[str]
    status: str
    duration_seconds: float = 0.0
    return_code: int | None = None
    output: str = ""
    note: str = ""

def detect(root: Path) -> dict[str, bool]:
    has = lambda *names: any((root / n).exists() for n in names)
    return {
        "python": has("pyproject.toml", "requirements.txt", "setup.py", "Pipfile"),
        "node": has("package.json"),
        "dotnet": bool(list(root.glob("*.sln"))) or bool(list(root.glob("*.csproj"))),
        "java_maven": has("pom.xml", "mvnw", "mvnw.cmd"),
        "java_gradle": has("build.gradle", "build.gradle.kts", "gradlew", "gradlew.bat"),
        "go": has("go.mod"),
        "rust": has("Cargo.toml"),
        "cpp": has("CMakeLists.txt", "Makefile", "meson.build"),
    }

def tool_exists(exe: str) -> bool:
    return shutil.which(exe) is not None

def add_if_available(checks: list[tuple[str, list[str], str]], name: str,
                     command: Sequence[str], condition: bool, note: str = "") -> None:
    if condition and tool_exists(command[0]):
        checks.append((name, list(command), note))

def build_plan(root: Path, profile: str) -> tuple[list[tuple[str, list[str], str]], list[str]]:
    stack = detect(root)
    plan: list[tuple[str, list[str], str]] = []
    notes: list[str] = []

    if stack["python"]:
        add_if_available(plan, "Python compile", [sys.executable, "-m", "compileall", "-q", "scripts", "tests"], True)
        add_if_available(plan, "Python tests", [sys.executable, "-m", "pytest", "-q"], profile == "full" or (root / "tests").exists() or (root / "test").exists())
        add_if_available(plan, "Ruff lint", ["ruff", "check", "."], True)
        add_if_available(plan, "Mypy", ["mypy", "."], profile == "full")
        add_if_available(plan, "Bandit", ["bandit", "-q", "-r", "."], profile == "full")
        add_if_available(plan, "pip-audit", ["pip-audit"], profile == "full" and any((root / name).exists() for name in ("requirements.txt", "pyproject.toml", "Pipfile", "uv.lock")))
        if profile == "full":
            notes.append("pip-audit results depend on the manifest/environment it can resolve; compare them with the deployed lockfile and runtime image.")

    if stack["node"]:
        pkg = {}
        try:
            pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            notes.append("Could not parse package.json; package scripts were not selected.")
        scripts = pkg.get("scripts", {}) if isinstance(pkg, dict) else {}
        manager = "npm"
        if (root / "pnpm-lock.yaml").exists():
            manager = "pnpm"
        elif (root / "yarn.lock").exists():
            manager = "yarn"
        elif (root / "bun.lockb").exists() or (root / "bun.lock").exists():
            manager = "bun"
        if "test" in scripts and tool_exists(manager):
            cmd = {"npm": ["npm", "test", "--", "--runInBand"],
                   "pnpm": ["pnpm", "test", "--", "--runInBand"],
                   "yarn": ["yarn", "test", "--runInBand"],
                   "bun": ["bun", "run", "test"]}[manager]
            # Test runners differ; use the declared script without injecting framework-specific flags.
            cmd = {"npm": ["npm", "run", "test"], "pnpm": ["pnpm", "run", "test"],
                   "yarn": ["yarn", "test"], "bun": ["bun", "run", "test"]}[manager]
            if profile == "full" or (root / "tests").exists() or (root / "__tests__").exists():
                plan.append(("Node tests", cmd, f"Uses package.json test script via {manager}."))
        if "lint" in scripts and tool_exists(manager):
            cmd = {"npm": ["npm", "run", "lint"], "pnpm": ["pnpm", "run", "lint"],
                   "yarn": ["yarn", "lint"], "bun": ["bun", "run", "lint"]}[manager]
            plan.append(("Node lint", cmd, "Uses package.json lint script."))
        if "typecheck" in scripts and tool_exists(manager):
            cmd = {"npm": ["npm", "run", "typecheck"], "pnpm": ["pnpm", "run", "typecheck"],
                   "yarn": ["yarn", "typecheck"], "bun": ["bun", "run", "typecheck"]}[manager]
            plan.append(("Node typecheck", cmd, "Uses package.json typecheck script."))
        if profile == "full":
            audit = {"npm": ["npm", "audit", "--omit=dev"], "pnpm": ["pnpm", "audit", "--prod"],
                     "yarn": ["yarn", "audit", "--groups", "dependencies"],
                     "bun": ["bun", "audit"]}[manager]
            if tool_exists(manager):
                plan.append(("Node dependency audit", audit, "Network access may be required; run only when permitted."))

    if stack["dotnet"] and tool_exists("dotnet"):
        plan.append((".NET build", ["dotnet", "build", "--no-restore"], "Requires restored packages; no restore is performed."))
        if profile == "full":
            plan.append((".NET tests", ["dotnet", "test", "--no-restore"], "Requires restored packages; no restore is performed."))
            plan.append((".NET vulnerable package check", ["dotnet", "list", "package", "--vulnerable", "--include-transitive", "--no-restore"], "Requires restored packages and a supported SDK; review output manually."))

    if stack["java_maven"]:
        mvn = "./mvnw" if (root / "mvnw").exists() else ("mvnw.cmd" if (root / "mvnw.cmd").exists() else "mvn")
        if tool_exists(mvn) or (root / mvn).exists():
            plan.append(("Maven verify", [mvn, "-B", "verify", "-DskipTests=false"], "May execute project plugins and tests; inspect project build configuration first."))

    if stack["java_gradle"]:
        gradle = "./gradlew" if (root / "gradlew").exists() else ("gradlew.bat" if (root / "gradlew.bat").exists() else "gradle")
        if tool_exists(gradle) or (root / gradle).exists():
            plan.append(("Gradle check", [gradle, "check"], "May execute project tasks; inspect build configuration first."))

    if stack["go"] and tool_exists("go"):
        plan.append(("Go tests", ["go", "test", "./..."], "Go may access module cache/network depending on environment."))
        if profile == "full":
            plan.append(("Go vet", ["go", "vet", "./..."], ""))
            add_if_available(plan, "Go vulnerability check", ["govulncheck", "./..."], True, "Uses the installed govulncheck tool; may access the vulnerability database over the network.")

    if stack["rust"] and tool_exists("cargo"):
        plan.append(("Cargo tests", ["cargo", "test", "--workspace"], "Build scripts execute project code; use a trusted or isolated environment."))
        if profile == "full":
            plan.append(("Cargo clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"], ""))
            add_if_available(plan, "Rust dependency audit", ["cargo", "audit"], True, "Uses the installed cargo-audit tool; may access advisory data over the network.")

    if stack["cpp"]:
        notes.append("C/C++ build checks are not auto-run: the project-specific build directory, generator, and configuration must be reviewed first.")

    if not any(stack.values()):
        notes.append("No supported project manifest detected. No commands were selected.")

    return plan, notes

def run_check(root: Path, name: str, command: list[str], timeout: int, note: str) -> Check:
    start = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=root,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env={**os.environ, "CI": "1"},
        )
        status = "PASS" if completed.returncode == 0 else "FAIL"
        return Check(name, command, status, round(time.monotonic() - start, 2),
                     completed.returncode, completed.stdout[-12000:], note)
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        return Check(name, command, "TIMEOUT", round(time.monotonic() - start, 2),
                     None, str(output)[-12000:], f"Exceeded {timeout}s. {note}")
    except OSError as exc:
        return Check(name, command, "ERROR", round(time.monotonic() - start, 2),
                     None, "", f"{exc}. {note}")

def main() -> int:
    parser = argparse.ArgumentParser(description="Run detected Forge project checks; does not install dependencies.")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: current directory)")
    parser.add_argument("--profile", choices=("quick", "full"), default="quick")
    parser.add_argument("--timeout", type=int, default=300, help="Per-command timeout in seconds")
    parser.add_argument("--json", dest="json_path", type=Path, help="Write machine-readable report to this path")
    parser.add_argument("--list", action="store_true", help="List selected commands without executing them")
    parser.add_argument("--no-static", action="store_true", help="Skip the built-in heuristic source scan")
    args = parser.parse_args()

    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    if args.timeout < 1:
        parser.error("--timeout must be positive")

    plan, notes = build_plan(root, args.profile)
    rules_report = build_rules_report(root)
    static_findings = [] if args.no_static or args.list else findings_as_dicts(root)
    print(f"Forge audit | profile={args.profile} | root={root}")
    print(f"Rules Engine: risk={rules_report['context']['risk_level']} | stack={', '.join(rules_report['context']['languages']) or 'unknown'}")
    print(f"Selected adaptive rules: {len(rules_report['selected_rules'])}")
    if static_findings:
        print(f"Heuristic static findings: {len(static_findings)} (review indicators, not confirmed vulnerabilities)")
    print("Selected checks:")
    for index, (name, command, note) in enumerate(plan, 1):
        print(f"  {index}. {name}: {' '.join(command)}")
        if note:
            print(f"     Note: {note}")
    if not plan:
        print("  No executable checks selected.")
    if args.list:
        return 0

    print("\nSafety note: repository test/build scripts are executable project code.")
    print("Run only in a repository you trust. No dependencies will be installed.\n")

    results = []
    for name, command, note in plan:
        print(f"[RUN] {name}")
        result = run_check(root, name, command, args.timeout, note)
        results.append(result)
        print(f"[{result.status}] {name} ({result.duration_seconds}s)")
        if result.output:
            print(result.output)
        if result.note:
            print(f"Note: {result.note}")

    report = {
        "tool": "Forge Audit Helper",
        "profile": args.profile,
        "root": str(root),
        "rules_engine": rules_report,
        "static_findings": static_findings,
        "checks": [asdict(item) for item in results],
        "notes": notes,
        "limitations": [
            "This is a heuristic command runner, not a comprehensive security audit.",
            "Only selected installed tools and detected project scripts were run.",
            "Built-in static findings are heuristic indicators and may include false positives or miss vulnerabilities.",
            "Passing checks do not prove the absence of defects or vulnerabilities.",
        ],
    }
    if args.json_path:
        destination = args.json_path.resolve()
        destination.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nJSON report written: {destination}")

    failed = [item for item in results if item.status != "PASS"]
    print(f"\nSummary: {len(results) - len(failed)}/{len(results)} checks passed.")
    print("Forge does not certify the project as secure.")
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
