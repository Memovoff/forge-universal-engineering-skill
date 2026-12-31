#!/usr/bin/env python3
"""Forge adaptive local audit orchestrator.

Detects the project stack, selects a verification profile, runs bounded
analyses, previews/executes available checks, and records evidence. It never
installs packages, deploys, modifies source files, or guarantees security.
Run only in repositories whose build/test scripts you trust.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import shutil
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_architecture import analyze_architecture  # noqa: E402
from forge_core import (
    VERSION,
    format_command,
    read_text,
    safe_write_text,
    utc_now_iso,
    walk_files,
)
from forge_evidence import EvidenceCollector
from forge_profiles import get_policy, resolve_profile
from forge_quality import analyze_quality
from forge_regression import attach_churn, enrich_with_architecture, inspect_changes
from forge_report import build_audit_markdown
from forge_rules import build_rules_report, inspect_project
from forge_security_intel import build_security_review
from forge_static import analyze_static
from forge_testing import analyze_testing


@dataclass
class PlanItem:
    name: str
    category: str
    command: list[str] = field(default_factory=list)
    status: str = "available"  # available | unavailable | skipped
    note: str = ""
    requires_network: bool = False
    skip_reason: str = ""


@dataclass
class PlanResult:
    items: list[PlanItem] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tool_availability: dict[str, bool] = field(default_factory=dict)

    def available(self) -> list[PlanItem]:
        return [item for item in self.items if item.status == "available"]

    def unavailable(self) -> list[PlanItem]:
        return [item for item in self.items if item.status == "unavailable"]

    def skipped(self) -> list[PlanItem]:
        return [item for item in self.items if item.status == "skipped"]


def _which(name: str) -> str | None:
    return shutil.which(name)


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


class _Planner:
    def __init__(self, root: Path, policy: dict[str, Any], no_network: bool) -> None:
        self.root = root
        self.policy = policy
        self.no_network = no_network
        self.result = PlanResult()

    def _check_tool(self, name: str, available: bool) -> None:
        self.result.tool_availability[name] = available

    def available(
        self,
        name: str,
        category: str,
        command: list[str],
        note: str = "",
        *,
        requires_network: bool = False,
    ) -> None:
        self.result.items.append(
            PlanItem(
                name=name,
                category=category,
                command=list(command),
                status="available",
                note=note,
                requires_network=requires_network,
            )
        )

    def unavailable(
        self,
        name: str,
        category: str,
        command: list[str],
        reason: str,
        note: str = "",
        *,
        required: bool = True,
    ) -> None:
        if not required and not self.policy.get("probe_unavailable"):
            self.result.notes.append(f"Optional tool unavailable: {name} — {reason}.")
            return
        self.result.items.append(
            PlanItem(
                name=name,
                category=category,
                command=list(command),
                status="unavailable",
                note=note,
                skip_reason=reason,
            )
        )

    def skipped(
        self,
        name: str,
        category: str,
        command: list[str] | None,
        reason: str,
        note: str = "",
    ) -> None:
        self.result.items.append(
            PlanItem(
                name=name,
                category=category,
                command=list(command or []),
                status="skipped",
                note=note,
                skip_reason=reason,
            )
        )

    def note(self, text: str) -> None:
        self.result.notes.append(text)

    def network_blocked(self) -> str:
        if self.no_network:
            return "network access disabled by --no-network"
        if self.policy["checks"].get("network") == "never":
            return "network access is not used by this profile"
        return ""

    def dependency_audit_selected(self, regression: dict[str, Any]) -> bool:
        mode = self.policy["checks"].get("dependency_audit", "off")
        if mode == "off":
            return False
        if mode == "always":
            return True
        if mode == "changed":
            if not regression.get("available"):
                self.note(
                    "Dependency audit not selected: change scope is unavailable (not a Git repository)."
                )
                return False
            if regression.get("summary", {}).get("has_dependencies"):
                return True
            self.note(
                "Dependency audit not selected: no dependency manifest/lockfile changes detected "
                "(use --profile full to run it regardless of changes)."
            )
            return False
        return False

    def add_network_dependent(
        self,
        name: str,
        category: str,
        command: list[str],
        available: bool,
        missing_reason: str,
        note: str = "",
    ) -> None:
        if not available:
            self.unavailable(name, category, command, missing_reason, required=True)
            return
        blocked = self.network_blocked()
        if blocked:
            self.skipped(name, category, command, blocked, note)
            return
        self.available(name, category, command, note, requires_network=True)


def _python_source_files(root: Path) -> list[tuple[Path, str]]:
    walk = walk_files(root, suffixes={".py", ".pyi"}, max_files=3000, max_bytes=512_000)
    return walk.files


def check_python_syntax(root: Path) -> dict[str, Any]:
    """Compile Python source in-process without writing bytecode into the project."""
    start = time.monotonic()
    walk = walk_files(root, suffixes={".py", ".pyi"}, max_files=3000, max_bytes=512_000)
    errors: list[dict[str, Any]] = []
    checked = 0
    for path, rel in walk.files:
        content = read_text(path, 512_000)
        if content is None:
            continue
        try:
            compile(content, rel, "exec", dont_inherit=True)
            checked += 1
        except (SyntaxError, ValueError) as exc:
            line = getattr(exc, "lineno", 0) or 0
            errors.append({"path": rel, "line": line, "message": f"{exc.__class__.__name__}: {exc}"})
            if len(errors) >= 20:
                break
            checked += 1
    if checked == 0 and not errors:
        status = "SKIPPED"
    else:
        status = "FAIL" if errors else "PASS"
    summary = (
        f"Python syntax check: {checked} file(s), {len(errors)} error(s)."
        if checked
        else "No Python source files found."
    )
    if walk.stats.truncated:
        summary += f" File cap reached ({walk.stats.matched} files); syntax coverage is partial."
    return {
        "status": status,
        "files_checked": checked,
        "errors": errors,
        "truncated": walk.stats.truncated,
        "skipped_large": walk.stats.skipped_large,
        "skipped_symlink": walk.stats.skipped_symlink,
        "duration_seconds": round(time.monotonic() - start, 3),
        "summary": summary,
    }


def _maven_command(root: Path) -> list[str] | None:
    if sys.platform.startswith("win"):
        wrapper = root / "mvnw.cmd"
        if wrapper.is_file():
            return [str(wrapper)]
    wrapper = root / "mvnw"
    if wrapper.is_file():
        return [str(wrapper)]
    exe = _which("mvn")
    return [exe] if exe else None


def _gradle_command(root: Path) -> list[str] | None:
    if sys.platform.startswith("win"):
        wrapper = root / "gradlew.bat"
        if wrapper.is_file():
            return [str(wrapper)]
    wrapper = root / "gradlew"
    if wrapper.is_file():
        return [str(wrapper)]
    exe = _which("gradle")
    return [exe] if exe else None


def _node_script_command(manager: str, script: str, executable: str | None = None) -> list[str]:
    exe = executable or manager
    return {
        "npm": [exe, "run", script],
        "pnpm": [exe, "run", script],
        "yarn": [exe, script],
        "bun": [exe, "run", script],
    }[manager]


def _detect_node_manager(root: Path) -> str:
    if (root / "pnpm-lock.yaml").exists():
        return "pnpm"
    if (root / "yarn.lock").exists():
        return "yarn"
    if (root / "bun.lockb").exists() or (root / "bun.lock").exists():
        return "bun"
    return "npm"


def _dotnet_has_test_projects(root: Path) -> bool:
    walk = walk_files(root, suffixes={".csproj"}, max_files=300, max_bytes=256_000)
    for path, _ in walk.files:
        if "test" in path.stem.lower():
            return True
        content = read_text(path, 256_000) or ""
        if "Microsoft.NET.Test.Sdk" in content or "xunit" in content.lower() or "nunit" in content.lower():
            return True
    return False


def build_plan(
    root: Path,
    context: Any,
    regression: dict[str, Any],
    policy: dict[str, Any],
) -> PlanResult:
    """Build a profile-specific verification plan, including explicit gaps."""
    root = root.resolve()
    planner = _Planner(root, policy, no_network=bool(policy.get("_no_network", False)))
    stack = {
        "python": "Python" in context.languages,
        "node": "JavaScript/TypeScript" in context.languages,
        "dotnet": "C#/.NET" in context.languages,
        "java_maven": (root / "pom.xml").exists() or (root / "mvnw").exists() or (root / "mvnw.cmd").exists(),
        "java_gradle": (root / "build.gradle").exists()
        or (root / "build.gradle.kts").exists()
        or (root / "gradlew").exists()
        or (root / "gradlew.bat").exists(),
        "go": "Go" in context.languages,
        "rust": "Rust" in context.languages,
        "cpp": "C/C++" in context.languages,
    }
    checks = policy["checks"]
    typecheck_mode = checks.get("typecheck", "off")
    dep_selected = planner.dependency_audit_selected(regression)
    python_manifests = any(
        (root / name).exists()
        for name in ("requirements.txt", "requirements-dev.txt", "pyproject.toml", "Pipfile", "poetry.lock", "uv.lock")
    )
    python_lock = any(
        (root / name).exists() for name in ("poetry.lock", "uv.lock", "Pipfile.lock", "requirements-lock.txt")
    )

    if stack["python"]:
        tests_detected = context.test_files > 0
        pytest_available = _module_available("pytest")
        pytest_cmd = [sys.executable, "-m", "pytest", "-q"]
        planner._check_tool("pytest", pytest_available)
        if tests_detected:
            if pytest_available:
                planner.available("Python tests", "tests", pytest_cmd, "Runs detected Python tests via pytest.")
            elif "unittest" in context.test_frameworks and "pytest" not in context.test_frameworks:
                planner.available(
                    "Python tests",
                    "tests",
                    [sys.executable, "-m", "unittest", "discover", "-q"],
                    "Runs detected unittest suites via unittest discovery.",
                )
            else:
                planner.unavailable(
                    "Python tests",
                    "tests",
                    pytest_cmd,
                    "pytest module is not installed in this Python environment",
                )
        else:
            planner.skipped("Python tests", "tests", pytest_cmd, "no test files detected")

        ruff = _which("ruff")
        planner._check_tool("ruff", bool(ruff))
        if ruff:
            planner.available("Ruff lint", "lint", [ruff, "check", "."], "Uses installed ruff with project/default configuration.")
        else:
            planner.unavailable(
                "Ruff lint",
                "lint",
                ["ruff", "check", "."],
                "ruff is not installed",
                required=False,
            )

        if typecheck_mode != "off":
            configured = (
                (root / "mypy.ini").exists()
                or (root / ".mypy.ini").exists()
                or "[mypy" in (read_text(root / "setup.cfg") or "")
                or "[tool.mypy" in (read_text(root / "pyproject.toml") or "")
            )
            mypy = _which("mypy")
            planner._check_tool("mypy", bool(mypy))
            if typecheck_mode == "configured" and not configured:
                planner.note(
                    "Python typecheck not selected: standard profile runs mypy only when mypy is configured."
                )
            elif mypy:
                planner.available(
                    "Mypy typecheck",
                    "typecheck",
                    [mypy, "."],
                    "Runs mypy using project configuration; default settings may be noisy without config.",
                )
            else:
                planner.unavailable(
                    "Mypy typecheck",
                    "typecheck",
                    ["mypy", "."],
                    "mypy is not installed",
                    required=typecheck_mode == "configured" or bool(policy.get("probe_unavailable")),
                )

        if checks.get("security_scanners") in {"available", "extended"}:
            bandit = _which("bandit")
            planner._check_tool("bandit", bool(bandit))
            if bandit:
                planner.available(
                    "Bandit",
                    "security-scanner",
                    [bandit, "-q", "-r", ".", "-x", ".venv,venv,node_modules,dist,build,target,.git"],
                    "Bandit exit code 1 may indicate findings; review output. Common dependency/build directories are excluded.",
                )
            else:
                planner.unavailable(
                    "Bandit",
                    "security-scanner",
                    ["bandit", "-q", "-r", "."],
                    "bandit is not installed",
                )
            for config_name in (".semgrep.yml", ".semgrep.yaml", "semgrep.yml", "semgrep.yaml"):
                config = root / config_name
                if config.is_file():
                    semgrep = _which("semgrep")
                    planner._check_tool("semgrep", bool(semgrep))
                    if semgrep:
                        planner.available(
                            "Semgrep",
                            "security-scanner",
                            [semgrep, "scan", "--quiet", "--config", str(config), "."],
                            "Uses repository-local Semgrep configuration only; remote rule fetching is not used.",
                        )
                    else:
                        planner.unavailable(
                            "Semgrep",
                            "security-scanner",
                            ["semgrep", "scan", "--config", str(config), "."],
                            "semgrep is not installed",
                        )
                    break
            if checks.get("security_scanners") == "extended":
                if regression.get("available"):
                    gitleaks = _which("gitleaks")
                    planner._check_tool("gitleaks", bool(gitleaks))
                    if gitleaks:
                        planner.available(
                            "Gitleaks secret history scan",
                            "security-history",
                            [gitleaks, "detect", "--source", ".", "--redact", "--no-banner"],
                            "Scans Git history for secrets; may produce historical false positives.",
                        )
                    else:
                        planner.unavailable(
                            "Gitleaks secret history scan",
                            "security-history",
                            ["gitleaks", "detect", "--source", ".", "--redact", "--no-banner"],
                            "gitleaks is not installed",
                        )
                else:
                    planner.note("Gitleaks secret history scan not selected: Git history is unavailable.")

        if dep_selected and python_manifests:
            if not python_lock:
                planner.note(
                    "Python dependency audit: no lockfile detected; pip-audit resolves from manifests/environment "
                    "and results should be compared with the deployed lockfile/runtime image."
                )
            pip_audit = _which("pip-audit")
            planner._check_tool("pip-audit", bool(pip_audit))
            planner.add_network_dependent(
                "pip-audit",
                "dependencies",
                ["pip-audit"],
                available=bool(pip_audit),
                missing_reason="pip-audit is not installed",
                note="Network access may be required; dependency resolution depends on the manifest/environment.",
            )

    if stack["node"]:
        pkg_raw = read_text(root / "package.json", 256_000)
        pkg: dict[str, Any] = {}
        if pkg_raw:
            try:
                parsed = json.loads(pkg_raw)
                if isinstance(parsed, dict):
                    pkg = parsed
            except json.JSONDecodeError:
                planner.note("Could not parse package.json; package scripts were not selected.")
        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        manager = _detect_node_manager(root)
        manager_path = _which(manager)
        manager_exe = manager_path or manager
        planner._check_tool(manager, bool(manager_path))
        manager_note = f"package manager: {manager}"
        if not (root / "node_modules").is_dir():
            manager_note += "; node_modules not present (Forge does not install dependencies)"
        tests_detected = context.test_files > 0
        test_script = scripts.get("test") if isinstance(scripts.get("test"), str) and scripts.get("test").strip() else None
        if test_script:
            test_cmd = _node_script_command(manager, "test", manager_exe)
            if tests_detected or policy.get("probe_unavailable"):
                if manager_path:
                    planner.available("Node tests", "tests", test_cmd, f"Uses package.json test script. {manager_note}.")
                else:
                    planner.unavailable(
                        "Node tests",
                        "tests",
                        test_cmd,
                        f"{manager} is not installed",
                        manager_note,
                    )
            else:
                planner.skipped(
                    "Node tests",
                    "tests",
                    test_cmd,
                    "no test files detected (full/critical profiles still run a declared test script)",
                    manager_note,
                )
        else:
            planner.skipped(
                "Node tests",
                "tests",
                [],
                "no package.json test script declared"
                + ("" if tests_detected else " and no test files detected"),
                manager_note,
            )

        lint_script = scripts.get("lint") if isinstance(scripts.get("lint"), str) and scripts.get("lint").strip() else None
        if lint_script:
            lint_cmd = _node_script_command(manager, "lint", manager_exe)
            if manager_path:
                planner.available("Node lint", "lint", lint_cmd, "Uses package.json lint script.")
            else:
                planner.unavailable("Node lint", "lint", lint_cmd, f"{manager} is not installed")
        elif policy.get("probe_unavailable"):
            planner.skipped(
                "Node lint",
                "lint",
                _node_script_command(manager, "lint", manager_exe),
                "no lint script declared in package.json",
            )
        else:
            planner.note("Node lint not selected: no lint script declared in package.json.")

        typecheck_script = (
            scripts.get("typecheck")
            if isinstance(scripts.get("typecheck"), str) and scripts.get("typecheck").strip()
            else None
        )
        tsconfig = (root / "tsconfig.json").exists()
        if typecheck_mode == "off":
            if tsconfig or typecheck_script:
                planner.note("TypeScript typecheck not selected in quick profile.")
        elif typecheck_script:
            typecheck_cmd = _node_script_command(manager, "typecheck", manager_exe)
            if manager_path:
                planner.available("Node typecheck", "typecheck", typecheck_cmd, "Uses package.json typecheck script.")
            else:
                planner.unavailable("Node typecheck", "typecheck", typecheck_cmd, f"{manager} is not installed")
        elif tsconfig:
            local_tsc = root / "node_modules" / "typescript" / "bin" / "tsc"
            node = _which("node")
            global_tsc = _which("tsc")
            planner._check_tool("tsc", bool(local_tsc.is_file() or global_tsc))
            if local_tsc.is_file() and node:
                planner.available(
                    "Node typecheck (tsc)",
                    "typecheck",
                    [node, str(local_tsc), "--noEmit"],
                    "Runs local TypeScript compiler with --noEmit.",
                )
            elif global_tsc:
                planner.available(
                    "Node typecheck (tsc)",
                    "typecheck",
                    [global_tsc, "--noEmit"],
                    "Runs TypeScript compiler with --noEmit.",
                )
            else:
                planner.unavailable(
                    "Node typecheck (tsc)",
                    "typecheck",
                    ["tsc", "--noEmit"],
                    "TypeScript compiler is not installed locally or on PATH",
                )

        if dep_selected:
            lock_present = any(
                (root / name).exists()
                for name in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
            )
            audit_cmd = {
                "npm": [manager_exe, "audit", "--omit=dev"],
                "pnpm": [manager_exe, "audit", "--prod"],
                "yarn": [manager_exe, "audit", "--groups", "dependencies"],
                "bun": [manager_exe, "audit"],
            }[manager]
            if not lock_present:
                planner.skipped(
                    "Node dependency audit",
                    "dependencies",
                    audit_cmd,
                    "no lockfile found; package manager audit requires a lockfile",
                )
            else:
                planner.add_network_dependent(
                    "Node dependency audit",
                    "dependencies",
                    audit_cmd,
                    available=bool(manager_path),
                    missing_reason=f"{manager} is not installed",
                    note="Network access may be required; run only when permitted. Yarn audit syntax varies by major version.",
                )

    if stack["dotnet"]:
        dotnet = _which("dotnet")
        planner._check_tool("dotnet", bool(dotnet))
        build_cmd = ["dotnet", "build", "--no-restore"]
        if dotnet:
            planner.available(
                ".NET build",
                "build",
                build_cmd,
                "Requires restored packages; no restore is performed.",
            )
        else:
            planner.unavailable(".NET build", "build", build_cmd, "dotnet SDK is not installed")
        tests_detected = _dotnet_has_test_projects(root) or context.test_files > 0
        test_cmd = ["dotnet", "test", "--no-restore"]
        if tests_detected:
            if dotnet:
                planner.available(
                    ".NET tests",
                    "tests",
                    test_cmd,
                    "Requires restored packages; no restore is performed.",
                )
            else:
                planner.unavailable(".NET tests", "tests", test_cmd, "dotnet SDK is not installed")
        else:
            planner.skipped(".NET tests", "tests", test_cmd, "no .NET test projects detected")
        if checks.get("dependency_audit") != "off" and dep_selected:
            vuln_cmd = [
                "dotnet",
                "list",
                "package",
                "--vulnerable",
                "--include-transitive",
                "--no-restore",
            ]
            planner.add_network_dependent(
                ".NET vulnerable package check",
                "dependencies",
                vuln_cmd,
                available=bool(dotnet),
                missing_reason="dotnet SDK is not installed",
                note="Requires restored packages and a supported SDK; review output manually.",
            )

    if stack["java_maven"]:
        maven = _maven_command(root)
        planner._check_tool("mvn", bool(maven))
        if maven is None:
            planner.unavailable(
                "Maven build/test",
                "build",
                ["mvn", "-B", "verify"],
                "Maven wrapper and mvn executable not found",
            )
        elif policy["name"] == "quick":
            planner.available(
                "Maven compile",
                "build",
                [*maven, "-B", "-q", "compile"],
                "Fast compile step; tests are run by standard/full/critical profiles.",
            )
        else:
            planner.available(
                "Maven verify",
                "tests",
                [*maven, "-B", "verify", "-DskipTests=false"],
                "Runs project build, tests, and configured plugins; inspect build configuration first.",
            )
    elif stack["java_gradle"]:
        gradle = _gradle_command(root)
        planner._check_tool("gradle", bool(gradle))
        if gradle is None:
            planner.unavailable(
                "Gradle build/test",
                "build",
                ["gradle", "check"],
                "Gradle wrapper and gradle executable not found",
            )
        elif policy["name"] == "quick":
            planner.available(
                "Gradle classes",
                "build",
                [*gradle, "-q", "classes"],
                "Fast class compilation; tests/checks are run by standard/full/critical profiles.",
            )
        else:
            planner.available(
                "Gradle check",
                "tests",
                [*gradle, "check"],
                "Runs project checks/tests; inspect build configuration first.",
            )

    if stack["go"]:
        go = _which("go")
        planner._check_tool("go", bool(go))
        test_cmd = ["go", "test", "./..."]
        if go:
            planner.available(
                "Go tests",
                "tests",
                test_cmd,
                "Go may access the module cache/network depending on environment.",
            )
        else:
            planner.unavailable("Go tests", "tests", test_cmd, "go toolchain is not installed")
        if policy["name"] != "quick":
            vet_cmd = ["go", "vet", "./..."]
            if go:
                planner.available("Go vet", "lint", vet_cmd, "Runs go vet across packages.")
            else:
                planner.unavailable("Go vet", "lint", vet_cmd, "go toolchain is not installed")
        if checks.get("dependency_audit") != "off" and dep_selected:
            govuln = _which("govulncheck")
            planner._check_tool("govulncheck", bool(govuln))
            planner.add_network_dependent(
                "Go vulnerability check",
                "dependencies",
                ["govulncheck", "./..."],
                available=bool(govuln),
                missing_reason="govulncheck is not installed",
                note="Uses installed govulncheck and may access the vulnerability database over the network.",
            )

    if stack["rust"]:
        cargo = _which("cargo")
        planner._check_tool("cargo", bool(cargo))
        test_cmd = ["cargo", "test", "--workspace"]
        if cargo:
            planner.available(
                "Cargo tests",
                "tests",
                test_cmd,
                "Build scripts execute project code; use a trusted or isolated environment.",
            )
        else:
            planner.unavailable("Cargo tests", "tests", test_cmd, "cargo is not installed")
        if policy["name"] in {"full", "critical"}:
            clippy = _which("cargo-clippy")
            planner._check_tool("cargo-clippy", bool(clippy))
            clippy_cmd = ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]
            if cargo and clippy:
                planner.available("Cargo clippy", "lint", clippy_cmd, "Runs clippy with warnings denied.")
            else:
                planner.unavailable(
                    "Cargo clippy",
                    "lint",
                    clippy_cmd,
                    "cargo-clippy component is not installed" if cargo else "cargo is not installed",
                )
            rustfmt = _which("rustfmt")
            planner._check_tool("rustfmt", bool(rustfmt))
            fmt_cmd = ["cargo", "fmt", "--all", "--", "--check"]
            if cargo and rustfmt:
                planner.available("Cargo fmt check", "lint", fmt_cmd, "Checks formatting without modifying files.")
            else:
                planner.unavailable(
                    "Cargo fmt check",
                    "lint",
                    fmt_cmd,
                    "rustfmt component is not installed" if cargo else "cargo is not installed",
                )
        if dep_selected:
            audit_tool = _which("cargo-audit")
            planner._check_tool("cargo-audit", bool(audit_tool))
            planner.add_network_dependent(
                "Rust dependency audit",
                "dependencies",
                ["cargo", "audit"],
                available=bool(audit_tool) and bool(cargo),
                missing_reason=(
                    "cargo-audit is not installed" if cargo else "cargo is not installed"
                ),
                note="Uses installed cargo-audit and may access advisory data over the network.",
            )

    if stack["cpp"]:
        planner.skipped(
            "C/C++ build",
            "build",
            [],
            "not auto-run: build directory, generator, and flags require project-specific review first",
            "Inspect CMake/Make/Meson configuration and run configured builds/tests manually.",
        )

    if not any(stack.values()):
        if context.unsupported_stacks:
            planner.note(
                "No supported project manifest detected. Unsupported ecosystem(s): "
                + ", ".join(context.unsupported_stacks)
                + ". No checks were selected."
            )
        elif context.source_files == 0 and context.test_files == 0:
            planner.note("No source code or supported project manifest detected. No checks were selected.")
        else:
            planner.note(
                "Source files were detected but no supported project manifest was found. No checks were selected."
            )
    return planner.result


def _run_plan(collector: EvidenceCollector, plan: PlanResult, timeout: int) -> None:
    for item in plan.items:
        if item.status == "available":
            caveats = ["Requires network access."] if item.requires_network else []
            collector.add_command(
                name=item.name,
                command=item.command,
                category=item.category,
                note=item.note,
                timeout=timeout,
                caveats=caveats,
            )
        elif item.status == "unavailable":
            collector.add_unavailable(
                name=item.name,
                command=item.command,
                category=item.category,
                reason=item.skip_reason,
                note=item.note,
            )
        else:
            collector.add_skipped(
                name=item.name,
                command=item.command,
                category=item.category,
                reason=item.skip_reason,
                note=item.note,
            )


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(item for item in items if item))


def _collect_unverified(
    context: Any,
    static_analysis: dict[str, Any],
    architecture: dict[str, Any],
    testing: dict[str, Any],
    quality: dict[str, Any],
    security: dict[str, Any],
    regression: dict[str, Any],
    collector: EvidenceCollector,
    plan: PlanResult,
    no_static: bool,
) -> list[str]:
    gaps: list[str] = []
    for gap in collector.unverified_gaps():
        gaps.append(
            f"{gap['evidence_id']} {gap['name']} [{gap['status']}]: {gap['reason']}"
        )
    gaps.extend(plan.notes)
    gaps.extend(getattr(context, "scan_limitations", []) or [])
    if no_static:
        gaps.append("Static indicator scan was disabled by --no-static.")
    elif static_analysis.get("executed"):
        if static_analysis.get("depth") == "quick":
            gaps.append("Quick static depth evaluated only high-signal rules; remaining rules were not run.")
        stats = static_analysis.get("scan_stats") or {}
        if stats.get("truncated"):
            gaps.append("Static scan reached its file cap; findings may be incomplete.")
        if stats.get("skipped_large"):
            gaps.append(f"Static scan skipped {stats['skipped_large']} oversized file(s).")
        if stats.get("skipped_symlink"):
            gaps.append(f"Static scan skipped {stats['skipped_symlink']} symlink(s).")
    for item in architecture.get("skipped_analyses", []) or []:
        gaps.append(f"Architecture analysis skipped at light depth: {item}.")
    arch_stats = architecture.get("scan_stats") or {}
    if arch_stats.get("truncated"):
        gaps.append("Architecture analysis reached its file cap; dependency graph is partial.")
    if arch_stats.get("skipped_large"):
        gaps.append(f"Architecture analysis skipped {arch_stats['skipped_large']} oversized source file(s).")
    if architecture.get("parse_warnings"):
        gaps.append(
            f"Architecture import extraction could not parse {len(architecture['parse_warnings'])} file(s)."
        )
    for item in testing.get("skipped_analyses", []) or []:
        gaps.append(f"Testing analysis skipped at summary depth: {item}.")
    if not testing.get("coverage", {}).get("parsed"):
        gaps.append("Coverage was not measured or parsed for this run.")
    if not quality.get("executed"):
        gaps.append("Code quality analysis was not run for this profile.")
    if not regression.get("available"):
        gaps.append(
            f"Regression/change impact analysis unavailable: {regression.get('reason', 'unknown')}."
        )
    else:
        for note in regression.get("notes", []) or []:
            gaps.append(note)
        if not regression.get("churn", {}).get("available"):
            gaps.append(
                "Git churn/history analysis unavailable: "
                + str(regression.get("churn", {}).get("reason", "not requested"))
                + "."
            )
    for item in security.get("manual_review_required", []) or []:
        gaps.append(f"Manual security review still required: {item.get('area')}.")
    for item in context.unsupported_stacks:
        gaps.append(
            f"Unsupported ecosystem: {item}. No stack-specific build/test/security tooling was configured."
        )
    if not any(
        record.kind == "command" and record.status in {"PASS", "FAIL", "TIMEOUT", "ERROR"}
        for record in collector.records
    ):
        gaps.append("No external build/test/lint/security command was executed.")
    return _dedupe(gaps)


def _build_recommendations(
    context: Any,
    static_analysis: dict[str, Any],
    testing: dict[str, Any],
    quality: dict[str, Any],
    security: dict[str, Any],
    regression: dict[str, Any],
    collector: EvidenceCollector,
    rules_report: dict[str, Any],
) -> list[str]:
    recommendations: list[str] = []
    for record in collector.records:
        if record.status in {"FAIL", "TIMEOUT", "ERROR"}:
            recommendations.append(
                f"Investigate failed check '{record.name}' ({record.id}) and its output before considering the change verified."
            )
    for item in (static_analysis.get("findings") or [])[:15]:
        if item.get("severity") in {"critical", "high"}:
            remediation = item.get("remediation") or "verify whether the indicator is a real issue."
            recommendations.append(
                f"Validate {item['rule_id']} at {item['path']}:{item['line']} ({item['severity']}/{item['confidence']}): {remediation}"
            )
    for item in (testing.get("untested_critical_modules") or [])[:8]:
        recommendations.append(
            f"Add or link tests for critical module {item['path']} (matched keywords: {', '.join(item.get('matched_keywords', []))})."
        )
    for item in (regression.get("recommended_verification") or [])[:8]:
        recommendations.append(f"{item['action']} ({item['reason']})")
    for item in (security.get("manual_review_required") or [])[:8]:
        recommendations.append(f"Perform manual security review: {item['area']}.")
    for item in collector.records:
        if item.status == "UNAVAILABLE":
            recommendations.append(
                f"Tool unavailable for '{item.name}': {item.skip_reason}. Install/enable it or verify this area manually."
            )
    if (
        context.risk_level in {"high", "critical"}
        and not testing.get("summary", {}).get("test_files")
    ):
        recommendations.append("Add tests for critical functionality and failure paths; no tests were detected.")
    for detail in (rules_report.get("selected_rule_details") or [])[:12]:
        if detail.get("category") in {"architecture", "quality", "regression"}:
            recommendations.append(f"Review {detail['title']}: {detail['summary']}")
    if not recommendations:
        recommendations.append(
            "No specific follow-up generated; keep verification outputs with the change record and re-run relevant checks after further edits."
        )
    return _dedupe(recommendations)[:30]


def _build_residual_risks(
    context: Any,
    static_analysis: dict[str, Any],
    testing: dict[str, Any],
    security: dict[str, Any],
    regression: dict[str, Any],
    collector: EvidenceCollector,
    unverified: list[str],
) -> list[str]:
    risks: list[str] = []
    if any(record.status in {"FAIL", "TIMEOUT", "ERROR"} for record in collector.records):
        risks.append("One or more executed checks failed, timed out, or errored; defects or environment issues may remain.")
    if any(record.status in {"UNAVAILABLE", "SKIPPED"} for record in collector.records):
        risks.append("Some selected checks were unavailable or skipped; those areas remain unverified.")
    if static_analysis.get("findings"):
        high = [
            item for item in static_analysis["findings"] if item.get("severity") in {"critical", "high"}
        ]
        if high:
            risks.append(
                f"{len(high)} high/critical static indicator(s) require manual validation; indicators may be false positives or real issues."
            )
    if testing.get("untested_critical_modules"):
        risks.append(
            f"{len(testing['untested_critical_modules'])} critical-keyword module(s) have no associated tests detected."
        )
    if regression.get("available") and regression.get("risk_level") in {"high", "critical"}:
        risks.append(
            f"Changed files carry {regression['risk_level']} heuristic regression risk; targeted verification is required."
        )
    if not regression.get("available"):
        risks.append("Change impact and affected tests were not assessed because Git history is unavailable.")
    manual = security.get("manual_review_required") or []
    if manual:
        risks.append(
            f"{len(manual)} security review area(s) still require manual verification (no automated proof)."
        )
    if context.risk_level in {"high", "critical"}:
        risks.append(
            "Project handles security-sensitive signals ("
            + ", ".join(context.risk_reasons[:4])
            + "); heuristic checks cannot substitute for targeted security review and tests."
        )
    risks.append(
        "No dynamic/runtime security testing, load testing, or independent manual code review was performed by Forge."
    )
    risks.append(
        "Static and heuristic analyses are bounded by file caps, pattern coverage, and the current working tree; hidden or runtime behavior may differ."
    )
    if unverified:
        risks.append("Unverified areas listed in section 8 remain residual risk until separately checked.")
    return _dedupe(risks)


def _print_plan(plan: PlanResult) -> None:
    if not plan.items:
        print("  No checks selected.")
        return
    for index, item in enumerate(plan.items, 1):
        if item.status == "available":
            marker = "[run]"
            detail = format_command(item.command)
        elif item.status == "unavailable":
            marker = "[unavailable]"
            detail = item.skip_reason or "tool unavailable"
        else:
            marker = "[skipped]"
            detail = item.skip_reason or "skipped"
        print(f"  {index}. {marker} {item.name} ({item.category}): {detail}")
        if item.note:
            print(f"     Note: {item.note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run adaptive Forge project checks; never installs packages or edits source."
    )
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: current directory)")
    parser.add_argument(
        "--profile",
        choices=("auto", "quick", "standard", "full", "critical"),
        default="auto",
        help="Verification profile (default: auto, chosen from risk, size, and change scope)",
    )
    parser.add_argument("--timeout", type=int, default=300, help="Per-command timeout in seconds")
    parser.add_argument("--json", dest="json_path", type=Path, help="Write machine-readable report to this path")
    parser.add_argument("--report", dest="report_path", type=Path, help="Write Markdown audit report to this path")
    parser.add_argument("--list", action="store_true", help="Preview selected checks without executing analyses/commands")
    parser.add_argument("--no-static", action="store_true", help="Disable the built-in heuristic indicator scan")
    parser.add_argument("--no-network", action="store_true", help="Skip checks that require network access")
    parser.add_argument("--base", help="Git revision to compare against for regression analysis/autodetect")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    if args.timeout < 1:
        parser.error("--timeout must be positive")

    generated_at = utc_now_iso()
    context = inspect_project(root)
    rules_report = build_rules_report(root, context)
    raw_changes = inspect_changes(root, base=args.base, include_history=False)
    if args.base and not raw_changes.get("available"):
        parser.error(f"Cannot compare against --base '{args.base}': {raw_changes.get('reason')}")
    resolution = resolve_profile(args.profile, context, raw_changes)
    profile = resolution["profile"]
    policy = get_policy(profile)
    if policy["include_history"] and raw_changes.get("available"):
        attach_churn(root, raw_changes)

    print(f"Forge audit | profile={profile} (requested: {resolution['requested']}) | root={root}")
    print(
        f"Context: risk={context.risk_level} | size={context.size_class} | "
        f"stack={', '.join(context.languages) or 'unknown'}"
        + (f" | unsupported={', '.join(context.unsupported_stacks)}" if context.unsupported_stacks else "")
    )
    print(f"Rules: {len(rules_report['selected_rules'])} selected")
    for reason in resolution["reasons"]:
        print(f"Profile reason: {reason}")

    if args.list:
        preview_policy = dict(policy)
        preview_policy["_no_network"] = args.no_network
        plan = build_plan(root, context, raw_changes, preview_policy)
        print("Analyses planned: " + ", ".join(f"{key}={value}" for key, value in policy["analysis"].items()))
        print("Selected checks (preview; nothing executed):")
        _print_plan(plan)
        for note in plan.notes:
            print(f"Note: {note}")
        return 0

    # Internal analyses selected by the profile.
    static_analysis = analyze_static(
        root,
        "off" if args.no_static else policy["analysis"]["static"],
    )
    architecture = analyze_architecture(root, depth=policy["analysis"]["architecture"])
    testing = analyze_testing(
        root,
        context,
        architecture=architecture,
        depth=policy["analysis"]["testing"],
    )
    quality = analyze_quality(root, depth=policy["analysis"]["quality"])
    regression = enrich_with_architecture(raw_changes, architecture, context)

    run_policy = dict(policy)
    run_policy["_no_network"] = args.no_network
    plan = build_plan(root, context, regression, run_policy)
    print("Selected checks:")
    _print_plan(plan)

    collector = EvidenceCollector(root, profile)
    syntax = check_python_syntax(root)
    if syntax["files_checked"] or syntax["errors"]:
        syntax_caveats = ["Checks syntax only; does not verify imports, types, or runtime behavior."]
        if syntax.get("truncated"):
            syntax_caveats.append("File cap reached; syntax coverage is partial.")
        if syntax.get("skipped_large"):
            syntax_caveats.append(f"{syntax['skipped_large']} oversized file(s) were skipped.")
        collector.add_analysis(
            name="Python syntax",
            category="syntax",
            status=syntax["status"],
            summary=syntax["summary"],
            duration_seconds=syntax["duration_seconds"],
            note=(
                "In-process compile() check; no bytecode written."
                if not syntax["errors"]
                else "; ".join(f"{item['path']}:{item['line']} {item['message']}" for item in syntax["errors"][:5])
            ),
            caveats=syntax_caveats,
        )
    if static_analysis.get("executed"):
        static_summary = static_analysis.get("summary", {})
        collector.add_analysis(
            name="Static indicator scan",
            category="security",
            status="COMPLETED",
            summary=(
                f"{static_summary.get('total', 0)} indicator(s) at {static_analysis.get('depth')} depth "
                f"({len(static_analysis.get('rules_evaluated', []))} rules evaluated)."
            ),
            caveats=static_analysis.get("limitations", []),
        )
    else:
        collector.add_analysis(
            name="Static indicator scan",
            category="security",
            status="SKIPPED",
            summary="Static indicator scan disabled.",
            skip_reason="disabled by --no-static",
        )
    collector.add_analysis(
        name="Architecture intelligence",
        category="architecture",
        status="PARTIAL" if architecture.get("skipped_analyses") or architecture.get("parse_warnings") else "COMPLETED",
        summary=(
            f"{architecture['summary'].get('modules', 0)} modules, {architecture['summary'].get('edges', 0)} edges, "
            f"{architecture['summary'].get('cycles', 0)} cycle group(s), "
            f"{architecture['summary'].get('entrypoints', 0)} entrypoint candidate(s)."
        ),
        caveats=architecture.get("limitations", []),
    )
    collector.add_analysis(
        name="Testing intelligence",
        category="testing",
        status="PARTIAL" if testing.get("skipped_analyses") else "COMPLETED",
        summary=(
            f"{testing['summary'].get('test_files', 0)} test file(s), "
            f"{testing['summary'].get('tests_detected', 0)} test case(s), "
            f"{testing['summary'].get('untested_critical_modules', 0)} untested critical-keyword module(s)."
        ),
        duration_seconds=float(testing.get("duration_seconds", 0.0) or 0.0),
        caveats=testing.get("limitations", []),
    )
    if quality.get("executed"):
        collector.add_analysis(
            name="Quality intelligence",
            category="quality",
            status="COMPLETED",
            summary=(
                f"{quality['summary'].get('files_analyzed', 0)} file(s), "
                f"{quality['summary'].get('findings', 0)} quality indicator(s) at {quality.get('depth')} depth."
            ),
            duration_seconds=float(quality.get("duration_seconds", 0.0) or 0.0),
            caveats=quality.get("limitations", []),
        )
    else:
        collector.add_analysis(
            name="Quality intelligence",
            category="quality",
            status="SKIPPED",
            summary="Quality analysis disabled for this profile.",
            skip_reason="disabled for selected profile",
        )
    if regression.get("available"):
        collector.add_analysis(
            name="Regression and change impact",
            category="regression",
            status="COMPLETED",
            summary=(
                f"{regression['summary'].get('total', 0)} changed file(s); "
                f"heuristic risk={regression.get('risk_level', 'unknown')}; "
                f"{len(regression.get('affected_tests', []))} affected test candidate(s)."
            ),
            caveats=regression.get("limitations", []),
        )
    else:
        collector.add_analysis(
            name="Regression and change impact",
            category="regression",
            status="UNAVAILABLE",
            summary="Change impact analysis unavailable.",
            skip_reason=str(regression.get("reason", "Git unavailable")),
            caveats=regression.get("limitations", []),
        )

    print("\nSafety note: repository test/build scripts are executable project code.")
    print("Run only in a repository you trust. No dependencies will be installed.\n")
    _run_plan(collector, plan, args.timeout)

    for record in collector.records:
        if record.kind == "command" and record.status in {"PASS", "FAIL", "TIMEOUT", "ERROR"}:
            print(f"[{record.status}] {record.name} ({record.duration_seconds}s)")
            if record.output:
                print(record.output)
            if record.note:
                print(f"Note: {record.note}")
        elif record.kind == "analysis" and record.category == "syntax":
            print(f"[{record.status}] {record.name}: {record.summary}")

    security = build_security_review(
        root,
        context,
        static_analysis,
        records=[asdict(record) for record in collector.records],
    )
    unverified = _collect_unverified(
        context,
        static_analysis,
        architecture,
        testing,
        quality,
        security,
        regression,
        collector,
        plan,
        args.no_static,
    )
    residual_risks = _build_residual_risks(
        context, static_analysis, testing, security, regression, collector, unverified
    )
    recommendations = _build_recommendations(
        context,
        static_analysis,
        testing,
        quality,
        security,
        regression,
        collector,
        rules_report,
    )

    evidence_summary = collector.summary()
    failed_records = [
        record
        for record in collector.records
        if record.status in {"FAIL", "TIMEOUT", "ERROR"}
    ]
    code_present = bool(
        context.source_files or context.test_files or context.languages or context.unsupported_stacks
    )
    if evidence_summary.executed_verification == 0:
        if code_present:
            outcome_status = "not_verified"
            exit_code = 2
            outcome_summary = (
                "No build, test, lint, or syntax verification check was executed for this codebase. "
                "The project must be treated as unverified; review the unavailable/skipped checks below."
            )
        else:
            outcome_status = "nothing_to_verify"
            exit_code = 0
            outcome_summary = (
                "No source code or supported project manifest was detected, so no verification checks applied."
            )
    elif failed_records:
        outcome_status = "checks_failed"
        exit_code = 1
        outcome_summary = (
            f"{len(failed_records)} executed check(s) failed, timed out, or errored. "
            "Treat the result as not verified until the failures are investigated."
        )
    else:
        has_gaps = bool(unverified) or bool(evidence_summary.unavailable or evidence_summary.skipped)
        outcome_status = "passed_with_gaps" if has_gaps else "passed"
        exit_code = 0
        outcome_summary = (
            f"{evidence_summary.executed_verification} verification check(s) executed and passed."
            + (
                " Unverified areas and unavailable/skipped checks are listed explicitly; passing checks do not cover them."
                if has_gaps
                else " This does not certify the project as secure or defect-free."
            )
        )

    network_policy = (
        "disabled by --no-network"
        if args.no_network
        else {
            "never": "no network access (profile policy)",
            "on-change": "network permitted only for dependency audit when dependency files changed",
            "allowed": "network permitted for enabled dependency/security checks",
        }.get(policy["checks"].get("network", ""), "unknown")
    )
    git_info = ""
    if regression.get("available"):
        git_info = (
            f"mode={regression.get('mode')}; base={regression.get('base') or 'HEAD'}; "
            f"HEAD={regression.get('head_revision') or 'n/a'}"
        )
    else:
        git_info = f"unavailable: {regression.get('reason')}"

    command_records = collector.command_records()
    legacy_checks: list[dict[str, Any]] = []
    for record in command_records:
        legacy_checks.append(
            {
                "id": record.id,
                "name": record.name,
                "category": record.category,
                "command": record.command or [],
                "status": record.status,
                "duration_seconds": record.duration_seconds,
                "return_code": record.return_code,
                "output": record.output,
                "note": record.note,
                "tool_version": record.tool_version,
                "skip_reason": record.skip_reason,
                "redacted": record.redacted,
                "output_truncated": record.output_truncated,
            }
        )

    evidence_dict = collector.to_dict()
    evidence_dict["environment"] = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "root": str(root),
        "generated_at": generated_at,
        "network_policy": network_policy,
        "git": git_info,
        "tool_availability": plan.tool_availability,
    }

    global_limitations = [
        "Forge is a local inspection and command-orchestration helper, not a complete security scanner or proof of correctness.",
        "Static findings are pattern-based review indicators that may include false positives and miss vulnerabilities.",
        "Architecture, testing, quality, and regression analyses are static heuristics bounded by file caps and heuristics; runtime behavior and framework magic are not resolved.",
        "Passing selected checks does not prove the absence of defects or vulnerabilities.",
        "No dependencies were installed, no deployments were performed, and no source files were modified by Forge.",
    ]

    report: dict[str, Any] = {
        "tool": "Forge Audit Helper",
        "version": VERSION,
        "generated_at": generated_at,
        "root": str(root),
        "outcome": {
            "status": outcome_status,
            "exit_code": exit_code,
            "summary": outcome_summary,
        },
        "profile": profile,
        "profile_requested": resolution["requested"],
        "profile_auto": resolution["auto"],
        "profile_reasons": resolution["reasons"],
        "profile_policy": policy,
        "rules_engine": rules_report,
        "static_scan": static_analysis,
        "static_findings": static_analysis.get("findings", []),
        "architecture": architecture,
        "testing": testing,
        "quality": quality,
        "security": security,
        "regression": regression,
        "checks": legacy_checks,
        "evidence": evidence_dict,
        "notes": plan.notes,
        "unverified_areas": unverified,
        "residual_risks": residual_risks,
        "recommendations": recommendations,
        "limitations": global_limitations,
    }

    print()
    print(
        f"Summary: {evidence_summary.executed_verification} verification check(s) executed; "
        f"passed={evidence_summary.passed}, failed={evidence_summary.failed}, "
        f"timeouts={evidence_summary.timeouts}, errors={evidence_summary.errors}, "
        f"unavailable={evidence_summary.unavailable}, skipped={evidence_summary.skipped}."
    )
    print(f"Outcome: {outcome_status} (exit code {exit_code}). {outcome_summary}")
    if unverified:
        print(f"Unverified areas recorded: {len(unverified)} (see report).")
    print("Forge does not certify the project as secure.")

    try:
        if args.json_path:
            destination = safe_write_text(
                args.json_path, json.dumps(report, indent=2, ensure_ascii=False) + "\n"
            )
            print(f"JSON report written: {destination}")
        if args.report_path:
            markdown = build_audit_markdown(report)
            destination = safe_write_text(args.report_path, markdown)
            print(f"Markdown report written: {destination}")
    except OSError as exc:
        print(f"Error writing report: {exc}", file=sys.stderr)
        return 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
