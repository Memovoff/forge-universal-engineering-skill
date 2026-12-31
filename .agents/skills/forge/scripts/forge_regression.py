#!/usr/bin/env python3
"""Regression control for Forge.

Read-only Git inspection maps changed files to categories, architecture
dependents, affected tests, integration impacts, and a heuristic regression
risk level. No Git state is modified.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import CODE_SUFFIXES, VERSION, is_test_path  # noqa: E402

MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-lock.txt",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
    "pipfile",
    "setup.py",
    "setup.cfg",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    "cargo.toml",
    "cargo.lock",
    "go.mod",
    "go.sum",
    "packages.lock.json",
    "composer.json",
    "gemfile",
    "gemfile.lock",
}
LOCKFILE_NAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
    "requirements-lock.txt",
    "gradle.lockfile",
    "cargo.lock",
    "go.sum",
    "packages.lock.json",
    "composer.lock",
    "gemfile.lock",
}
CONFIG_SUFFIXES = {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".properties", ".env"}
DOC_SUFFIXES = {".md", ".rst", ".adoc", ".txt"}
INFRA_NAMES = {"dockerfile", "containerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml"}
SENSITIVE_RE = re.compile(
    r"(auth|login|logout|session|permission|rbac|security|secret|crypto|token|password|"
    r"oauth|jwt|webhook|payment|billing|admin|upload|migration|migrations|middleware|"
    r"acl|tenant|credential|signing|encrypt|decrypt)",
    re.I,
)
API_DIRS = {"api", "routes", "route", "handlers", "controllers", "endpoints", "middleware"}


def _git(cwd: Path, args: list[str], timeout: int = 20) -> tuple[bool, str, str]:
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "LC_ALL": "C",
    }
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=env,
        )
        return completed.returncode == 0, completed.stdout, completed.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return False, "", str(exc)


def _repo_context(root: Path) -> tuple[Path | None, str, str]:
    ok, out, _ = _git(root, ["rev-parse", "--show-toplevel"])
    if not ok or not out.strip():
        return None, "", "not a Git repository or git is unavailable"
    try:
        toplevel = Path(out.strip()).resolve()
        relative = root.resolve().relative_to(toplevel).as_posix()
    except (OSError, ValueError):
        return None, "", "project root is not inside the detected Git work tree"
    prefix = "" if relative == "." else relative.rstrip("/") + "/"
    return toplevel, prefix, ""


def _map_path(raw: str, prefix: str) -> str | None:
    normalized = raw.replace("\\", "/")
    if not prefix:
        return normalized
    if normalized.startswith(prefix):
        return normalized[len(prefix) :]
    return None


def _parse_status(repo: Path, prefix: str) -> tuple[dict[str, str], str]:
    ok, out, err = _git(repo, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    if not ok:
        return {}, f"git status failed: {err.strip()[:200]}"
    entries: dict[str, str] = {}
    tokens = out.split("\0")
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if len(token) < 4:
            continue
        xy = token[:2]
        raw_path = token[3:]
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            index += 1  # skip original path token
        path = _map_path(raw_path, prefix)
        if path is None:
            continue
        if xy == "??":
            status = "untracked"
        elif "D" in xy:
            status = "deleted"
        elif "A" in xy:
            status = "added"
        elif "R" in xy:
            status = "renamed"
        elif "C" in xy:
            status = "copied"
        elif "U" in xy:
            status = "conflicted"
        else:
            status = "modified"
        entries[path] = status
    return entries, ""


def _parse_diff(repo: Path, prefix: str, base: str) -> tuple[dict[str, str], str]:
    ok, out, err = _git(repo, ["diff", "--name-status", "-z", "--no-renames", base, "--"])
    if not ok:
        return {}, f"git diff against '{base}' failed: {err.strip()[:200]}"
    entries: dict[str, str] = {}
    tokens = out.split("\0")
    index = 0
    status_map = {"A": "added", "M": "modified", "D": "deleted", "T": "modified", "U": "conflicted"}
    while index + 1 < len(tokens):
        status_code = tokens[index].strip()
        raw_path = tokens[index + 1]
        index += 2
        if not status_code:
            continue
        path = _map_path(raw_path, prefix)
        if path is None:
            continue
        entries[path] = status_map.get(status_code[:1], "modified")
    return entries, ""


def _numstat(repo: Path, prefix: str, ref: str) -> tuple[int, int, bool, str]:
    ok, out, err = _git(repo, ["diff", "--numstat", "-z", "--no-renames", ref, "--"])
    if not ok:
        return 0, 0, False, err.strip()[:200]
    insertions = 0
    deletions = 0
    binary = False
    for token in out.split("\0"):
        if not token:
            continue
        parts = token.split("\t")
        if len(parts) < 3:
            continue
        path = _map_path(parts[2], prefix)
        if path is None:
            continue
        if parts[0] == "-" or parts[1] == "-":
            binary = True
            continue
        try:
            insertions += int(parts[0])
            deletions += int(parts[1])
        except ValueError:
            continue
    return insertions, deletions, binary, ""


def _classify(rel: str) -> list[str]:
    lower = rel.lower()
    name = lower.split("/")[-1]
    parts = set(lower.split("/")[:-1])
    categories: set[str] = set()
    suffix = Path(rel).suffix.lower()
    if is_test_path(rel):
        categories.add("tests")
    if suffix in DOC_SUFFIXES or name.startswith(("readme", "changelog", "license", "contributing")) or "docs" in parts:
        categories.add("docs")
    if name in MANIFEST_NAMES or name.startswith("requirements") and suffix == ".txt" or suffix == ".lock":
        categories.add("dependencies")
    if suffix in CONFIG_SUFFIXES or name.startswith(".env") or name in {"dockerfile", "containerfile"}:
        categories.add("config")
    is_infra = (
        name in INFRA_NAMES
        or name.startswith(("dockerfile.", "containerfile."))
        or ".github/workflows" in lower
        or suffix in {".tf", ".tfvars"}
        or bool(parts & {"k8s", "kubernetes", "helm", "deploy", "deployment", "infra", "terraform"})
    )
    if is_infra:
        categories.add("infra")
    if suffix in CODE_SUFFIXES and "tests" not in categories:
        categories.add("source")
    sensitive = False
    if "tests" not in categories:
        if SENSITIVE_RE.search(lower):
            sensitive = True
        if parts & API_DIRS or bool(parts & {"migrations", "migration", "alembic", "prisma"}):
            sensitive = True
        if "dependencies" in categories and "config" in categories and name in {"package.json", "pyproject.toml"}:
            sensitive = sensitive  # manifests tracked separately as dependencies
        if suffix in {".tf", ".tfvars"} or ".github/workflows" in lower or name.startswith(".env"):
            sensitive = True
    if sensitive:
        categories.add("security-sensitive")
    if not categories:
        categories.add("other")
    return sorted(categories)


def _preliminary_risk(changed_files: list[dict[str, Any]]) -> tuple[str, list[str], dict[str, Any]]:
    total = len(changed_files)
    category_count: dict[str, int] = {}
    for item in changed_files:
        for category in item["categories"]:
            category_count[category] = category_count.get(category, 0) + 1
    docs_only = bool(changed_files) and set(category_count) == {"docs"} and all(
        set(item["categories"]) <= {"docs"} for item in changed_files
    )
    tests_only = bool(changed_files) and all(
        set(item["categories"]) <= {"tests", "docs"} and "tests" in item["categories"]
        for item in changed_files
    )
    has_sensitive = "security-sensitive" in category_count
    has_dependencies = "dependencies" in category_count
    has_infra = "infra" in category_count
    has_migration = any("migration" in item["path"].lower() or "alembic" in item["path"].lower() for item in changed_files)
    has_lockfile = any(
        item["path"].lower().split("/")[-1] in LOCKFILE_NAMES or item["path"].lower().endswith(".lock")
        for item in changed_files
    )
    has_config = "config" in category_count
    has_source = "source" in category_count

    risk = "low"
    reasons: list[str] = []
    if not changed_files:
        risk = "low"
        reasons.append("no changed files detected relative to the selected baseline")
    elif docs_only:
        risk = "low"
        reasons.append("documentation-only change")
    elif tests_only:
        risk = "low"
        reasons.append("test-only change; production behavior is not directly modified")
    elif has_sensitive:
        risk = "high"
        sensitive_paths = [item["path"] for item in changed_files if "security-sensitive" in item["categories"]]
        reasons.append("security-sensitive path changed: " + ", ".join(sensitive_paths[:3]))
        if total > 20 or (has_dependencies and has_source) or (has_migration and has_source):
            risk = "critical"
            reasons.append("broad or cross-cutting security-sensitive change across dependencies/source/migrations")
    elif has_dependencies:
        if has_lockfile:
            risk = "high"
            reasons.append("dependency lockfile changed (supply-chain impact)")
        else:
            risk = "medium"
            reasons.append("dependency manifest changed")
    elif has_infra:
        risk = "high"
        reasons.append("deployment/CI infrastructure file changed")
    elif has_source:
        if total > 20:
            risk = "high"
            reasons.append(f"large source change set ({total} files)")
        else:
            risk = "medium"
            reasons.append("source code changed")
    elif has_config:
        risk = "medium"
        reasons.append("configuration file changed")
    else:
        risk = "medium"
        reasons.append("non-documentation files changed")

    summary = {
        "total": total,
        "by_status": _count_by(changed_files, "status"),
        "by_category": dict(sorted(category_count.items())),
        "docs_only": docs_only,
        "tests_only": tests_only,
        "has_security_sensitive": has_sensitive,
        "has_dependencies": has_dependencies,
        "has_lockfile_change": has_lockfile,
        "has_infra": has_infra,
        "has_migration": has_migration,
        "has_config": has_config,
    }
    return risk, reasons, summary


def _count_by(items: list[dict[str, Any]], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        value = item.get(key)
        if isinstance(value, str):
            counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def attach_churn(root: Path, report: dict[str, Any], max_commits: int = 200) -> None:
    """Attach bounded recent commit churn data to a change report (read-only)."""
    if not report.get("available"):
        return
    toplevel, prefix, _ = _repo_context(root)
    if toplevel is None:
        report["churn"] = {"available": False, "reason": "git repository unavailable"}
        return
    ok, out, _ = _git(toplevel, ["log", f"-n{max_commits}", "--name-only", "--pretty=format:"])
    if not ok or not out.strip():
        report["churn"] = {
            "available": False,
            "reason": "no commit history available for churn analysis",
            "commits_window": 0,
        }
        return
    counts: dict[str, int] = {}
    for line in out.splitlines():
        raw = line.strip()
        if not raw:
            continue
        path = _map_path(raw, prefix)
        if path is None:
            continue
        counts[path] = counts.get(path, 0) + 1
    top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    report["churn"] = {
        "available": True,
        "commits_window": max_commits,
        "top_changed_paths": [{"path": path, "commits": count} for path, count in top],
        "note": "Churn counts are based on recent commit history for the selected path; high churn is a review signal, not a defect.",
    }


def inspect_changes(
    root: Path,
    base: str | None = None,
    *,
    include_history: bool = False,
    max_files: int = 2000,
) -> dict[str, Any]:
    """Inspect working-tree or base-relative changes without modifying Git state."""
    root = root.resolve()
    toplevel, prefix, reason = _repo_context(root)
    limitations = [
        "Change classification and regression risk are heuristics based on file paths and the static dependency graph.",
        "Insertion/deletion counts cover tracked text diffs only; untracked file contents are not counted.",
    ]
    if toplevel is None:
        return {
            "engine": "Forge Regression Control",
            "version": VERSION,
            "available": False,
            "reason": reason,
            "base": base,
            "changed_files": [],
            "summary": {
                "total": 0,
                "by_status": {},
                "by_category": {},
                "docs_only": False,
                "tests_only": False,
                "insertions": 0,
                "deletions": 0,
                "binary_files": False,
            },
            "risk_level": "unknown",
            "risk_reasons": ["no Git change information available"],
            "changed_modules": [],
            "direct_dependents": [],
            "transitive_dependents": [],
            "affected_tests": [],
            "integration_impacts": [],
            "recommended_verification": [],
            "churn": {"available": False, "reason": "git repository unavailable"},
            "limitations": limitations + [reason],
        }

    ok_head, head_out, _ = _git(toplevel, ["rev-parse", "--short", "HEAD"])
    head_revision = head_out.strip() if ok_head else ""
    notes: list[str] = []
    if base:
        entries, error = _parse_diff(toplevel, prefix, base)
        if error:
            return {
                "engine": "Forge Regression Control",
                "version": VERSION,
                "available": False,
                "reason": error,
                "base": base,
                "changed_files": [],
                "summary": {"total": 0, "by_status": {}, "by_category": {}, "docs_only": False, "tests_only": False},
                "risk_level": "unknown",
                "risk_reasons": [error],
                "changed_modules": [],
                "direct_dependents": [],
                "transitive_dependents": [],
                "affected_tests": [],
                "integration_impacts": [],
                "recommended_verification": [],
                "churn": {"available": False, "reason": "diff unavailable"},
                "limitations": limitations + [error],
            }
        status_entries, _ = _parse_status(toplevel, prefix)
        for path, status in status_entries.items():
            if status == "untracked" and path not in entries:
                entries[path] = "untracked"
        compare_ref = base
        mode = f"changes relative to base '{base}' plus untracked files"
    else:
        entries, error = _parse_status(toplevel, prefix)
        compare_ref = "HEAD" if ok_head else ""
        mode = "working tree changes relative to HEAD" if ok_head else "unborn repository: staged and untracked files"
        if error:
            notes.append(error)

    changed_files: list[dict[str, Any]] = []
    for path in sorted(entries)[:max_files]:
        status = entries[path]
        resolved = root / path
        exists = resolved.is_file() and status != "deleted"
        categories = _classify(path)
        changed_files.append(
            {
                "path": path,
                "status": status,
                "categories": categories,
                "sensitive": "security-sensitive" in categories,
                "exists": exists,
            }
        )
    if len(entries) > max_files:
        notes.append(f"Changed file list truncated at {max_files} entries.")

    insertions = deletions = 0
    binary = False
    if compare_ref:
        ins, dels, binary, numstat_error = _numstat(toplevel, prefix, compare_ref)
        insertions, deletions = ins, dels
        if numstat_error:
            notes.append(numstat_error)

    risk, reasons, summary = _preliminary_risk(changed_files)
    summary["insertions"] = insertions
    summary["deletions"] = deletions
    summary["binary_files"] = binary
    no_changes_note = ""
    if not changed_files:
        no_changes_note = (
            "No working-tree changes detected. Use --base <rev> to compare a branch or PR range."
            if not base
            else f"No changes detected relative to {base}."
        )

    report: dict[str, Any] = {
        "engine": "Forge Regression Control",
        "version": VERSION,
        "available": True,
        "mode": mode,
        "base": base,
        "head_revision": head_revision,
        "changed_files": changed_files,
        "summary": summary,
        "risk_level": risk,
        "risk_reasons": reasons,
        "changed_modules": [],
        "direct_dependents": [],
        "transitive_dependents": [],
        "affected_tests": [],
        "integration_impacts": [],
        "recommended_verification": [],
        "churn": {"available": False, "reason": "history analysis not requested"},
        "notes": notes,
        "limitations": limitations,
    }
    if no_changes_note:
        report["notes"].append(no_changes_note)
    if include_history:
        attach_churn(root, report)
    return report


def enrich_with_architecture(
    changes: dict[str, Any],
    architecture: dict[str, Any] | None,
    context: Any,
    *,
    include_tests_only_if_changed: bool = True,
) -> dict[str, Any]:
    """Add dependency-graph, affected-test, and verification guidance to changes."""
    report = dict(changes)
    report.setdefault("changed_modules", [])
    report.setdefault("direct_dependents", [])
    report.setdefault("transitive_dependents", [])
    report.setdefault("affected_tests", [])
    report.setdefault("integration_impacts", [])
    report.setdefault("recommended_verification", [])
    if not report.get("available"):
        return report

    changed_files = report.get("changed_files", [])
    changed_paths = [item["path"] for item in changed_files]
    changed_set = set(changed_paths)
    reasons = list(report.get("risk_reasons", []))
    risk = str(report.get("risk_level", "low"))

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    if architecture:
        for node in architecture.get("graph", {}).get("nodes", []):
            nodes[node["id"]] = node
        edges = architecture.get("graph", {}).get("edges", [])
    reverse: dict[str, set[str]] = {}
    forward: dict[str, set[str]] = {}
    for edge in edges:
        forward.setdefault(edge["source"], set()).add(edge["target"])
        reverse.setdefault(edge["target"], set()).add(edge["source"])

    changed_modules = sorted(path for path in changed_paths if path in nodes and not nodes[path].get("test"))
    report["changed_modules"] = changed_modules
    direct = sorted(
        source
        for target in changed_modules
        for source in reverse.get(target, set())
        if source in nodes and not nodes[source].get("test")
    )
    report["direct_dependents"] = direct
    transitive: set[str] = set()
    frontier = set(direct)
    for _ in range(2):
        next_frontier: set[str] = set()
        for node in frontier:
            for source in reverse.get(node, set()):
                if (
                    source in nodes
                    and not nodes[source].get("test")
                    and source not in direct
                    and source not in transitive
                    and source not in changed_modules
                ):
                    transitive.add(source)
                    next_frontier.add(source)
        frontier = next_frontier
    report["transitive_dependents"] = sorted(transitive)

    # Affected tests: changed tests, tests importing changed/dependent modules, name match.
    affected: dict[str, set[str]] = {}
    test_nodes = {node_id for node_id, node in nodes.items() if node.get("test")}
    for test_file in sorted(test_nodes):
        targets = forward.get(test_file, set())
        covered = sorted(targets & (set(changed_modules) | set(direct) | transitive))
        if covered:
            affected[test_file] = set(covered)
    for path in changed_paths:
        if is_test_path(path):
            affected.setdefault(path, set())
    module_stems = {
        Path(path).stem.lower()
        for path in changed_modules
        if len(Path(path).stem) >= 3
    }
    for test_file in sorted(test_nodes):
        test_name = Path(test_file).stem.lower()
        for stem in module_stems:
            if stem in test_name or test_name.replace("test_", "").replace("_test", "") == stem:
                affected.setdefault(test_file, set()).add(stem)
    report["affected_tests"] = [
        {"path": test_file, "covers": sorted(covered)}
        for test_file, covered in sorted(affected.items())
    ][:50]

    # Integration impacts derived from categories and graph position.
    impacts: list[dict[str, Any]] = []

    def add_impact(kind: str, paths: list[str], why: str) -> None:
        if paths:
            impacts.append({"type": kind, "paths": paths[:10], "why": why})

    def paths_with_category(category: str) -> list[str]:
        return [item["path"] for item in changed_files if category in item["categories"]]

    add_impact(
        "infrastructure",
        paths_with_category("infra"),
        "Deployment, CI, container, or IaC changes can alter runtime behavior, permissions, or exposure.",
    )
    add_impact(
        "dependencies",
        paths_with_category("dependencies"),
        "Dependency manifest or lockfile changes affect build reproducibility and supply chain.",
    )
    add_impact(
        "configuration",
        paths_with_category("config"),
        "Configuration changes can alter runtime behavior across environments.",
    )
    migration_paths = [
        item["path"]
        for item in changed_files
        if "migration" in item["path"].lower() or "alembic" in item["path"].lower()
    ]
    add_impact(
        "data-migration",
        migration_paths,
        "Schema/data migration changes require forward/rollback verification and integrity checks on realistic data.",
    )
    entrypoint_paths = sorted(
        node_id for node_id in changed_set if nodes.get(node_id, {}).get("entrypoint")
    )
    add_impact(
        "entrypoints",
        entrypoint_paths,
        "Application entrypoints changed; smoke-test startup and primary flows.",
    )
    api_paths = [
        item["path"]
        for item in changed_files
        if "security-sensitive" in item["categories"]
        and any(part in API_DIRS for part in item["path"].lower().split("/")[:-1])
    ]
    add_impact(
        "interface-and-authorization-surface",
        api_paths,
        "API/route or authorization-related paths changed; verify access control and input validation.",
    )
    shared_paths = [
        node_id
        for node_id in changed_modules
        if len(reverse.get(node_id, set())) >= 3
    ]
    add_impact(
        "shared-modules",
        shared_paths,
        "Changed modules have several internal importers; regressions can propagate widely.",
    )
    add_impact(
        "tests",
        [path for path in changed_paths if is_test_path(path)],
        "Tests changed; ensure assertions still match intended behavior and cover failure paths.",
    )
    report["integration_impacts"] = impacts

    # Escalate regression risk using graph position.
    if changed_modules:
        high_fan_in = [node for node in changed_modules if len(reverse.get(node, set())) >= 5]
        if high_fan_in and risk in {"low", "medium"}:
            risk = "high"
            reasons.append(
                "changed shared module(s) with many importers: " + ", ".join(sorted(high_fan_in)[:3])
            )
        elif direct and risk == "low":
            risk = "medium"
            reasons.append("changed module(s) have internal dependents")
        if len(report["direct_dependents"]) + len(report["transitive_dependents"]) > 20 and risk != "critical":
            risk = "high"
            reasons.append("many dependent modules are potentially affected")
    report["risk_level"] = risk
    report["risk_reasons"] = reasons

    # Recommended verification.
    recommendations: list[dict[str, str]] = []
    if not changed_paths:
        recommendations.append(
            {
                "action": "Provide a base revision (--base) or make changes visible to Git to assess regression scope.",
                "reason": "No changed files were detected in the working tree.",
            }
        )
    else:
        if any("source" in item["categories"] for item in changed_files):
            recommendations.append(
                {
                    "action": "Run the full detected test suite plus focused tests for changed modules.",
                    "reason": "Production source files changed.",
                }
            )
        if report["affected_tests"]:
            recommendations.append(
                {
                    "action": "Prioritize affected tests: "
                    + ", ".join(item["path"] for item in report["affected_tests"][:5]),
                    "reason": "Static import/naming analysis linked these tests to changed modules.",
                }
            )
        if any("dependencies" in item["categories"] for item in changed_files):
            recommendations.append(
                {
                    "action": "Run the ecosystem dependency audit and verify lockfile integrity.",
                    "reason": "Dependency manifest or lockfile changed.",
                }
            )
        if any("infra" in item["categories"] for item in changed_files):
            recommendations.append(
                {
                    "action": "Review and test infrastructure/CI changes in an isolated environment before rollout.",
                    "reason": "Deployment/CI/container configuration changed.",
                }
            )
        if any("security-sensitive" in item["categories"] for item in changed_files):
            recommendations.append(
                {
                    "action": "Perform targeted security review of changed authentication, authorization, data, or interface code.",
                    "reason": "Security-sensitive paths changed.",
                }
            )
        if any("config" in item["categories"] for item in changed_files):
            recommendations.append(
                {
                    "action": "Verify configuration defaults and environment overrides for changed config files.",
                    "reason": "Configuration files changed.",
                }
            )
        if any("tests" in item["categories"] for item in changed_files):
            recommendations.append(
                {
                    "action": "Confirm changed tests assert behavior, including negative paths, rather than only implementation details.",
                    "reason": "Test files changed.",
                }
            )
    report["recommended_verification"] = recommendations
    return report


def analyze_regression(
    root: Path,
    *,
    base: str | None = None,
    architecture: dict[str, Any] | None = None,
    context: Any = None,
    include_history: bool = True,
) -> dict[str, Any]:
    """Convenience helper: inspect changes, attach churn, and enrich with architecture."""
    changes = inspect_changes(root, base=base, include_history=include_history)
    if architecture is None and changes.get("available") and changes.get("changed_files"):
        from forge_architecture import analyze_architecture

        architecture = analyze_architecture(root, depth="light")
    return enrich_with_architecture(changes, architecture, context)


def main() -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Assess change scope and regression risk.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--base", help="Git revision to compare against (default: working tree vs HEAD)")
    parser.add_argument("--no-history", action="store_true", help="Skip churn/history analysis")
    parser.add_argument("--json", type=Path, help="Write regression report as JSON")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    report = analyze_regression(root, base=args.base, include_history=not args.no_history)
    if args.json:
        args.json.resolve().write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    if not report.get("available"):
        print(f"Regression analysis unavailable: {report.get('reason')}")
        return 0
    print(
        f"Forge Regression | base={report.get('base') or 'working-tree'} | "
        f"changed={report['summary'].get('total', 0)} | risk={report.get('risk_level')}"
    )
    for reason in report.get("risk_reasons", []):
        print(f"  Reason: {reason}")
    for item in report.get("changed_files", [])[:30]:
        print(f"  - [{item['status']}] {item['path']} ({', '.join(item['categories'])})")
    for item in report.get("recommended_verification", []):
        print(f"  Action: {item['action']} ({item['reason']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
