#!/usr/bin/env python3
"""Adaptive engineering profiles for Forge.

Profiles control which verification commands are selected and how deep the
built-in heuristic analyses go. They never claim that skipped work was done.
"""

from __future__ import annotations

from typing import Any

PROFILE_ORDER = ("quick", "standard", "full", "critical")
DEFAULT_PROFILE = "auto"

# Quality analysis thresholds per depth. ``off`` means quality analysis is not run.
QUALITY_THRESHOLDS: dict[str, dict[str, Any]] = {
    "basic": {
        "function_lines": 80,
        "complexity": 15,
        "max_params": 7,
        "class_lines": 500,
        "class_methods": 20,
        "file_lines": 800,
        "duplication": False,
        "dup_block_lines": 6,
    },
    "full": {
        "function_lines": 60,
        "complexity": 12,
        "max_params": 6,
        "class_lines": 400,
        "class_methods": 15,
        "file_lines": 600,
        "duplication": True,
        "dup_block_lines": 6,
    },
    "strict": {
        "function_lines": 45,
        "complexity": 10,
        "max_params": 5,
        "class_lines": 300,
        "class_methods": 12,
        "file_lines": 500,
        "duplication": True,
        "dup_block_lines": 5,
    },
}

PROFILE_POLICIES: dict[str, dict[str, Any]] = {
    "quick": {
        "label": "Quick",
        "description": (
            "Fast baseline for small, low-risk changes: syntax, available core lint, "
            "detected tests, high-signal static indicators, light architecture and "
            "regression summary. No typecheck, security scanners, dependency audit, "
            "quality analysis or network access."
        ),
        "checks": {
            "syntax": True,
            "lint": "available",
            "typecheck": "off",
            "tests": "detected",
            "security_scanners": "off",
            "dependency_audit": "off",
            "network": "never",
        },
        "analysis": {
            "static": "quick",
            "architecture": "light",
            "testing": "summary",
            "quality": "off",
            "security": "basic",
            "regression": "summary",
        },
        "include_history": False,
        "probe_unavailable": False,
    },
    "standard": {
        "label": "Standard",
        "description": (
            "Default for ordinary repositories and non-trivial changes: full static "
            "indicators, full architecture/test/quality/security/regression analysis, "
            "configured typecheck, dependency audit only when dependency files changed "
            "(network permitted unless disabled), no extra external security scanners."
        ),
        "checks": {
            "syntax": True,
            "lint": "available",
            "typecheck": "configured",
            "tests": "detected",
            "security_scanners": "off",
            "dependency_audit": "changed",
            "network": "on-change",
        },
        "analysis": {
            "static": "full",
            "architecture": "full",
            "testing": "standard",
            "quality": "basic",
            "security": "standard",
            "regression": "full",
        },
        "include_history": True,
        "probe_unavailable": False,
    },
    "full": {
        "label": "Full",
        "description": (
            "For high-risk or large work: everything in standard plus all available "
            "typecheckers and external security/dependency scanners, network-backed "
            "dependency audits (unless --no-network), full quality analysis including "
            "duplication, and explicit UNAVAILABLE evidence for missing expected tools."
        ),
        "checks": {
            "syntax": True,
            "lint": "available",
            "typecheck": "available",
            "tests": "detected",
            "security_scanners": "available",
            "dependency_audit": "always",
            "network": "allowed",
        },
        "analysis": {
            "static": "full",
            "architecture": "full",
            "testing": "full",
            "quality": "full",
            "security": "full",
            "regression": "full",
        },
        "include_history": True,
        "probe_unavailable": True,
    },
    "critical": {
        "label": "Critical",
        "description": (
            "For security-critical, production, payment or broad infrastructure work: "
            "everything in full, stricter quality thresholds, secret-history scanning "
            "when a supported tool is installed, and mandatory dependency audit when "
            "the stack is supported. Missing expected tools are reported explicitly."
        ),
        "checks": {
            "syntax": True,
            "lint": "available",
            "typecheck": "available",
            "tests": "detected",
            "security_scanners": "extended",
            "dependency_audit": "always",
            "network": "allowed",
        },
        "analysis": {
            "static": "full",
            "architecture": "full",
            "testing": "full",
            "quality": "strict",
            "security": "deep",
            "regression": "full",
        },
        "include_history": True,
        "probe_unavailable": True,
    },
}


def get_policy(profile: str) -> dict[str, Any]:
    """Return a deep-enough copy of a profile policy dictionary."""
    if profile not in PROFILE_POLICIES:
        raise ValueError(f"Unknown profile: {profile}")
    policy = PROFILE_POLICIES[profile]
    return {
        "name": profile,
        "label": policy["label"],
        "description": policy["description"],
        "checks": dict(policy["checks"]),
        "analysis": dict(policy["analysis"]),
        "include_history": policy["include_history"],
        "probe_unavailable": policy["probe_unavailable"],
        "quality_thresholds": (
            dict(QUALITY_THRESHOLDS[policy["analysis"]["quality"]])
            if policy["analysis"]["quality"] in QUALITY_THRESHOLDS
            else None
        ),
    }


def _context_value(context: Any, key: str, default: Any = None) -> Any:
    if isinstance(context, dict):
        return context.get(key, default)
    return getattr(context, key, default)


def recommend_profile(
    context: Any,
    change_scope: dict[str, Any] | None = None,
) -> tuple[str, list[str]]:
    """Recommend a profile from project context and optional change-scope data.

    The recommendation is deliberately simple and explainable; every escalation
    carries a human-readable reason.
    """
    reasons: list[str] = []
    level = 0  # 0=quick, 1=standard, 2=full, 3=critical

    risk = str(_context_value(context, "risk_level", "medium")).lower()
    size = str(_context_value(context, "size_class", "small")).lower()
    languages = list(_context_value(context, "languages", []) or [])
    infra = list(_context_value(context, "infrastructure", []) or [])
    risk_reasons = list(_context_value(context, "risk_reasons", []) or [])

    if risk == "critical":
        level = max(level, 3)
        reasons.append("project risk level is critical")
    elif risk == "high":
        level = max(level, 2)
        reasons.append(
            "project risk level is high"
            + (f" ({', '.join(risk_reasons[:3])})" if risk_reasons else "")
        )

    if size == "large":
        level = max(level, 2)
        reasons.append("project is large by source file/line count")
    elif size == "medium":
        level = max(level, 1)
        reasons.append("project is medium-sized")

    if len(languages) > 1:
        level = max(level, 2)
        reasons.append("polyglot repository with multiple language stacks")

    deployment_infra = [item for item in infra if item in {"Docker", "Kubernetes/Helm", "Terraform"}]
    if deployment_infra:
        level = max(level, 2)
        reasons.append(f"deployment infrastructure detected: {', '.join(deployment_infra)}")
    elif "GitHub Actions" in infra:
        level = max(level, 1)
        reasons.append("CI workflow configuration present")

    if change_scope and change_scope.get("available"):
        change_risk = str(change_scope.get("risk_level", "low")).lower()
        changed = int(change_scope.get("summary", {}).get("total", 0) or 0)
        if change_risk == "critical":
            level = max(level, 3)
            reasons.append("changed files trigger critical regression risk")
        elif change_risk == "high":
            level = max(level, 2)
            reasons.append("changed files trigger high regression risk")
        elif change_risk == "medium":
            level = max(level, 1)
            reasons.append("changed files trigger medium regression risk")
        if changed >= 20:
            level = max(level, 2)
            reasons.append(f"broad change set ({changed} changed files)")
        elif changed >= 5:
            level = max(level, 1)
            reasons.append(f"multi-file change set ({changed} changed files)")

    if level == 0:
        if risk in {"low", "medium"} and size == "small":
            reasons.append("small project with low/medium detected risk and no sensitive changes")
        else:
            level = 1
            reasons.append("default standard depth for unclassified project")

    profile = PROFILE_ORDER[level]
    return profile, reasons


def resolve_profile(
    requested: str,
    context: Any,
    change_scope: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve ``auto`` or an explicit profile name and explain the choice."""
    if requested == "auto":
        profile, reasons = recommend_profile(context, change_scope)
        return {
            "requested": requested,
            "profile": profile,
            "auto": True,
            "reasons": reasons,
        }
    if requested not in PROFILE_POLICIES:
        raise ValueError(f"Unknown profile: {requested}")
    return {
        "requested": requested,
        "profile": requested,
        "auto": False,
        "reasons": [f"explicitly requested profile: {requested}"],
    }


def policy_as_dict(profile: str) -> dict[str, Any]:
    """Return a JSON-safe copy of the profile policy."""
    return get_policy(profile)
