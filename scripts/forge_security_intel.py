#!/usr/bin/env python3
"""Security intelligence for Forge.

Combines heuristic risk signals, static indicator findings, and evidence about
available external tools into a structured security review map. It explicitly
separates automated indicators (not confirmed vulnerabilities) from areas that
require manual review and from areas that are not verified.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import VERSION  # noqa: E402
from forge_rules import (  # noqa: E402
    SIGNAL_AUTH,
    SIGNAL_CRYPTO,
    SIGNAL_DB,
    SIGNAL_DEBUG,
    SIGNAL_EXTERNAL,
    SIGNAL_FILEPATH,
    SIGNAL_NETWORK,
    SIGNAL_PAYMENTS,
    SIGNAL_PERSONAL_DATA,
    SIGNAL_SUBPROCESS,
    SIGNAL_TEMPLATE,
    SIGNAL_UPLOAD,
)

_BOUNDARY_DEFS: list[tuple[str, set[str], str]] = [
    (
        "Network edge (HTTP/API/network listener)",
        {SIGNAL_NETWORK},
        "Verify authentication, authorization, input validation, rate limiting, CORS, TLS, and error responses on every exposed route.",
    ),
    (
        "File upload / parser boundary",
        {SIGNAL_UPLOAD},
        "Verify size/type limits, parser hardening, archive extraction paths, and storage isolation.",
    ),
    (
        "Authentication and session boundary",
        {SIGNAL_AUTH},
        "Verify credential handling, session/token lifetime, revocation, and deny-by-default authorization.",
    ),
    (
        "Persistence / database boundary",
        {SIGNAL_DB},
        "Verify parameterized queries, migration safety, tenant scoping, and data integrity constraints.",
    ),
    (
        "OS command execution boundary",
        {SIGNAL_SUBPROCESS},
        "Verify fixed executables, argument arrays without shell interpolation, timeouts, and least privilege.",
    ),
    (
        "Filesystem path boundary",
        {SIGNAL_FILEPATH},
        "Verify canonical path checks, symlink handling, permissions, and temporary file isolation.",
    ),
    (
        "Rendered output boundary",
        {SIGNAL_TEMPLATE},
        "Verify context-appropriate output encoding and that templates are not built from untrusted input.",
    ),
    (
        "Outbound network / external service boundary",
        {SIGNAL_EXTERNAL},
        "Verify destination allowlists, SSRF protection, timeouts, response validation, and credential handling.",
    ),
    (
        "Payment / billing boundary",
        {SIGNAL_PAYMENTS},
        "Verify webhook signature checks, idempotency, amount/currency integrity, and replay protection.",
    ),
    (
        "Personal data handling boundary",
        {SIGNAL_PERSONAL_DATA},
        "Verify data minimization, access controls, retention, logging redaction, and deletion behavior.",
    ),
]


def _has(records: list[dict[str, Any]], static_findings: list[dict[str, Any]], categories: set[str]) -> list[dict[str, Any]]:
    return [item for item in static_findings if item.get("category") in categories]


def _refs(findings: list[dict[str, Any]], limit: int = 6) -> list[str]:
    return [
        f"{item['rule_id']} {item['path']}:{item['line']} ({item['severity']}/{item['confidence']})"
        for item in findings[:limit]
    ]


def build_security_review(
    root: Path,
    context: Any,
    static_analysis: dict[str, Any],
    records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a security review map from context, static indicators, and evidence records."""
    records = records or []
    reasons = set(getattr(context, "risk_reasons", []) or [])
    static_findings = list(static_analysis.get("findings", []) or [])
    static_executed = bool(static_analysis.get("executed"))
    integrations = list(getattr(context, "external_integrations", []) or [])
    infrastructure = list(getattr(context, "infrastructure", []) or [])
    unsupported = list(getattr(context, "unsupported_stacks", []) or [])

    trust_boundaries: list[dict[str, Any]] = []
    for name, signals, guidance in _BOUNDARY_DEFS:
        matched = sorted(reasons & signals)
        if not matched:
            continue
        indicators = list(matched)
        if name.startswith("Outbound network") and integrations:
            indicators.append("detected integrations/clients: " + ", ".join(integrations[:8]))
        trust_boundaries.append(
            {
                "name": name,
                "indicators": indicators,
                "manual_review": guidance,
            }
        )
    if not trust_boundaries:
        trust_boundaries.append(
            {
                "name": "No trust boundary indicator detected heuristically",
                "indicators": [],
                "manual_review": (
                    "Confirm manually whether the project exposes any interface, parses untrusted input, "
                    "or stores sensitive data; absence of signals is not proof of absence."
                ),
            }
        )

    secret_findings = _has(records, static_findings, {"secrets"})
    injection_findings = _has(records, static_findings, {"injection", "deserialization"})
    web_findings = _has(records, static_findings, {"web"})
    config_findings = _has(records, static_findings, {"configuration", "container", "transport"})
    fs_findings = _has(records, static_findings, {"filesystem"})
    auth_findings = _has(records, static_findings, {"authentication"})

    dep_records = [item for item in records if item.get("category") == "dependencies"]
    dep_executed = [item for item in dep_records if item.get("status") in {"PASS", "FAIL", "TIMEOUT", "ERROR"}]
    dep_gaps = [item for item in dep_records if item.get("status") in {"UNAVAILABLE", "SKIPPED"}]
    if dep_executed:
        dep_status = "executed-with-findings" if any(
            item.get("status") in {"FAIL", "TIMEOUT", "ERROR"} for item in dep_executed
        ) else "executed-passed"
    elif dep_gaps:
        dep_status = "not-verified"
    elif getattr(context, "detected_manifests", None) or getattr(context, "lockfiles", None):
        dep_status = "not-run"
    else:
        dep_status = "not-indicated"

    security_records = [
        item
        for item in records
        if item.get("category") in {"security-scanner", "security-history"}
    ]

    def area(
        area_id: str,
        title: str,
        *,
        applicable: bool,
        applicability_note: str,
        status: str,
        manual: bool,
        evidence: list[str] | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        return {
            "id": area_id,
            "area": title,
            "applicable": applicable,
            "applicability": applicability_note,
            "status": status,
            "manual_review_required": manual,
            "evidence": evidence or [],
            "notes": notes,
        }

    areas: list[dict[str, Any]] = []
    areas.append(
        area(
            "trust_boundaries",
            "Trust boundary mapping",
            applicable=bool(trust_boundaries),
            applicability_note=(
                "trust boundary indicators detected" if reasons else "no indicators detected; confirm manually"
            ),
            status="automated-indicators" if reasons else "manual-review-required",
            manual=True,
            evidence=[item["name"] for item in trust_boundaries],
            notes="Boundaries are inferred from pattern signals and require manual confirmation.",
        )
    )
    areas.append(
        area(
            "user_input_validation",
            "User input validation and error handling",
            applicable=True,
            applicability_note="applies to all input-processing code",
            status="automated-indicators" if static_executed else "not-run",
            manual=True,
            evidence=_refs(injection_findings + web_findings),
            notes="Static patterns cannot prove data-flow validation; review boundary validation manually.",
        )
    )
    auth_applicable = SIGNAL_AUTH in reasons or SIGNAL_NETWORK in reasons or bool(auth_findings)
    areas.append(
        area(
            "authentication_authorization",
            "Authentication and authorization",
            applicable=auth_applicable,
            applicability_note=(
                "auth or network-facing signals detected" if auth_applicable else "no auth/network signals detected"
            ),
            status=(
                "manual-review-required"
                if auth_applicable
                else "not-indicated"
            ),
            manual=auth_applicable,
            evidence=_refs(auth_findings),
            notes=(
                "Authorization rules, IDOR/tenant scoping, and session lifecycle require manual review and tests."
                if auth_applicable
                else "Confirm manually whether authentication exists outside scanned files."
            ),
        )
    )
    areas.append(
        area(
            "secrets_management",
            "Secret management and exposure",
            applicable=True,
            applicability_note="applies to every repository",
            status="automated-indicators" if static_executed else "not-run",
            manual=True,
            evidence=_refs(secret_findings),
            notes="Detected secret values are suppressed in output; rotate any real exposed credential.",
        )
    )
    areas.append(
        area(
            "insecure_configuration",
            "Insecure configuration and deployment defaults",
            applicable=True,
            applicability_note="configuration and container files are scanned when present",
            status="automated-indicators" if static_executed else "not-run",
            manual=True,
            evidence=_refs(config_findings),
            notes="Infrastructure markers: " + (", ".join(infrastructure) if infrastructure else "none detected"),
        )
    )
    areas.append(
        area(
            "dependencies",
            "Dependency and supply-chain review",
            applicable=dep_status != "not-indicated",
            applicability_note=(
                "manifests/lockfiles detected" if dep_status != "not-indicated" else "no manifests/lockfiles detected"
            ),
            status={
                "executed-passed": "automated-check-passed",
                "executed-with-findings": "automated-check-failed",
                "not-verified": "not-verified",
                "not-run": "manual-review-required",
                "not-indicated": "not-indicated",
            }[dep_status],
            manual=dep_status != "not-indicated",
            evidence=[
                f"{item.get('id')} {item.get('name')}: {item.get('status')} ({item.get('skip_reason') or 'see output'})"
                for item in dep_records[:6]
            ],
            notes="A passing dependency audit only covers the advisory database and environment it could resolve.",
        )
    )
    areas.append(
        area(
            "injection_vulnerabilities",
            "Injection vulnerability indicators",
            applicable=True,
            applicability_note="pattern scan covers eval/exec/SQL/command/YAML/pickle indicators",
            status="automated-indicators" if static_executed else "not-run",
            manual=True,
            evidence=_refs(injection_findings),
            notes="No data-flow or taint analysis is performed; absence of indicators is not proof of safety.",
        )
    )
    file_applicable = bool(reasons & {SIGNAL_UPLOAD, SIGNAL_FILEPATH, SIGNAL_SUBPROCESS}) or bool(fs_findings)
    areas.append(
        area(
            "file_operations",
            "File operations and access control",
            applicable=file_applicable,
            applicability_note=(
                "file/upload/process signals detected" if file_applicable else "no file-operation signals detected"
            ),
            status="automated-indicators" if file_applicable and static_executed else (
                "manual-review-required" if file_applicable else "not-indicated"
            ),
            manual=file_applicable,
            evidence=_refs(fs_findings),
            notes="Review path traversal, symlinks, permissions, archive extraction, and temporary files where files are handled.",
        )
    )
    external_applicable = bool(reasons & {SIGNAL_SUBPROCESS, SIGNAL_EXTERNAL, SIGNAL_CRYPTO}) or bool(injection_findings)
    areas.append(
        area(
            "dangerous_external_calls",
            "Dangerous external calls and outbound integrations",
            applicable=external_applicable,
            applicability_note=(
                "subprocess/outbound/crypto signals detected" if external_applicable else "no external-call signals detected"
            ),
            status="automated-indicators" if external_applicable and static_executed else (
                "manual-review-required" if external_applicable else "not-indicated"
            ),
            manual=external_applicable,
            evidence=_refs(injection_findings + _has(records, static_findings, {"transport"})),
            notes=(
                "Review outbound destinations, SSRF, timeouts, subprocess isolation, and TLS settings."
                + (f" Detected integrations: {', '.join(integrations[:8])}." if integrations else "")
            ),
        )
    )
    multi_user_applicable = (SIGNAL_AUTH in reasons) and (
        SIGNAL_DB in reasons or SIGNAL_PERSONAL_DATA in reasons
    )
    areas.append(
        area(
            "multi_user_isolation",
            "Multi-user / tenant isolation",
            applicable=multi_user_applicable,
            applicability_note=(
                "auth and data signals detected" if multi_user_applicable else "not indicated by current signals"
            ),
            status="manual-review-required" if multi_user_applicable else "not-indicated",
            manual=multi_user_applicable,
            evidence=[],
            notes=(
                "No reliable automated detector; verify object-level authorization and tenant scoping with targeted tests."
                if multi_user_applicable
                else "Confirm manually whether multiple users or tenants share this system."
            ),
        )
    )
    error_applicable = bool(
        reasons & {SIGNAL_NETWORK, SIGNAL_AUTH, SIGNAL_DEBUG, SIGNAL_PERSONAL_DATA}
    ) or bool(config_findings)
    areas.append(
        area(
            "error_data_leakage",
            "Error handling and data leakage",
            applicable=error_applicable,
            applicability_note=(
                "network/auth/debug/personal-data signals detected" if error_applicable else "no leakage-related signals detected"
            ),
            status="automated-indicators" if error_applicable and static_executed else (
                "manual-review-required" if error_applicable else "not-indicated"
            ),
            manual=error_applicable,
            evidence=_refs(_has(records, static_findings, {"configuration", "transport"})),
            notes="Review stack traces, debug modes, log redaction, and API error bodies.",
        )
    )

    manual_areas = [
        {"id": item["id"], "area": item["area"], "notes": item["notes"]}
        for item in areas
        if item["manual_review_required"]
    ]
    by_severity: dict[str, int] = {}
    for item in static_findings:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
    high_confidence = [
        item for item in static_findings if item.get("confidence") == "high"
    ]

    limitations = [
        "Forge does not confirm vulnerabilities: static findings are review indicators, not exploit proofs.",
        "No data-flow/taint analysis, dynamic testing, penetration testing, or manual code review is performed by this helper.",
        "Trust boundaries and applicability are inferred from heuristic pattern signals and may miss indirect flows.",
        "Multi-user/tenant isolation, authorization semantics, and business-logic abuse cases require manual review and targeted tests.",
        "If a scanner or dependency audit is unavailable or skipped, the corresponding area remains unverified.",
    ]
    if unsupported:
        limitations.append(
            "Unsupported ecosystems detected (" + ", ".join(unsupported) + "); security tooling coverage is not provided."
        )

    return {
        "engine": "Forge Security Intelligence",
        "version": VERSION,
        "classification_policy": (
            "Static findings are suspected indicators with confidence levels; confirmed vulnerabilities require "
            "manual reproduction and evidence. Recommendations are listed separately from indicators."
        ),
        "trust_boundaries": trust_boundaries,
        "areas": areas,
        "manual_review_required": manual_areas,
        "indicator_summary": {
            "total": len(static_findings),
            "by_severity": by_severity,
            "high_confidence_indicators": len(high_confidence),
            "note": "No confirmed vulnerabilities are claimed by automated heuristics; validate indicators manually.",
        },
        "dependency_audit_status": dep_status,
        "scanner_records": [
            {
                "id": item.get("id"),
                "name": item.get("name"),
                "status": item.get("status"),
                "skip_reason": item.get("skip_reason") or "",
            }
            for item in security_records
        ],
        "limitations": limitations,
    }


def main() -> int:
    import argparse
    import json

    from forge_rules import inspect_project
    from forge_static import analyze_static

    parser = argparse.ArgumentParser(description="Build a security review map for a project.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--json", type=Path, help="Write security review as JSON")
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        parser.error(f"Project root is not a directory: {root}")
    context = inspect_project(root)
    static = analyze_static(root, level="full")
    report = build_security_review(root, context, static, records=[])
    if args.json:
        args.json.resolve().write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
