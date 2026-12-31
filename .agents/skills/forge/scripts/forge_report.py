#!/usr/bin/env python3
"""Markdown audit report generation for Forge.

All dynamic content is sanitized (ANSI/control characters removed), table
cells are escaped, and command output is wrapped in dynamic-length fences.
Reports never include fabricated scores or percentages.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from forge_core import sanitize_text  # noqa: E402

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _cell(value: Any) -> str:
    text = sanitize_text("" if value is None else str(value))
    text = text.replace("\n", " ").replace("|", "\\|").strip()
    return text


def _code_block(text: str, language: str = "") -> str:
    content = sanitize_text(text or "").rstrip("\n")
    longest = 0
    for line in content.splitlines():
        stripped = line.lstrip("`")
        run = len(line) - len(stripped)
        longest = max(longest, run)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{content}\n{fence}"


def _bullets(items: list[Any], empty: str = "None listed.") -> list[str]:
    lines: list[str] = []
    for item in items:
        if isinstance(item, dict):
            text = item.get("text") or item.get("message") or item.get("action") or str(item)
            reason = item.get("reason") or item.get("note") or ""
            if reason and reason not in text:
                text = f"{text} — {reason}"
        else:
            text = str(item)
        lines.append(f"- {sanitize_text(text)}")
    return lines or [f"- {empty}"]


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_cell(value) for value in row) + " |")
    return lines


def build_audit_markdown(report: dict[str, Any]) -> str:
    """Render a complete Markdown audit report from an audit JSON dictionary."""
    lines: list[str] = []
    rules = report.get("rules_engine") or {}
    context = rules.get("context") or {}
    outcome = report.get("outcome") or {}
    evidence = report.get("evidence") or {}
    summary = evidence.get("summary") or {}
    static_scan = report.get("static_scan") or {}
    static_findings = report.get("static_findings") or []
    architecture = report.get("architecture") or {}
    testing = report.get("testing") or {}
    quality = report.get("quality") or {}
    security = report.get("security") or {}
    regression = report.get("regression") or {}
    policy = report.get("profile_policy") or {}
    records = evidence.get("records") or []

    lines.append("# Forge Audit Report")
    lines.append("")
    lines.append(f"- **Generated:** {_cell(report.get('generated_at', ''))}")
    lines.append(f"- **Project root:** `{_cell(report.get('root', ''))}`")
    lines.append(
        f"- **Profile:** {_cell(report.get('profile', ''))} "
        f"(requested: {_cell(report.get('profile_requested', ''))})"
    )
    lines.append(
        f"- **Heuristic project risk:** {_cell(context.get('risk_level', 'unknown'))} | "
        f"**size:** {_cell(context.get('size_class', 'unknown'))} | "
        f"**stack:** {_cell(', '.join(context.get('languages', []) or []) or 'unknown')}"
    )
    lines.append(f"- **Forge version:** {_cell(report.get('version', ''))}")
    lines.append("")
    lines.append(
        "> Evidence-based scope statement: this report covers only the checks, heuristic analyses, "
        "and files listed below. It is not a security certification and does not prove the absence "
        "of defects or vulnerabilities. Unverified areas and limitations are listed explicitly."
    )
    lines.append("")

    # 1. Overall assessment
    lines.append("## 1. Overall assessment")
    lines.append("")
    lines.append(sanitize_text(outcome.get("summary", "No outcome summary available.")))
    lines.append("")
    lines.append(
        f"- Executed verification checks: **{summary.get('executed_verification', 0)}** "
        f"(passed: {summary.get('passed', 0)}, failed: {summary.get('failed', 0)}, "
        f"timeouts: {summary.get('timeouts', 0)}, errors: {summary.get('errors', 0)})"
    )
    lines.append(
        f"- Unavailable checks/tools: **{summary.get('unavailable', 0)}** | "
        f"skipped analyses/checks: **{summary.get('skipped', 0)}**"
    )
    severity_counts = (static_scan.get("summary") or {}).get("by_severity", {})
    severity_text = ", ".join(
        f"{key}: {value}"
        for key, value in sorted(
            severity_counts.items(), key=lambda item: _SEVERITY_ORDER.get(item[0], 9)
        )
    )
    lines.append(
        f"- Static review indicators: **{len(static_findings)}**"
        + (f" ({severity_text})" if severity_text else "")
        + " — indicators are not confirmed vulnerabilities."
    )
    if regression.get("available"):
        lines.append(
            f"- Regression risk (heuristic): **{_cell(regression.get('risk_level', 'unknown'))}** "
            f"for {regression.get('summary', {}).get('total', 0)} changed file(s)."
        )
    else:
        lines.append(
            f"- Regression analysis: not available ({_cell(regression.get('reason', 'unknown'))})."
        )
    lines.append(
        "- No numeric quality or security score is assigned; insufficient data is reported as unverified."
    )
    if not summary.get("executed_verification"):
        lines.append(
            "- **No build/test/syntax verification check was executed.** Treat verification as incomplete."
        )
    if summary.get("failed") or summary.get("timeouts") or summary.get("errors"):
        lines.append(
            "- **One or more executed checks failed, timed out, or errored.** Investigate before release."
        )
    lines.append("")

    # 2. Architecture inspected
    lines.append("## 2. Architecture inspected")
    lines.append("")
    arch_summary = architecture.get("summary") or {}
    if arch_summary:
        lines.append(
            f"Heuristic dependency graph at depth `{_cell(architecture.get('depth', ''))}`: "
            f"{arch_summary.get('modules', 0)} modules "
            f"({arch_summary.get('production_modules', 0)} production, "
            f"{arch_summary.get('test_modules', 0)} test), "
            f"{arch_summary.get('edges', 0)} resolved internal import edges, "
            f"{arch_summary.get('cycles', 0)} cycle group(s), "
            f"{arch_summary.get('entrypoints', 0)} entrypoint candidate(s)."
        )
        lines.append("")
        entrypoints = architecture.get("entrypoints") or []
        if entrypoints:
            lines.append("### Entrypoint candidates")
            lines.append("")
            lines.extend(
                _table(
                    ["Path", "Language", "Reason"],
                    [[item.get("path"), item.get("language"), item.get("kind")] for item in entrypoints[:20]],
                )
            )
            lines.append("")
        else:
            lines.append("No entrypoint candidates detected by heuristics.")
            lines.append("")
        cycles = architecture.get("cycles") or []
        lines.append("### Dependency cycles")
        lines.append("")
        if cycles:
            for index, cycle in enumerate(cycles[:15], 1):
                lines.append(f"{index}. `{_cell(' -> '.join(cycle))}`")
        else:
            lines.append("No dependency cycles detected in the resolved import graph.")
        lines.append("")
        if architecture.get("skipped_analyses"):
            lines.append(
                "Skipped at this depth: "
                + ", ".join(architecture["skipped_analyses"])
                + ". These areas remain unverified."
            )
            lines.append("")
        hotspots = architecture.get("hotspots") or []
        if hotspots:
            lines.append("### Fan-in/fan-out hotspots")
            lines.append("")
            lines.extend(
                _table(
                    ["Module", "Fan-in", "Fan-out", "Layer", "Reasons"],
                    [
                        [
                            item.get("path"),
                            item.get("fan_in"),
                            item.get("fan_out"),
                            item.get("layer"),
                            "; ".join(item.get("reasons", [])),
                        ]
                        for item in hotspots
                    ],
                )
            )
            lines.append("")
        failure_points = architecture.get("failure_points") or []
        if failure_points:
            lines.append("### Potential structural failure points")
            lines.append("")
            lines.extend(
                _table(
                    ["Module", "Fan-in", "Fan-out", "Reason"],
                    [
                        [item.get("path"), item.get("fan_in"), item.get("fan_out"), item.get("reason")]
                        for item in failure_points
                    ],
                )
            )
            lines.append("")
        boundaries = architecture.get("boundary_signals") or []
        if boundaries:
            lines.append("### Layering / responsibility signals (low confidence)")
            lines.append("")
            lines.extend(
                _table(
                    ["Source", "Target", "Layer transition", "Signal"],
                    [
                        [
                            item.get("source"),
                            item.get("target"),
                            f"{item.get('source_layer')} -> {item.get('target_layer')}",
                            item.get("message"),
                        ]
                        for item in boundaries
                    ],
                )
            )
            lines.append("")
        orphans = architecture.get("orphans") or []
        if orphans:
            lines.append("### Unreferenced / isolated modules (review candidates)")
            lines.append("")
            lines.extend(
                _table(
                    ["Module", "Kind", "Fan-out", "Note"],
                    [[item.get("path"), item.get("kind"), item.get("fan_out"), item.get("note")] for item in orphans],
                )
            )
            lines.append("")
        parse_warnings = architecture.get("parse_warnings") or []
        if parse_warnings:
            lines.append(f"Parse warnings: {len(parse_warnings)} (see JSON report for details).")
            lines.append("")
        lines.append(
            "Architecture interpretation limits: import extraction is static and heuristic; dynamic imports, "
            "framework routing magic, path aliases, and runtime wiring may be missing."
        )
    else:
        lines.append("Architecture analysis was not run.")
    lines.append("")

    # 3. Scope, method, environment
    lines.append("## 3. Scope, method, and environment")
    lines.append("")
    if policy:
        lines.append(f"- **Profile purpose:** {_cell(policy.get('description', ''))}")
        checks_policy = policy.get("checks") or {}
        analysis_policy = policy.get("analysis") or {}
        lines.append(
            "- **Check policy:** "
            + ", ".join(f"{key}={value}" for key, value in checks_policy.items())
        )
        lines.append(
            "- **Analysis depth:** "
            + ", ".join(f"{key}={value}" for key, value in analysis_policy.items())
        )
    for reason in report.get("profile_reasons", []) or []:
        lines.append(f"- **Profile reason:** {_cell(reason)}")
    environment = evidence.get("environment") or {}
    if environment:
        lines.append(
            f"- **Environment:** Python {_cell(environment.get('python', ''))}; "
            f"platform {_cell(environment.get('platform', ''))}"
        )
    if environment.get("git"):
        lines.append(f"- **Git context:** {_cell(environment.get('git'))}")
    lines.append(f"- **Network policy:** {_cell(environment.get('network_policy', 'unknown'))}")
    tool_versions = evidence.get("tool_versions") or {}
    if tool_versions:
        lines.append("")
        lines.append("### Tool versions")
        lines.append("")
        lines.extend(_table(["Tool", "Reported version"], [[key, value] for key, value in tool_versions.items()]))
        lines.append("")
    rules_details = rules.get("selected_rule_details") or []
    if rules_details:
        lines.append("### Selected adaptive review rules")
        lines.append("")
        lines.extend(
            _table(
                ["Rule", "Category", "Rationale"],
                [[item.get("id"), item.get("category"), item.get("rationale")] for item in rules_details],
            )
        )
        lines.append("")

    # 4. Findings and review indicators
    lines.append("## 4. Findings and review indicators")
    lines.append("")
    lines.append(
        "Severity and confidence values below are heuristic labels. Static indicators are **suspected review "
        "points**, not confirmed vulnerabilities; confirmed findings require manual reproduction."
    )
    lines.append("")
    failed_records = [
        record
        for record in records
        if record.get("kind") == "command"
        and record.get("status") in {"FAIL", "TIMEOUT", "ERROR"}
    ]
    lines.append("### 4.1 Failed, timed-out, or errored checks")
    lines.append("")
    if failed_records:
        lines.extend(
            _table(
                ["Evidence", "Check", "Status", "Exit", "Notes"],
                [
                    [
                        record.get("id"),
                        record.get("name"),
                        record.get("status"),
                        record.get("return_code"),
                        record.get("note") or record.get("skip_reason") or "",
                    ]
                    for record in failed_records
                ],
            )
        )
    else:
        lines.append("No executed command failed, timed out, or errored in this run.")
    lines.append("")

    lines.append("### 4.2 Security indicators (heuristic)")
    lines.append("")
    if static_findings:
        sorted_findings = sorted(
            static_findings,
            key=lambda item: (
                _SEVERITY_ORDER.get(item.get("severity", ""), 9),
                item.get("path", ""),
                item.get("line", 0),
            ),
        )
        rows = []
        for item in sorted_findings:
            location = f"{item.get('path')}:{item.get('line')}"
            text = item.get("message", "")
            if item.get("remediation"):
                text += f" Remediation: {item['remediation']}"
            rows.append(
                [
                    item.get("rule_id"),
                    item.get("severity"),
                    item.get("confidence"),
                    location,
                    text,
                ]
            )
        lines.extend(_table(["Rule", "Severity", "Confidence", "Location", "Indicator / remediation"], rows))
    else:
        lines.append("No static review indicators were detected by the selected rule set.")
    if static_scan.get("depth") == "quick":
        lines.append("")
        lines.append("Quick depth evaluated only high-signal static rules; full rule set was not run.")
    lines.append("")

    lines.append("### 4.3 Regression and integration impact")
    lines.append("")
    if regression.get("available"):
        lines.append(
            f"Mode: {_cell(regression.get('mode', ''))}; baseline: {_cell(regression.get('base') or 'working tree vs HEAD')}; "
            f"HEAD: {_cell(regression.get('head_revision', '') or 'n/a')}."
        )
        lines.append("")
        lines.append(f"Risk level: **{_cell(regression.get('risk_level', 'unknown'))}**.")
        for reason in regression.get("risk_reasons", []):
            lines.append(f"- {_cell(reason)}")
        changed = regression.get("changed_files") or []
        if changed:
            lines.append("")
            lines.extend(
                _table(
                    ["Changed file", "Status", "Categories"],
                    [
                        [item.get("path"), item.get("status"), ", ".join(item.get("categories", []))]
                        for item in changed[:40]
                    ],
                )
            )
            if len(changed) > 40:
                lines.append("")
                lines.append(f"... {len(changed) - 40} additional changed file(s) listed in JSON report.")
        impacts = regression.get("integration_impacts") or []
        if impacts:
            lines.append("")
            lines.append("Integration impact candidates:")
            for item in impacts:
                lines.append(
                    f"- **{_cell(item.get('type'))}:** {_cell(', '.join(item.get('paths', [])[:8]))} — {_cell(item.get('why'))}"
                )
        affected_tests = regression.get("affected_tests") or []
        if affected_tests:
            lines.append("")
            lines.append("Affected tests (static mapping): " + ", ".join(
                f"`{_cell(item.get('path'))}`" for item in affected_tests[:15]
            ))
        recommended = regression.get("recommended_verification") or []
        if recommended:
            lines.append("")
            lines.append("Recommended verification for this change:")
            for item in recommended:
                lines.append(f"- {_cell(item.get('action'))} — {_cell(item.get('reason'))}")
        churn = regression.get("churn") or {}
        if churn.get("available") and churn.get("top_changed_paths"):
            lines.append("")
            lines.append(
                "Recent churn (last "
                + str(churn.get("commits_window", 0))
                + " commits, review signal only): "
                + ", ".join(
                    f"`{_cell(item.get('path'))}` ({item.get('commits')})"
                    for item in churn["top_changed_paths"][:5]
                )
            )
    else:
        lines.append(
            f"Regression analysis unavailable: {_cell(regression.get('reason', 'unknown'))}. "
            "Change impact and affected tests were not assessed."
        )
    lines.append("")

    lines.append("### 4.4 Testing gaps")
    lines.append("")
    testing_summary = testing.get("summary") or {}
    lines.append(
        f"Detected {testing_summary.get('test_files', 0)} test file(s), "
        f"{testing_summary.get('tests_detected', 0)} test case(s) (heuristic count), "
        f"frameworks: {_cell(', '.join(testing_summary.get('test_frameworks', []) or []) or 'none detected')}."
    )
    if testing.get("skipped_analyses"):
        lines.append(
            "Skipped at summary depth: "
            + ", ".join(testing["skipped_analyses"])
            + "."
        )
    for gap in testing.get("test_gaps", []):
        lines.append(f"- {_cell(gap)}")
    untested = testing.get("untested_critical_modules") or []
    if untested:
        lines.append("")
        lines.append("Critical-keyword modules without associated tests detected:")
        lines.extend(
            _table(
                ["Module", "Matched keywords", "Note"],
                [[item.get("path"), ", ".join(item.get("matched_keywords", [])), item.get("note")] for item in untested],
            )
        )
    weak = testing.get("weak_tests") or []
    if weak:
        lines.append("")
        lines.append("Weak/meaningless test indicators:")
        lines.extend(
            _table(
                ["Location", "Test", "Indicator", "Confidence"],
                [
                    [f"{item.get('path')}:{item.get('line')}", item.get("test"), item.get("issue"), item.get("confidence")]
                    for item in weak[:25]
                ],
            )
        )
    missing_neg = testing.get("missing_negative_path_indicators") or []
    if missing_neg:
        lines.append("")
        lines.append("Modules whose associated tests show no negative-path indicator:")
        lines.extend(
            _table(
                ["Module", "Associated tests", "Note"],
                [
                    [item.get("path"), ", ".join(item.get("test_files", [])), item.get("note")]
                    for item in missing_neg[:20]
                ],
            )
        )
    lines.append("")

    lines.append("### 4.5 Code quality indicators")
    lines.append("")
    quality_summary = quality.get("summary") or {}
    if not quality.get("executed"):
        lines.append("Quality analysis was not run for this profile.")
    else:
        lines.append(
            f"Analysed {quality_summary.get('files_analyzed', 0)} source file(s) at `{_cell(quality.get('depth'))}` depth; "
            f"found {quality_summary.get('findings', 0)} heuristic indicator(s)"
            + (" (report table truncated; see JSON)." if quality_summary.get("findings_truncated") else ".")
        )
        quality_findings = quality.get("findings") or []
        if quality_findings:
            lines.append("")
            lines.extend(
                _table(
                    ["Category", "Severity", "Location", "Indicator"],
                    [
                        [
                            item.get("category"),
                            item.get("severity"),
                            f"{item.get('path')}:{item.get('line')}",
                            item.get("message"),
                        ]
                        for item in quality_findings[:35]
                    ],
                )
            )
    lines.append("")

    # 5. Evidence and executed checks
    lines.append("## 5. Evidence and executed checks")
    lines.append("")
    command_records = [record for record in records if record.get("kind") == "command"]
    analysis_records = [record for record in records if record.get("kind") == "analysis"]
    if command_records:
        lines.extend(
            _table(
                ["ID", "Check", "Category", "Status", "Exit", "Duration (s)", "Tool version", "Notes"],
                [
                    [
                        record.get("id"),
                        record.get("name"),
                        record.get("category"),
                        record.get("status"),
                        record.get("return_code"),
                        record.get("duration_seconds"),
                        record.get("tool_version") or "",
                        record.get("skip_reason") or record.get("note") or "",
                    ]
                    for record in command_records
                ],
            )
        )
        lines.append("")
        for record in command_records:
            if record.get("status") not in {"PASS", "FAIL", "TIMEOUT", "ERROR"}:
                continue
            lines.append(f"### {record.get('id')} — {record.get('name')} [{record.get('status')}]")
            lines.append("")
            command_text = record.get("command_display") or " ".join(record.get("command") or [])
            lines.append(f"Command: `{_cell(command_text)}`")
            lines.append("")
            flags = []
            if record.get("redacted"):
                flags.append("detected secret-like values redacted")
            if record.get("output_truncated"):
                flags.append("output truncated")
            if flags:
                lines.append("Output notes: " + "; ".join(flags) + ".")
                lines.append("")
            if record.get("note"):
                lines.append(f"Note: {_cell(record.get('note'))}")
                lines.append("")
            output = record.get("output") or ""
            if output.strip():
                lines.append(_code_block(output, "text"))
            else:
                lines.append("(no output captured)")
            lines.append("")
    else:
        lines.append("No external commands were selected or executed.")
        lines.append("")
    if analysis_records:
        lines.append("### Internal analyses")
        lines.append("")
        lines.extend(
            _table(
                ["ID", "Analysis", "Category", "Status", "Duration (s)", "Summary / caveats"],
                [
                    [
                        record.get("id"),
                        record.get("name"),
                        record.get("category"),
                        record.get("status"),
                        record.get("duration_seconds"),
                        record.get("summary") or record.get("note") or "",
                    ]
                    for record in analysis_records
                ],
            )
        )
        lines.append("")

    # 6. Testing results
    lines.append("## 6. Testing results")
    lines.append("")
    lines.append(
        "- Test types detected: "
        + _cell(
            ", ".join(
                f"{key}={value}" for key, value in (testing.get("test_types_detected") or {}).items()
            )
            or "none"
        )
    )
    totals = testing.get("counts_by_language") or {}
    if totals:
        lines.append(
            "- Test cases by language: "
            + ", ".join(f"{key}={value}" for key, value in totals.items())
        )
    lines.append(
        f"- Skipped test markers: {testing_summary.get('skipped_tests', 0)}; "
        f"negative-path test files: {testing_summary.get('negative_path_test_files', 0)}"
    )
    coverage = testing.get("coverage") or {}
    if coverage.get("parsed"):
        rate = coverage.get("line_rate")
        rate_text = f"{rate * 100:.1f}%" if isinstance(rate, (int, float)) else "unknown"
        lines.append(
            f"- Coverage artifact: `{_cell(coverage.get('source', ''))}` reports line rate {rate_text} "
            f"({_cell(coverage.get('note', ''))})"
        )
        lowest = coverage.get("lowest_line_rate_files") or []
        if lowest:
            lines.append(
                "- Lowest line-rate files in artifact: "
                + ", ".join(
                    f"`{_cell(item.get('path'))}` ({item.get('line_rate') * 100:.1f}%)" for item in lowest[:5]
                )
            )
    else:
        lines.append(f"- Coverage: {_cell(coverage.get('note', 'No coverage data available.'))}")
    recommendations = testing.get("recommended_test_types") or []
    if recommendations:
        lines.append("- Recommended additional test types:")
        for item in recommendations:
            lines.append(f"  - **{_cell(item.get('type'))}:** {_cell(item.get('reason'))}")
    lines.append("")
    if testing.get("limitations"):
        lines.append("Testing analysis limitations:")
        lines.extend(f"- {_cell(item)}" for item in testing["limitations"])
        lines.append("")

    # 7. Security review results
    lines.append("## 7. Security review results")
    lines.append("")
    boundaries = security.get("trust_boundaries") or []
    if boundaries:
        lines.append("### Trust boundary indicators")
        lines.append("")
        for item in boundaries:
            indicators = ", ".join(item.get("indicators", [])) or "none"
            lines.append(f"- **{_cell(item.get('name'))}** (signals: {_cell(indicators)}) — {_cell(item.get('manual_review'))}")
        lines.append("")
    areas = security.get("areas") or []
    if areas:
        lines.append("### Security review coverage map")
        lines.append("")
        lines.extend(
            _table(
                ["Area", "Status", "Manual review", "Evidence / notes"],
                [
                    [
                        item.get("area"),
                        item.get("status"),
                        "required" if item.get("manual_review_required") else "not indicated",
                        (item.get("notes") or "")
                        + ((" Evidence: " + "; ".join(item.get("evidence", [])[:3])) if item.get("evidence") else ""),
                    ]
                    for item in areas
                ],
            )
        )
        lines.append("")
    indicator_summary = security.get("indicator_summary") or {}
    lines.append(
        f"- Static indicators: {indicator_summary.get('total', 0)} total, "
        f"{indicator_summary.get('high_confidence_indicators', 0)} high-confidence. "
        f"{_cell(indicator_summary.get('note', ''))}"
    )
    lines.append(f"- Dependency audit status: {_cell(security.get('dependency_audit_status', 'unknown'))}")
    scanners = security.get("scanner_records") or []
    if scanners:
        lines.append(
            "- External security scanner records: "
            + ", ".join(
                f"{item.get('name')}={item.get('status')}" for item in scanners
            )
        )
    manual = security.get("manual_review_required") or []
    if manual:
        lines.append(
            "- Manual review still required for: "
            + ", ".join(item.get("area", "") for item in manual)
        )
    lines.append("")

    # 8. Unverified areas and limitations
    lines.append("## 8. Unverified areas and limitations")
    lines.append("")
    unverified = report.get("unverified_areas") or []
    lines.extend(_bullets(unverified, "No unverified areas were recorded, but see global limitations below."))
    lines.append("")

    # 9. Residual risks
    lines.append("## 9. Residual risks")
    lines.append("")
    lines.extend(_bullets(report.get("residual_risks") or [], "No specific residual risks listed."))
    lines.append("")

    # 10. Recommendations
    lines.append("## 10. Recommendations")
    lines.append("")
    recommendations_list = report.get("recommendations") or []
    if recommendations_list:
        for index, item in enumerate(recommendations_list[:30], 1):
            lines.append(f"{index}. {sanitize_text(str(item))}")
    else:
        lines.append("No additional recommendations generated by the selected analyses.")
    lines.append("")

    # 11. Limitations
    lines.append("## 11. Limitations and disclaimer")
    lines.append("")
    lines.extend(_bullets(report.get("limitations") or [], "No limitations recorded."))
    lines.append("")
    lines.append(
        "Forge is a local inspection and command-orchestration helper. It does not certify software as secure, "
        "bug-free, or production-ready. Passing selected checks proves only that those commands returned success "
        "in this environment at this time."
    )
    lines.append("")
    return "\n".join(lines)
