# Changelog

## 0.2.0 — Adaptive rules and static audit foundation
- Added Rules Engine for project context detection, risk signals, and adaptive rule selection.
- Added dependency-free heuristic source checks for credential-like strings, private-key markers, unsafe execution patterns, risky web configuration, TLS verification, and debug flags.
- Integrated selected rules and static findings into the machine-readable audit report.
- Added tests for risk selection and secret-value redaction.
- Clarified that heuristic findings are review indicators, not confirmed vulnerabilities.

## 0.1.0 — Initial scaffold
- Added portable Forge Agent Skill.
- Added adapters for Codex/Agent Skills, Claude Code, Cursor, GitHub Copilot, and Gemini.
- Added adaptive risk and security review references.
- Added language-specific check guidance.
- Added non-installing audit command runner and package validator.
- Added report templates and example configuration.
