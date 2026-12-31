# Forge — Gemini project instructions

Use Forge's adaptive, evidence-based engineering standard for software work.

Before changing code, inspect project instructions, manifests, relevant source, tests, and current changes. Preserve scope and existing conventions. Classify risk and deepen review for security-sensitive changes.

Write maintainable code; avoid unnecessary abstractions, duplicated logic, dead code, and noisy comments. Validate untrusted inputs, use safe APIs, protect secrets, and handle errors explicitly. Add meaningful tests for changed behavior and failure paths.

Run relevant checks only when tools are available and execution is appropriate. Do not install dependencies, perform destructive actions, or deploy without authorization. Review the final diff. Report only checks actually performed, explain limitations, and never claim software is completely secure or bug-free.

For the full workflow, read `.agents/skills/forge/SKILL.md` and its referenced documents.
