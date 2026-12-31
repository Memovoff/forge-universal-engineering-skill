# Forge Rules Engine

The Rules Engine creates a heuristic project profile and selects review guidance.
It is not a full parser, threat model, or proof that a risk exists.

## Context dimensions

- Languages and likely frameworks
- Application shape (single-stack or polyglot)
- Infrastructure markers (Docker, Kubernetes/Helm, GitHub Actions, Terraform)
- Risk signals in production source files
- Dependency manifest and lockfile presence

## Risk selection

- Low: documentation or a small isolated project with no detected risk signals.
- Medium: ordinary software project.
- High: authentication, cryptography/token handling, network interfaces, uploads/parsers, migrations, subprocesses, or payments detected.
- Critical: combined payment and authentication signals; the agent must still assess real impact and context.

The detected level is a starting point. When uncertain, escalate. Never use a low heuristic score to skip mandatory security boundaries.

## Selection behavior

The engine always selects baseline rules for scope, validation, tests, dependencies, and evidence. It adds focused rules for detected risk signals and infrastructure. Agents must verify whether the signal is real and remove irrelevant guidance only with an explicit rationale.
