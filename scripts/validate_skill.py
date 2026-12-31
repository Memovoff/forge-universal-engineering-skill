#!/usr/bin/env python3
"""Validate the Forge package's required files and Agent Skill metadata."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / ".agents" / "skills" / "forge" / "SKILL.md"

REQUIRED = [
    "README.md",
    "LICENSE",
    "AGENTS.md",
    "adapters/claude/CLAUDE.md",
    "adapters/cursor/forge.mdc",
    "adapters/copilot/copilot-instructions.md",
    "adapters/gemini/GEMINI.md",
    "scripts/forge_audit.py",
    "templates/audit-report.md",
]

def main() -> int:
    errors = []
    for rel in REQUIRED:
        if not (ROOT / rel).is_file():
            errors.append(f"Missing required file: {rel}")

    if not SKILL.is_file():
        errors.append("Missing canonical SKILL.md")
    else:
        content = SKILL.read_text(encoding="utf-8")
        if not content.startswith("---\n"):
            errors.append("SKILL.md must start with YAML frontmatter")
        else:
            end = content.find("\n---\n", 4)
            if end < 0:
                errors.append("SKILL.md frontmatter closing delimiter not found")
            else:
                front = content[4:end]
                for field in ("name:", "description:"):
                    if not re.search(rf"(?m)^{re.escape(field)}\s*\S", front):
                        errors.append(f"SKILL.md frontmatter missing {field[:-1]}")
                if len(content.splitlines()) > 500:
                    errors.append("SKILL.md exceeds 500 lines; move detail to references")

    if errors:
        print("Forge package validation: FAILED")
        for item in errors:
            print(f"- {item}")
        return 1

    print("Forge package validation: PASS")
    print(f"Canonical skill: {SKILL.relative_to(ROOT)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
