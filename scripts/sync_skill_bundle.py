#!/usr/bin/env python3
"""Keep the installed-skill bundle under .agents/skills/forge synchronized.

The Forge repository is the source of truth for scripts, templates, config,
and selected technical references. The skill directory contains self-contained
copies so installing `.agents/skills/forge/` provides the instructions, the
audit toolkit, templates, and configuration example together.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_REL = Path(".agents/skills/forge")

# Technical repository references mirrored into the skill's references folder.
SYNCED_REFERENCE_FILES = (
    "references/adaptive-profiles.md",
    "references/rules-engine.md",
    "references/static-audit.md",
)

# Repository-level files copied into the skill bundle.
ROOT_FILES = (
    ("config/forge.example.toml", "config/forge.example.toml"),
    ("LICENSE", "LICENSE"),
)

MANAGED_DIRS = (
    SKILL_REL / "scripts",
    SKILL_REL / "templates",
    SKILL_REL / "config",
)
MANAGED_SUFFIXES = {".py", ".md", ".toml"}


def is_repository_root(root: Path) -> bool:
    return (root / "pyproject.toml").is_file() and (root / SKILL_REL / "SKILL.md").is_file()


def bundle_mapping(root: Path) -> dict[Path, Path]:
    """Return ``{repo_relative_source: repo_relative_destination}`` pairs."""
    mapping: dict[Path, Path] = {}
    scripts_dir = root / "scripts"
    if scripts_dir.is_dir():
        for path in sorted(scripts_dir.glob("*.py")):
            mapping[Path("scripts") / path.name] = SKILL_REL / "scripts" / path.name
    templates_dir = root / "templates"
    if templates_dir.is_dir():
        for path in sorted(templates_dir.glob("*.md")):
            mapping[Path("templates") / path.name] = SKILL_REL / "templates" / path.name
    for source_rel, destination_rel in ROOT_FILES:
        mapping[Path(source_rel)] = SKILL_REL / destination_rel
    for item in SYNCED_REFERENCE_FILES:
        rel = Path(item)
        mapping[rel] = SKILL_REL / rel
    return mapping


def check_bundle(root: Path) -> list[str]:
    """Return synchronization errors without modifying files."""
    root = Path(root).resolve()
    errors: list[str] = []
    mapping = bundle_mapping(root)
    for source_rel, destination_rel in sorted(mapping.items()):
        source = root / source_rel
        destination = root / destination_rel
        if not source.is_file():
            errors.append(f"Missing bundle source file: {source_rel.as_posix()}")
            continue
        if not destination.is_file():
            errors.append(
                f"Missing bundled file: {destination_rel.as_posix()} "
                "(run python scripts/sync_skill_bundle.py)"
            )
            continue
        if source.read_bytes() != destination.read_bytes():
            errors.append(
                f"Bundled file is out of sync: {destination_rel.as_posix()} != "
                f"{source_rel.as_posix()} (run python scripts/sync_skill_bundle.py)"
            )
    expected = set(mapping.values())
    for managed in MANAGED_DIRS:
        directory = root / managed
        if not directory.is_dir():
            continue
        for path in sorted(directory.iterdir()):
            if not path.is_file():
                continue
            if path.suffix not in MANAGED_SUFFIXES:
                continue
            relative = path.relative_to(root)
            if relative not in expected:
                errors.append(f"Unexpected stale bundled file: {relative.as_posix()}")
    return errors


def sync_bundle(root: Path) -> list[str]:
    """Copy canonical files into the skill bundle; return changed paths."""
    root = Path(root).resolve()
    if not is_repository_root(root):
        raise SystemExit(
            "sync_skill_bundle.py must be run from the Forge repository root "
            "(the bundled skill copy does not contain repository sources)."
        )
    mapping = bundle_mapping(root)
    changed: list[str] = []
    for source_rel, destination_rel in sorted(mapping.items()):
        source = root / source_rel
        destination = root / destination_rel
        if not source.is_file():
            continue
        if destination.is_file() and source.read_bytes() == destination.read_bytes():
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        changed.append(destination_rel.as_posix())
    expected = set(mapping.values())
    for managed in MANAGED_DIRS:
        directory = root / managed
        if not directory.is_dir():
            continue
        for path in sorted(directory.iterdir()):
            if not path.is_file() or path.suffix not in MANAGED_SUFFIXES:
                continue
            relative = path.relative_to(root)
            if relative not in expected:
                path.unlink()
                changed.append("removed " + relative.as_posix())
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synchronize the self-contained Forge skill bundle with repository sources."
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="Forge repository root")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check synchronization only; exit 1 when files differ or are missing",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not is_repository_root(root):
        print(
            "This is not a Forge repository root (pyproject.toml and "
            ".agents/skills/forge/SKILL.md are required).",
            file=sys.stderr,
        )
        return 1
    if args.check:
        errors = check_bundle(root)
        if errors:
            print("Forge skill bundle check: FAILED")
            for item in errors:
                print(f"- {item}")
            return 1
        print("Forge skill bundle check: PASS")
        return 0
    changed = sync_bundle(root)
    if changed:
        print("Synchronized bundled skill files:")
        for item in changed:
            print(f"- {item}")
    else:
        print("Forge skill bundle is already synchronized.")
    errors = check_bundle(root)
    if errors:
        print("Forge skill bundle check: FAILED")
        for item in errors:
            print(f"- {item}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
