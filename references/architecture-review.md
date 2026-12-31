# Architecture and Regression Intelligence

`scripts/forge_architecture.py` and `scripts/forge_regression.py` provide bounded, read-only structural analysis. They inform review; they do not prove runtime architecture.

## Architecture graph construction

`analyze_architecture(root, depth="light"|"full")` walks source files (up to 3,000 files, 512 KiB each, no symlinks, skipping dependency/build directories) and builds a directed import graph:

| Language | Extraction | Resolution |
|---|---|---|
| Python | `ast` import statements; syntax errors become `parse_warnings` | package module map, relative imports, `src/`/`lib/`/`python/` prefix stripped |
| JavaScript/TypeScript | static `import`/`export ... from`, `require(...)`, dynamic `import(...)` | relative paths with extension and `index` candidates; `.js`→`.ts/.tsx/.jsx` fallback |
| Go | `import` and `import (...)` blocks | module path from `go.mod` to package directory files |
| Rust | `mod x;` and `use ...;` | sibling `x.rs` / `x/mod.rs`, `crate::`, `self::`, `super::` |
| Java | `package`, `import` | package→file/class map, wildcard package imports |
| C# | `namespace`, `using` | namespace→declaring files |
| C/C++ | quoted `#include "..."` | relative, project root, `include/`, `src/` |

Outputs:

- `summary` — modules (production/test), edges, languages, layers, cycles, entrypoints, external packages, unresolved specifiers, parse warnings.
- `entrypoints` — Python `__main__`/conventional names, JS/TS routes/pages/conventional names/package `main`/`bin`, Go `package main` + `func main`, Rust `main.rs`/`src/bin`, Java `static void main`, C# `Main`/`Program.cs`, C/C++ `int main`.
- `graph` — nodes (`id`, language, LOC, layer, entrypoint, test) and edges (`source`, `target`, kind, line); edge output capped at 10,000 with a flag.
- `cycles` — strongly connected components (Tarjan/Kosaraju) with size > 1 or self-loop.
- `hotspots` (full only) — production modules exceeding fan-in threshold `max(3, ceil(production_modules * 0.1))` or fan-out threshold `max(6, 2 * fan-in threshold)`, scored and capped.
- `failure_points` (full only) — articulation points of the undirected production import graph, ordered by fan-in.
- `orphans` (full only) — production non-entrypoint modules with zero resolved importers (`isolated` when also zero outgoing edges; `not-imported` otherwise).
- `boundary_signals` (full only, low confidence) — UI→data direct imports, data→UI/API inversion, service→UI/API inversion, infrastructure/CLI→UI imports.
- `external_packages`, `unresolved_specifiers`, `parse_warnings`, `limitations`.

`light` depth skips hotspots, failure points, orphans, and boundary signals and records them in `skipped_analyses`.

`to_mermaid(report, max_nodes=80)` renders a bounded Mermaid flowchart; `forge_architecture.py --mermaid` prints it.

## Regression analysis

`inspect_changes(root, base=None, include_history=False)` is read-only Git inspection:

- Without `--base`: working tree changes vs `HEAD` via `status --porcelain=v1 -z` (includes staged, unstaged, untracked, deleted). Unborn repositories list staged/untracked files.
- With `--base <rev>`: `git diff --name-status -z --no-renames <base> --` plus untracked files from status. Invalid revisions produce `available: false` with the Git error.
- When `root` is a subdirectory of a repository, paths are mapped to project-relative paths and files outside the project are ignored.
- Changed files get categories: `source`, `tests`, `docs`, `dependencies`, `config`, `infra`, `security-sensitive`, `other`.
- Preliminary regression risk: docs/tests-only → low; security-sensitive paths → high (critical for broad/cross-cutting changes >20 files, dependency+source, or migration+source); lockfile → high; manifest → medium; infra → high; source → medium (high >20 files); config → medium.
- Numstat insertions/deletions cover tracked text diffs only; binary flag recorded.
- `attach_churn` adds top 10 paths from the last 200 commits for the project path (read-only, bounded).

`enrich_with_architecture(changes, architecture, context)` adds:

- `changed_modules` (non-test nodes among changed files);
- `direct_dependents` and `transitive_dependents` (up to 2 reverse-edge hops, non-test);
- `affected_tests` — test nodes importing changed/dependent modules or matching module stems, plus changed test files;
- `integration_impacts` — infrastructure, dependencies, configuration, data migration, entrypoints, interface/authorization surface, shared modules, tests;
- updated regression risk (escalated for shared modules with ≥5 importers, dependents, >20 affected modules);
- `recommended_verification` actions with reasons.

## Interpretation limits

- Static import extraction does not resolve dynamic imports, dependency injection, framework routing/DI containers, monorepo path aliases (e.g. `@/...` is reported unresolved), generated code, or runtime reflection.
- Directory-based layer labels are heuristics; `boundary_signals` are low-confidence prompts, not confirmed architecture violations.
- Hotspot/articulation thresholds are heuristics; a central module is not automatically defective.
- A clean graph or no cycles does not prove good architecture.
- Regression risk and affected-test mapping are approximations; use them to prioritise tests, not to skip the full suite when risk is high.
- Churn is a review signal from recent commits, not a defect measure.
