# Architecture review guidance

Use architecture analysis to ask better questions, not to claim complete understanding.

## Before changing multi-module code

1. Identify entrypoints and the modules on the path you will change.
2. Inspect resolved import edges and dependents of the touched modules. A change in a high fan-in module affects many callers.
3. Look for cycles involving the touched area; cycles make ownership, testing, and initialization order harder.
4. Check layering signals (UI → data, data/service → API/UI) only as review prompts. Confirm against actual code and framework conventions.
5. Treat `unresolved_specifiers`, `parse_warnings`, skipped depth, and truncation as blind spots. Read the code where the graph is incomplete.

If the toolkit helpers are available:

```bash
python scripts/forge_architecture.py --root . --depth full
python scripts/forge_architecture.py --root . --mermaid
python scripts/forge_regression.py --root . --base <rev>
```

## What the signals mean

- **Cycles**: strongly connected import components. Could be legitimate in tightly coupled packages, but usually worth breaking at a clear boundary.
- **Hotspots**: modules with high fan-in/fan-out above a size-relative threshold. High fan-in suggests shared contracts need compatibility care; high fan-out suggests the module may coordinate too much.
- **Failure points**: articulation points in the import graph. Removing or breaking such a module affects multiple parts of the graph; interpret alongside runtime behaviour.
- **Orphans / not-imported modules**: could be entrypoints, dynamically loaded plugins, scripts, or dead code. Confirm before deleting.
- **Layering signals**: path-based hints only. Verify actual responsibilities; do not report them as confirmed violations without code evidence.

## Regression mapping

Use changed files, direct/transitive dependents, affected tests, and integration impacts to choose verification:

- Re-run focused tests for changed and directly dependent modules.
- Re-run broader/integration/E2E tests when entrypoints, shared modules, infrastructure, dependencies, or migrations change.
- Review auth/authorization/API paths manually when `security-sensitive` categories are present.
- When Git is unavailable or a clean working tree hides branch commits, pass `--base` or state that change impact was not assessed.
- Never claim "no regressions" merely because affected-test mapping is small.

## Honest reporting

- Static import graphs are not runtime call graphs; dynamic imports, DI, framework routing, and aliases may be missing.
- Directory structure is not architecture.
- Report cycles/hotspots/layering signals as findings to review, with file paths, and note the heuristic confidence.
