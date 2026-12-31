# Dependencies and software supply chain

Before adding or updating a dependency:
1. Confirm the capability is needed and not already provided.
2. Check project language/runtime compatibility.
3. Prefer established, maintained packages with clear ownership and release history.
4. Review license compatibility with the project.
5. Check known advisories using available ecosystem tools.
6. Update lockfiles only through the project's package manager and only within authorized scope.
7. Avoid unpinned floating versions in reproducible production builds.
8. Consider transitive dependency count and install scripts/native extensions.
9. Record why the dependency exists.

Never claim a package is safe solely because it has no reported advisory. Verify package identity and source when supply-chain risk is material.

## How Forge handles dependency checks

- `standard` runs a dependency audit only when dependency manifest/lockfile changes are detected (network needed; disabled by `--no-network`).
- `full` and `critical` always select the ecosystem dependency audit when the stack is supported (network permitted unless `--no-network`).
- Commands are never installs/restores/updates: Python `pip-audit`, npm/pnpm/yarn/bun audit, `dotnet list package --vulnerable --include-transitive --no-restore`, `govulncheck`, `cargo audit`.
- Missing tools are recorded as `UNAVAILABLE` (or notes in earlier profiles); network-disabled audits are `SKIPPED`. Neither is a pass.
- Python projects without a lockfile produce a note that results depend on the manifest/environment and should be compared with the deployed lockfile/runtime image.
- A passing audit covers only the advisory database and resolution environment the tool could access; it is not an SBOM or complete supply-chain review.
- Review install scripts/lifecycle hooks and lockfile diffs manually for high-risk dependency changes.
