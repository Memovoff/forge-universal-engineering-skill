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
