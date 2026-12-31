# JavaScript / TypeScript project checks

Inspect `package.json`, lockfiles, workspace configuration, tsconfig, and CI. Use the repository's package manager.

Possible checks:
- Tests: project-defined `test` script
- Lint: project-defined `lint` script
- Types: `tsc --noEmit` when configured
- Dependencies: the matching package manager's audit command

Security review:
- Validate and authorize on the server; client-side checks are not authorization.
- Avoid unsafe DOM sinks and review HTML rendering.
- Treat URLs, redirects, file uploads, and deserialization as trust boundaries.
- Avoid `eval`, `Function`, and dynamic code generation with untrusted values.
- Protect secrets from frontend bundles and logs.
- Review prototype pollution, path traversal, SSRF, CSRF, and dependency lifecycle scripts where relevant.
- Use secure cookie/session settings and explicit CORS policy.

Do not assume `npm` if the project uses pnpm, yarn, or bun.
