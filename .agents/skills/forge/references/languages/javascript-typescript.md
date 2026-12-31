# JavaScript / TypeScript project checks

Inspect `package.json`, lockfiles, workspace configuration, tsconfig, and CI. Use the repository's package manager (Forge detects pnpm/yarn/bun lockfiles, otherwise npm, and resolves the full executable path for cross-platform execution).

Forge helper behavior:
- Tests: runs the declared `test` script through the detected manager. Quick/Standard run it only when test files are detected; Full/Critical also run a declared test script when no test files were detected. If no test script exists, records `SKIPPED` with a reason.
- Lint: runs the declared `lint` script when present.
- Typecheck: runs the declared `typecheck` script; otherwise, when `tsconfig.json` exists, runs local (`node_modules/typescript/bin/tsc`) or global `tsc --noEmit`. Quick omits typecheck; missing tsc in Standard/Full is recorded as `UNAVAILABLE`/gap.
- Dependencies: `npm audit --omit=dev`, `pnpm audit --prod`, `yarn audit --groups dependencies` (version syntax varies), or `bun audit` when a lockfile exists and policy permits network.
- Forge never installs dependencies, runs `npm install`, or restores packages. If `node_modules` is absent, commands may fail — that failure is recorded as evidence.

Security review:
- Validate and authorize on the server; client-side checks are not authorization.
- Avoid unsafe DOM sinks (`dangerouslySetInnerHTML`, `innerHTML`) and review HTML rendering/sanitization.
- Treat URLs, redirects, file uploads, and deserialization as trust boundaries; review SSRF.
- Avoid `eval`, `new Function`, and dynamic code generation with untrusted values.
- Protect secrets from frontend bundles and logs.
- Review prototype pollution, path traversal, CSRF, and dependency lifecycle scripts where relevant.
- Use secure cookie/session settings and explicit CORS policy (avoid wildcard with credentials).

Possible project commands when available: `npm run test`, `npm run lint`, `npm run typecheck`, package manager audit. Do not assume npm when the project uses pnpm, yarn, or bun.
