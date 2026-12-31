# C / C++ project checks

Inspect CMake/Make/Meson files, compiler versions, dependency manifests, and CI.

Forge helper behavior:
- Build/test commands are **not auto-run**. Forge records a `SKIPPED` check explaining that the build directory, generator, flags, and target selection require project-specific review first. If no other verification runs, the audit outcome is `not_verified` with exit code `2`.
- Source is still included in architecture import analysis (quoted internal includes), static indicators, testing detection, and quality heuristics.
- Run configured builds/tests manually or add a project-specific script; report exact commands and results.

Possible checks:
- Project-configured build and tests (CMake presets, Make targets, Meson test)
- Compiler warnings at an appropriately strict level (`-Wall -Wextra -Wpedantic` or project policy)
- AddressSanitizer, UndefinedBehaviorSanitizer, ThreadSanitizer where supported
- clang-tidy and clang-format checks where configured
- Dependency scanners (e.g., OWASP Dependency-Check, OSV-Scanner) where available

Security review:
- Review buffer bounds, integer overflow, lifetime/ownership, use-after-free, format strings, and concurrency.
- Treat parsing, FFI, pointer arithmetic, and custom allocators as high-risk.
- Check unsafe temporary files, path handling, archive extraction, and command execution.
- Do not suppress sanitizer findings without documented justification.
- Treat compiler/platform compatibility claims as unverified until built on the claimed targets.
