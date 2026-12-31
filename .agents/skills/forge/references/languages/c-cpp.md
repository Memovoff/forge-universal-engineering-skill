# C / C++ project checks

Inspect CMake/Make/Meson files, compiler versions, dependency manifests, and CI.

Possible checks:
- Project-configured build and tests
- Compiler warnings at an appropriately strict level
- AddressSanitizer, UndefinedBehaviorSanitizer, ThreadSanitizer where supported
- clang-tidy and clang-format checks where configured
- Dependency scanners where available

Security review:
- Review buffer bounds, integer overflow, lifetime, ownership, and concurrency.
- Treat parsing, FFI, and pointer arithmetic as high-risk.
- Check format strings, unsafe temporary files, path handling, and command execution.
- Do not suppress sanitizer findings without documented justification.
