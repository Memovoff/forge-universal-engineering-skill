# Rust project checks

Inspect Cargo.toml, Cargo.lock, workspace configuration, toolchain, and CI.

Possible checks:
- `cargo test --workspace`
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo audit` if installed

Security review:
- Review unsafe blocks and document invariants.
- Check FFI boundaries and input validation.
- Avoid panic paths in externally-triggered operations where graceful handling is required.
- Review dependency features, build scripts, secrets, and resource limits.
