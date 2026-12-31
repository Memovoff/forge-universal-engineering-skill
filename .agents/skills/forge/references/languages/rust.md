# Rust project checks

Inspect Cargo.toml, Cargo.lock, workspace configuration, toolchain, and CI.

Forge helper behavior:
- `cargo test --workspace` is planned for all profiles when cargo is installed; missing cargo is `UNAVAILABLE`. Build scripts execute project code — use a trusted/isolated environment.
- Full/Critical add `cargo clippy --workspace --all-targets -- -D warnings` when the clippy component is found, `cargo fmt --all -- --check` when rustfmt is found (never modifies files), and `cargo audit` when cargo-audit is installed (network may be required). Missing components/tools are recorded as `UNAVAILABLE`; disabled network is `SKIPPED`.
- Forge never runs `cargo build` explicitly, installs crates, or edits Cargo files.

Possible checks additionally:
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo audit` if installed

Security review:
- Review `unsafe` blocks and document safety invariants.
- Check FFI boundaries and input validation; avoid `unwrap`/`expect`/panic on externally triggered paths where graceful handling is required.
- Review dependency features, build scripts (`build.rs`), proc macros, secrets, and resource limits.
- Review path handling, command execution, deserialization (serde) trust boundaries, TLS configuration, and authentication/authorization logic.
