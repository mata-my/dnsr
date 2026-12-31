## Summary

<!-- Describe what changed and why. -->

## Verification checklist

- [ ] `cargo fmt --all --check` passes locally.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` passes locally.
- [ ] `cargo nextest run --workspace --all-targets` and `cargo test --workspace --doc` pass locally.
- [ ] `cargo xtask verify` passes (dependency boundaries and RFC conformance ledger).
- [ ] Changes follow [AGENTS.md](AGENTS.md) and [docs/architecture/dependency-rules.md](docs/architecture/dependency-rules.md).
- [ ] If protocol behavior changed, `coverage/rfc/obligations.toml` is updated with test references.
