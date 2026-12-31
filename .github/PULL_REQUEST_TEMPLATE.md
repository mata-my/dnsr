## Summary

<!-- Describe what changed and why. -->

## Verification checklist

- [ ] `cargo fmt --all --check` passes locally.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings` passes locally.
- [ ] `cargo nextest run --workspace --all-targets --all-features --locked` and `cargo test --workspace --doc --locked` pass locally.
- [ ] If server or wire behavior changed, `cargo nextest run -p dnsr-authoritative --features server --test dig_interop --run-ignored all --locked` passes.
- [ ] `cargo xtask verify` passes (dependency boundaries, RFC conformance ledger, and JSON evidence schemas).
- [ ] Changes follow [AGENTS.md](../AGENTS.md) and [docs/architecture/dependency-rules.md](../docs/architecture/dependency-rules.md).
- [ ] If protocol behavior changed, `coverage/rfc/obligations.toml` is updated with test references.
