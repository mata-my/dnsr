# Contributing to dnsr

`dnsr` is licensed under Apache-2.0. See [LICENSE](LICENSE).

## Prerequisites

- Rust `1.95` or newer (edition `2024`).
- `cargo-nextest` for local test execution (`cargo install cargo-nextest --locked`).
- `cargo-deny` for dependency audit checks (`cargo install cargo-deny --locked`).

## Required local checks

Run these commands before opening a pull request:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-targets --all-features --locked
cargo nextest run -p dnsr-authoritative --features server --test dig_interop --run-ignored all --locked
cargo test --workspace --doc --locked
cargo check -p dnsr-proto --no-default-features --locked
cargo xtask check-evidence
cargo xtask verify
```

## Architecture and dependency boundaries

Read [docs/architecture/overview.md](docs/architecture/overview.md) and
[docs/architecture/dependency-rules.md](docs/architecture/dependency-rules.md)
before adding code or dependencies.

A pull request is rejected when it:

- Adds a dependency that violates the layered dependency matrix (`cargo xtask check-deps`).
- Adds empty placeholder crates without real implementation and tests.
- Uses `unsafe`, `unwrap()`, `expect()`, `panic!()`, or unchecked indexing on production paths.
- Claims RFC conformance without automated evidence in `coverage/rfc/obligations.toml`.
- Introduces proprietary dependencies, mandatory external telemetry, or non-deterministic sleeps in tests.

## Commit conventions

Use Conventional Commits:

```text
feat|fix|perf|refactor|test|docs|ci|chore(scope): concise summary
```

Pull requests merge cleanly via rebase merge.

## Agent and contributor rules

See [AGENTS.md](AGENTS.md) for the complete list of binding engineering invariants.
