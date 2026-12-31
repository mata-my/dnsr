# Changelog

All notable changes to `dnsr` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Phase 0 workspace foundation with `dnsr-proto`, `dnsr`, `dnsr-testkit`, `dnsr-conformance`, `dnsr-bench`, and `dnsr-xtask`.
- L0 fundamental DNS types (`LabelRef`, `Label`, `NameRef`, `Name`, `Ttl`, `Serial`, `RecordType`, `RecordClass`, `ResponseCode`, `OperationCode`, `ResourceLimits`, `DecodeError`, `EncodeError`) with `no_std + alloc` support and RFC 1982 serial arithmetic.
- Deterministic testing foundations (`Clock`, `VirtualClock`, `DeterministicRng`, `EventRecorder`, `ResourceBudget`).
- Machine-readable RFC standards registry, obligation ledger, component readiness ledger, and automated conformance scoreboard checks.
- Automated crate dependency boundary enforcement via `cargo xtask check-deps`.
- GitHub Actions CI, security auditing, tag validation, release preparation, and manual release workflows.
