# ADR 0003: Standards conformance ledger and public scoreboards

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

DNS interoperability spans dozens of RFCs with subtle errata and role-specific requirements. Informal claims of RFC compliance hide unsupported edge cases and drift as code evolves.

## Decision

1. Maintain machine-readable TOML ledgers in `coverage/rfc/registry.toml`, `coverage/rfc/obligations.toml`, and `coverage/capabilities/readiness.toml`.
2. Assign each tracked RFC obligation a stable identifier (`DNSR-<AREA>-<NNN>`), role, requirement level (`required` or `optional`), status, and explicit evidence links.
3. Calculate verified coverage with unsupported applicable obligations included in the denominator, reporting `required` and `optional` obligations separately.
4. Validate ledger integrity in CI via `cargo xtask check-ledger` (rejecting duplicate IDs, unknown RFC references, and `verified` entries that lack evidence) and validate referenced JSON evidence files via `cargo xtask check-evidence` (enforcing schema v1 fields, passing outcome, and matching obligation cross-references).

## Consequences

- Public scoreboards reflect verifiable repository state rather than aspirational claims.
- Gaps remain explicit until tests and interoperability evidence pass.
