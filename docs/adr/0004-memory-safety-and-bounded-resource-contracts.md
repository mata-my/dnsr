# ADR 0004: Memory safety and bounded resource contracts

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

DNS parsers and servers process untrusted packets from the public internet at high rates. Unbounded pointer decompression, unchecked slice indexing, integer overflow, or panic-on-malformed-input create immediate denial-of-service vectors.

## Decision

1. Forbid `unsafe` code at the workspace lint level (`unsafe_code = "forbid"`). Any future exception requires a dedicated ADR, isolated module, and independent safety audit.
2. Deny `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, and `unimplemented` via `[workspace.lints.clippy]` across all production code.
3. Require explicit `ResourceLimits` (message size, compression pointer hops, label and name lengths, section record counts) on all wire parsing and encoding operations.
4. Use audited cryptographic libraries exclusively for DNSSEC, TSIG, and TLS. Never implement cryptographic primitives from scratch.

## Consequences

- Malformed external packets yield typed `DecodeError` / `EncodeError` values instead of process aborts.
- Compile-time lints prevent regressions across all crates automatically.
