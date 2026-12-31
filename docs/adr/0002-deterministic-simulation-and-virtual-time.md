# ADR 0002: Deterministic simulation and virtual time

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

DNS TTL expiration, negative caching, DNSSEC signature validity windows, SOA refresh/retry/expiry timers, request coalescing, and failover logic are notoriously flaky when tested against real wall clocks and live internet resolvers.

## Decision

1. Provide `dnsr-testkit` as a first-class public crate defining deterministic time (`Clock`, `VirtualClock`), seeded pseudo-random generation (`DeterministicRng`), structured event recording (`EventRecorder`), and resource budget accounting (`ResourceBudget`).
2. Design core state machines across caching, DNSSEC, transfers, forwarding, and recursive resolution to accept injected clock and transport contracts rather than reading system clocks or opening real sockets directly.
3. Prohibit fixed wall-clock sleeps and public internet dependencies in deterministic test suites.

## Consequences

- Expiration, timer wrap-around, and failover scenarios execute in milliseconds with bit-identical repeatability.
- Production engines remain testable without test-only shortcuts inside production algorithms.
