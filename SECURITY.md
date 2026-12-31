# Security Policy

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub Security Advisories at:

`https://github.com/mata-my/dnsr/security/advisories/new`

Do not open a public GitHub issue for an unpatched vulnerability.

Include in your report:

- Affected crate, version, or commit SHA.
- Reproduction steps, wire packet hex dump, or zone fixture.
- Observed impact (panic, memory exhaustion, cache poisoning, DNSSEC downgrade, isolation bypass).
- Suggested mitigation, if known.

## Response timeline

| Milestone | Target |
|---|---|
| Initial acknowledgement | 72 hours |
| Triage and severity assessment | 7 days |
| Coordinated disclosure window | 90 days (or earlier on mutual agreement) |

## Security engineering invariants

`dnsr` enforces strict memory and protocol safety defaults across the workspace:

- `unsafe` code is forbidden by default (`#![forbid(unsafe_code)]` via workspace lints).
- `unwrap()`, `expect()`, `panic!()`, and unchecked indexing are denied on production paths.
- Every wire decoder and network parser enforces explicit `ResourceLimits`.
- Cryptographic primitives come exclusively from audited third-party providers.
- Secrets carry redacted `Debug` implementations and never enter logs or snapshots.
- No default public recursive resolver or unauthenticated remote admin surface.

## Supported versions

Pre-1.0 releases receive security fixes on the latest minor release line (`0.x`).
Supported release lines and security maintenance guarantees expand upon `v1.0.0`.
