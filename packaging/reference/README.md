# Reference Implementation Interoperability Environments

Differential interoperability and benchmark comparisons run against pinned, isolated open-source DNS implementations.

## Target reference matrix

| Reference | Roles compared |
|---|---|
| BIND 9 | Authoritative, Recursive, Transfer, DNSSEC |
| Knot DNS | Authoritative, Transfer, DNSSEC |
| NSD | Authoritative, Transfer, Signed serving |
| PowerDNS Authoritative | Authoritative, Transfer, DNSSEC |
| PowerDNS Recursor | Recursive, DNSSEC, Policy |
| Unbound | Recursive, DNSSEC |
| Knot Resolver | Recursive, DNSSEC |
| Hickory DNS | Library, Authoritative, Recursive, Encrypted transport |
| NLnet Labs `domain` | Protocol library, Zone parsing |
| `dnsdist` | DNS traffic proxy |

## Rules

- Pin exact container image digests and upstream package versions for every recorded interoperability or benchmark run.
- Normalize permissible DNS differences (RRset order, equivalent case, wire compression layout, TTL decay tolerances).
- Resolve implementation disagreements strictly against the governing RFC and errata. Majority agreement is never sufficient evidence.
