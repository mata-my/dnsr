# Enterprise DNS Example

This directory provides a runnable starter config for deploying `dnsrd` with local authoritative zones, split-horizon forwarding, policy filtering, and automatic recovery.

## Files

- `dnsrd.toml`: main config with a local authoritative zone, named upstream groups (`external_upstreams` and `internal_directory`), conditional forwarding for `ad.corp.example.`, separated `restricted` and `standard` profiles with independent cache partitions, `authoritative_only` admission for unmatched clients, rollback-safe SOA serial auto-bumping, privacy-redacted observability defaults, and last-known-good persistence.
- `corp.example.zone`: sample authoritative zone containing `SOA`, `NS`, `A`, `AAAA`, `MX`, and `TXT` records.
- `blocklist.rpz`: sample Response Policy Zone blocklist with a `rpz-passthru.` allowlist exception.

## Quickstart

Validate the config, zone file, and RPZ rules without binding sockets:

```sh
dnsrd --config examples/enterprise/dnsrd.toml --check
```

Start the daemon with an explicit last-known-good bundle path (takes precedence over `lkg_state_path` in TOML) and an environment-supplied bearer token (never saved in the recovery bundle):

```sh
DNSR_ADMIN_AUTH_TOKEN="replace-with-random-token" \
  dnsrd --config examples/enterprise/dnsrd.toml --lkg-path /var/lib/dnsr/dnsrd-lkg.toml
```

Query the local authoritative zone:

```sh
dnsr query www.corp.example. --server 127.0.0.1 --port 5353 --type A
dig @127.0.0.1 -p 5353 www.corp.example A
```

Check health, readiness, and authenticated Prometheus metrics:

```sh
curl -s http://127.0.0.1:8080/readyz
curl -s http://127.0.0.1:8080/healthz
curl -s -H "Authorization: Bearer replace-with-random-token" http://127.0.0.1:8080/metrics
```

Reload zones, RPZ rules, profiles, or forwarding config atomically without dropping listeners:

```sh
kill -HUP <dnsrd-pid>
```

Replace the example upstream addresses, listener ports, and client CIDR ranges before deploying to production.
