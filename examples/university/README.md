# University Campus DNS Example

This directory provides a runnable starter configuration for a university campus deployment using `dnsrd`.

## Files

- `dnsrd.toml`: main server config with local authoritative zone, two named upstream groups (`campus_external` and `internal_ad`), conditional forwarding for `ad.campus.edu.my.`, separated `students` and `staff` profiles with independent cache partitions, `authoritative_only` admission for unmatched clients, privacy-preserving observability defaults, and last-known-good persistence.
- `campus.edu.my.zone`: sample authoritative zone containing `SOA`, `NS`, `A`, `AAAA`, `MX`, and `TXT` records.
- `student-block.rpz`: sample student-network Response Policy Zone blocklist with a `rpz-passthru.` exception.

## Quickstart

Validate the config, zone file, and RPZ rules without binding sockets:

```sh
dnsrd --config examples/university/dnsrd.toml --check
```

Start the daemon with an external last-known-good bundle path and an environment-supplied bearer token (never stored in the recovery bundle):

```sh
DNSR_ADMIN_AUTH_TOKEN="replace-with-random-token" \
  dnsrd --config examples/university/dnsrd.toml --lkg-path /var/lib/dnsr/dnsrd-lkg.toml
```

Query the local authoritative zone:

```sh
dnsr query www.campus.edu.my. --server 127.0.0.1 --port 5353 --type A
dig @127.0.0.1 -p 5353 www.campus.edu.my A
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

Adjust listener ports, upstream IP addresses, and client CIDR ranges before deploying to production.
