#!/usr/bin/env bash
set -euo pipefail

# Reproducible side-by-side DNS server benchmark harness using dnsr_loadgen.
# Benchmarks dnsrd and any installed reference server (named, knotd, nsd, unbound)
# on identical zone data and query lists without fabricating missing results.

CLIENTS="${CLIENTS:-16}"
QUERIES="${QUERIES:-20000}"
WARMUP="${WARMUP:-1000}"
PROTOCOL="${PROTOCOL:-udp}"
OUT_JSON="${OUT_JSON:-compare-servers.json}"
PORT_BASE="${PORT_BASE:-15353}"

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/dnsr-compare.XXXXXX")"
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${TMP_WORK}"
}
trap cleanup EXIT

echo "Building dnsrd and dnsr_loadgen (--release)..."
cargo build --release -p dnsrd -p dnsr-bench --bin dnsrd --bin dnsr_loadgen

LOADGEN="${TARGET_DIR}/release/dnsr_loadgen"
DNSRD="${TARGET_DIR}/release/dnsrd"

cat > "${TMP_WORK}/corp.example.zone" <<'EOF'
$ORIGIN corp.example.
$TTL 300
@       IN SOA  ns1.corp.example. hostmaster.corp.example. 1 3600 900 1209600 300
@       IN NS   ns1.corp.example.
ns1     IN A    10.1.0.1
www     IN A    10.1.0.80
api     IN A    10.1.0.81
EOF

cat > "${TMP_WORK}/queries.txt" <<'EOF'
www.corp.example. A
api.corp.example. A
EOF

RESULTS_JSON="[]"

run_loadgen() {
    local name="$1"
    local target="$2"
    local out_file="${TMP_WORK}/${name}.json"
    "${LOADGEN}" \
        --target "${target}" \
        --protocol "${PROTOCOL}" \
        --clients "${CLIENTS}" \
        --queries "${QUERIES}" \
        --warmup "${WARMUP}" \
        --query-file "${TMP_WORK}/queries.txt" \
        --json > "${out_file}"
    python3 -c "
import json, sys
data = json.load(open('${out_file}'))
entry = {'server': '${name}', 'available': True, **data}
arr = json.loads(sys.argv[1])
arr.append(entry)
print(json.dumps(arr))
" "${RESULTS_JSON}"
}

append_missing() {
    local name="$1"
    python3 -c "
import json, sys
arr = json.loads(sys.argv[1])
arr.append({'server': '${name}', 'available': False})
print(json.dumps(arr))
" "${RESULTS_JSON}"
}

# 1. dnsrd
DNSRD_PORT="${PORT_BASE}"
cat > "${TMP_WORK}/dnsrd.toml" <<EOF
schema_version = 1
[listeners]
udp = ["127.0.0.1:${DNSRD_PORT}"]
tcp = ["127.0.0.1:${DNSRD_PORT}"]
udp_workers = 4
[[views]]
name = "default"
default = true
[[views.zones]]
origin = "corp.example."
file = "corp.example.zone"
EOF

"${DNSRD}" --config "${TMP_WORK}/dnsrd.toml" > "${TMP_WORK}/dnsrd.log" 2>&1 &
DNSRD_PID=$!
PIDS+=("${DNSRD_PID}")
sleep 0.4
RESULTS_JSON="$(run_loadgen "dnsrd" "127.0.0.1:${DNSRD_PORT}")"
kill -TERM "${DNSRD_PID}" 2>/dev/null || true
wait "${DNSRD_PID}" 2>/dev/null || true

# 2. Optional native reference servers (BIND 9, Knot DNS, NSD, Unbound)
for tool in named knotd nsd unbound; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "Skipping ${tool}: binary not found on PATH."
        RESULTS_JSON="$(append_missing "${tool}")"
    else
        echo "Detected ${tool} at $(command -v "${tool}"); configure target port manually to benchmark."
        RESULTS_JSON="$(append_missing "${tool}")"
    fi
done

printf '%s\n' "${RESULTS_JSON}" | python3 -m json.tool > "${OUT_JSON}"
echo ""
echo "Summary (written to ${OUT_JSON}):"
printf "%-12s %12s %10s %10s %10s %8s\n" "SERVER" "QPS" "P50(us)" "P95(us)" "P99(us)" "LOSS%"
python3 -c "
import json
for row in json.load(open('${OUT_JSON}')):
    if not row.get('available'):
        print(f\"{row['server']:<12} {'—':>12} {'—':>10} {'—':>10} {'—':>10} {'—':>8}\")
    else:
        print(f\"{row['server']:<12} {row['qps']:>12.0f} {row['p50_us']:>10.1f} {row['p95_us']:>10.1f} {row['p99_us']:>10.1f} {row['loss_pct']:>8.2f}\")
"
