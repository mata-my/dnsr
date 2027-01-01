#!/usr/bin/env bash
set -euo pipefail

# Reproducible, apples-to-apples comparative DNS server benchmark runner.
# Compares dnsrd against BIND 9 (named), Knot DNS (knotd), NSD (nsd), and
# Unbound (unbound) on identical generated zone data and query workloads using
# dnsperf (with dnsr_loadgen fallback if dnsperf is not installed).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

WORKERS="${WORKERS:-4}"
REPS="${REPS:-3}"
UDP_DURATION="${UDP_DURATION:-10}"
UDP_CLIENTS="${UDP_CLIENTS:-16}"
UDP_THREADS="${UDP_THREADS:-4}"
TCP_DURATION="${TCP_DURATION:-5}"
TCP_CLIENTS="${TCP_CLIENTS:-8}"
TCP_THREADS="${TCP_THREADS:-2}"
WARMUP_DURATION="${WARMUP_DURATION:-2}"
LOADGEN_QUERIES_UDP="${LOADGEN_QUERIES_UDP:-50000}"
LOADGEN_QUERIES_TCP="${LOADGEN_QUERIES_TCP:-20000}"
LOADGEN_WARMUP="${LOADGEN_WARMUP:-2000}"
ZONE_RECORDS="${ZONE_RECORDS:-1000}"
PORT_BASE="${PORT_BASE:-15351}"
OUT_JSON="${OUT_JSON:-compare-servers.json}"
TOOL_MODE="${TOOL_MODE:-auto}"
BENCH_MODE="${BENCH_MODE:-equal_cpu}"
SERVER_CPUSET="${SERVER_CPUSET:-0-3}"
CLIENT_CPUSET="${CLIENT_CPUSET:-4-15}"
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: benchmarks/compare_servers.sh [OPTIONS]

Options:
  --out, --output <PATH> Write structured JSON results to PATH (default: compare-servers.json)
  --tool auto|dnsperf|dnsr_loadgen
                         Load generator selection (default: auto; prefers dnsperf)
  --mode equal_cpu|unrestricted
                         CPU pinning mode (default: equal_cpu via taskset)
  --server-cpuset <SET>  CPU set for all servers in equal_cpu mode (default: 0-3)
  --client-cpuset <SET>  CPU set for load generator in equal_cpu mode (default: 4-15)
  --workers <N>          Server worker count for all servers (default: 4)
  --reps <N>             Alternating timed repetitions per workload (default: 3)
  --udp-duration <SEC>   dnsperf UDP timed duration per rep (default: 10)
  --tcp-duration <SEC>   dnsperf TCP timed duration per rep (default: 5)
  --warmup-duration <S>  dnsperf warmup duration per server (default: 2)
  --port-base <PORT>     First loopback port to bind (uses PORT..PORT+6, default: 15351)
  --skip-build           Skip cargo release build if binaries already exist
  -h, --help             Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out|--output|-o) OUT_JSON="$2"; shift 2 ;;
        --tool) TOOL_MODE="$2"; shift 2 ;;
        --mode) BENCH_MODE="$2"; shift 2 ;;
        --server-cpuset) SERVER_CPUSET="$2"; shift 2 ;;
        --client-cpuset) CLIENT_CPUSET="$2"; shift 2 ;;
        --workers) WORKERS="$2"; shift 2 ;;
        --reps) REPS="$2"; shift 2 ;;
        --udp-duration) UDP_DURATION="$2"; shift 2 ;;
        --tcp-duration) TCP_DURATION="$2"; shift 2 ;;
        --warmup-duration) WARMUP_DURATION="$2"; shift 2 ;;
        --port-base) PORT_BASE="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

SERVER_CMD_PREFIX=()
CLIENT_CMD_PREFIX=()
case "${BENCH_MODE}" in
    equal_cpu)
        if ! command -v taskset >/dev/null 2>&1; then
            echo "ERROR: BENCH_MODE=equal_cpu requires taskset on PATH" >&2
            exit 1
        fi
        SERVER_CMD_PREFIX=(taskset -c "${SERVER_CPUSET}")
        CLIENT_CMD_PREFIX=(taskset -c "${CLIENT_CPUSET}")
        ;;
    unrestricted)
        ;;
    *)
        echo "ERROR: invalid --mode value '${BENCH_MODE}' (expected equal_cpu or unrestricted)" >&2
        exit 2
        ;;
esac

case "${TOOL_MODE}" in
    auto)
        if command -v dnsperf >/dev/null 2>&1; then
            LOAD_TOOL="dnsperf"
        else
            LOAD_TOOL="dnsr_loadgen"
        fi
        ;;
    dnsperf|dnsr_loadgen)
        LOAD_TOOL="${TOOL_MODE}"
        ;;
    *)
        echo "ERROR: invalid --tool value '${TOOL_MODE}' (expected auto, dnsperf, or dnsr_loadgen)" >&2
        exit 2
        ;;
esac

if ! command -v dig >/dev/null 2>&1; then
    echo "ERROR: dig is required for pre-flight correctness checks" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required for stats aggregation and JSON output" >&2
    exit 1
fi
if [[ "${LOAD_TOOL}" == "dnsperf" ]] && ! command -v dnsperf >/dev/null 2>&1; then
    echo "ERROR: --tool dnsperf requested, but dnsperf is not on PATH" >&2
    exit 1
fi

if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    TARGET_DIR="${CARGO_TARGET_DIR}"
else
    TARGET_DIR="${ROOT_DIR}/target"
fi

if [[ -n "${TMPDIR:-}" ]]; then
    BASE_TMP="${TMPDIR}"
elif [[ -d /mnt/tmp && -w /mnt/tmp ]]; then
    BASE_TMP="/mnt/tmp"
else
    BASE_TMP="/tmp"
fi

TMP_WORK="${BASE_TMP}/dnsr-compare-$$"
BIND_WORK="${BIND_WORKDIR:-${TMP_WORK}/bind}"
UNBOUND_WORK="${UNBOUND_WORKDIR:-${TMP_WORK}/unbound}"
mkdir -p "${TMP_WORK}"/{knot/db,knot/timers,knot/journal,knot/kasp,nsd,raw} "${BIND_WORK}" "${UNBOUND_WORK}"

declare -A SERVER_PIDS=()
declare -A SERVER_LOGS=()
declare -A SERVER_PORTS=()

kill_tree() {
    local pid="$1"
    if [[ -z "${pid}" ]] || ! kill -0 "${pid}" 2>/dev/null; then
        return 0
    fi
    local children
    children="$(pgrep -P "${pid}" 2>/dev/null || true)"
    for c in ${children}; do
        kill_tree "${c}"
    done
    kill -TERM "${pid}" 2>/dev/null || true
}

wait_stop_tree() {
    local pid="$1"
    if [[ -z "${pid}" ]]; then
        return 0
    fi
    local i
    for i in $(seq 1 20); do
        if ! kill -0 "${pid}" 2>/dev/null; then
            wait "${pid}" 2>/dev/null || true
            return 0
        fi
        sleep 0.1
    done
    local children
    children="$(pgrep -P "${pid}" 2>/dev/null || true)"
    for c in ${children}; do
        kill -KILL "${c}" 2>/dev/null || true
    done
    kill -KILL "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
}

stop_server() {
    local name="$1"
    local pid="${SERVER_PIDS[$name]:-}"
    if [[ -n "${pid}" ]]; then
        kill_tree "${pid}"
        wait_stop_tree "${pid}"
        unset 'SERVER_PIDS[$name]'
    fi
}

cleanup() {
    local name
    for name in "${!SERVER_PIDS[@]}"; do
        stop_server "${name}"
    done
    rm -f "${BIND_WORK}/named.conf" "${BIND_WORK}/named.log" "${BIND_WORK}/named.pid" \
        "${BIND_WORK}/session.key" "${BIND_WORK}/named_dump.db" "${BIND_WORK}/named.stats" \
        "${BIND_WORK}/named.memstats" "${BIND_WORK}/bench.example.zone"
    rm -f "${UNBOUND_WORK}/unbound.conf" "${UNBOUND_WORK}/unbound.log" \
        "${UNBOUND_WORK}/unbound-stdout.log" "${UNBOUND_WORK}/unbound.pid"
    rm -rf "${TMP_WORK}"
}
trap cleanup EXIT INT TERM

# Sum VmHWM (KiB) across process tree (handles both threaded servers and forked NSD workers).
tree_vmhwm_kib() {
    local root_pid="$1"
    python3 - "${root_pid}" <<'PY'
import os, sys

def collect(pid, seen):
    if pid in seen:
        return
    seen.add(pid)
    try:
        for entry in os.listdir(f"/proc/{pid}/task"):
            ch_path = f"/proc/{pid}/task/{entry}/children"
            if os.path.exists(ch_path):
                with open(ch_path, "r") as f:
                    for tok in f.read().split():
                        if tok.isdigit():
                            collect(int(tok), seen)
    except OSError:
        pass

def vmhwm(pid):
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1])
    except OSError:
        pass
    return 0

root = int(sys.argv[1])
pids = set()
collect(root, pids)
print(sum(vmhwm(p) for p in pids))
PY
}

# Sum Pss (KiB) from /proc/<pid>/smaps_rollup across process tree; prints empty on permission error.
tree_pss_kib() {
    local root_pid="$1"
    python3 - "${root_pid}" <<'PY'
import os, sys

def collect(pid, seen):
    if pid in seen:
        return
    seen.add(pid)
    try:
        for entry in os.listdir(f"/proc/{pid}/task"):
            ch_path = f"/proc/{pid}/task/{entry}/children"
            if os.path.exists(ch_path):
                with open(ch_path, "r") as f:
                    for tok in f.read().split():
                        if tok.isdigit():
                            collect(int(tok), seen)
    except OSError:
        pass

def pss(pid):
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r") as f:
            for line in f:
                if line.startswith("Pss:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1])
    except PermissionError:
        return None
    except OSError:
        return 0
    return 0

root = int(sys.argv[1])
pids = set()
collect(root, pids)
total = 0
any_readable = False
for p in pids:
    val = pss(p)
    if val is None:
        print("")
        sys.exit(0)
    total += val
    any_readable = True
print(total if any_readable else "")
PY
}

# Sum user+system CPU seconds across process tree using /proc/<pid>/stat.
tree_cpu_secs() {
    local root_pid="$1"
    python3 - "${root_pid}" <<'PY'
import os, sys

def collect(pid, seen):
    if pid in seen:
        return
    seen.add(pid)
    try:
        for entry in os.listdir(f"/proc/{pid}/task"):
            ch_path = f"/proc/{pid}/task/{entry}/children"
            if os.path.exists(ch_path):
                with open(ch_path, "r") as f:
                    for tok in f.read().split():
                        if tok.isdigit():
                            collect(int(tok), seen)
    except OSError:
        pass

clk = os.sysconf("SC_CLK_TCK")
def cpu_secs(pid):
    try:
        with open(f"/proc/{pid}/stat", "r") as f:
            raw = f.read()
        rparen = raw.rfind(")")
        if rparen < 0:
            return 0.0
        fields = raw[rparen + 2:].split()
        # After comm (field 2), index 11 is utime (field 14), index 12 is stime (field 15).
        if len(fields) > 12:
            return (int(fields[11]) + int(fields[12])) / clk
    except (OSError, ValueError):
        pass
    return 0.0

root = int(sys.argv[1])
pids = set()
collect(root, pids)
print(f"{sum(cpu_secs(p) for p in pids):.6f}")
PY
}

# Build dnsrd and (when needed) dnsr_loadgen.
DNSRD_BIN="${TARGET_DIR}/release/dnsrd"
LOADGEN_BIN="${TARGET_DIR}/release/dnsr_loadgen"
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    if [[ "${LOAD_TOOL}" == "dnsr_loadgen" ]]; then
        echo "Building dnsrd and dnsr_loadgen (--release)..."
        cargo build --release --manifest-path "${ROOT_DIR}/Cargo.toml" \
            -p dnsrd -p dnsr-bench --bin dnsrd --bin dnsr_loadgen
    else
        echo "Building dnsrd (--release)..."
        cargo build --release --manifest-path "${ROOT_DIR}/Cargo.toml" \
            -p dnsrd --bin dnsrd
    fi
fi

if [[ ! -x "${DNSRD_BIN}" ]]; then
    echo "ERROR: dnsrd binary not found at ${DNSRD_BIN}" >&2
    exit 1
fi
if [[ "${LOAD_TOOL}" == "dnsr_loadgen" && ! -x "${LOADGEN_BIN}" ]]; then
    echo "ERROR: dnsr_loadgen binary not found at ${LOADGEN_BIN}" >&2
    exit 1
fi

# Generate identical 1,000-record bench.example. zone and query list.
ZONE_FILE="${TMP_WORK}/bench.example.zone"
QUERY_FILE="${TMP_WORK}/queries.txt"
python3 - "${ZONE_FILE}" "${QUERY_FILE}" "${ZONE_RECORDS}" <<'PY'
import sys

zone_path, query_path, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(zone_path, "w") as zf, open(query_path, "w") as qf:
    zf.write("$ORIGIN bench.example.\n")
    zf.write("$TTL 300\n")
    zf.write("@       IN SOA  ns1.bench.example. hostmaster.bench.example. 1 3600 900 1209600 300\n")
    zf.write("@       IN NS   ns1.bench.example.\n")
    zf.write("ns1     IN A    192.0.2.1\n")
    for i in range(count):
        if i == 0:
            ip = "192.0.2.10"
        else:
            ip = f"10.10.{(i // 256) % 256}.{i % 256}"
        zf.write(f"host-{i} IN A {ip}\n")
        qf.write(f"host-{i}.bench.example. A\n")
PY

# Probe installed binaries and capture exact version strings.
HAVE_NAMED=0; VER_NAMED=""
HAVE_KNOTD=0; VER_KNOTD=""
HAVE_NSD=0; VER_NSD=""
HAVE_UNBOUND=0; VER_UNBOUND=""
VER_DNSPERF=""
VER_DNSRD="$("${DNSRD_BIN}" --version 2>&1 | head -n 1 || true)"
VER_DNSRD="${VER_DNSRD:-dnsrd (unknown)}"

if command -v named >/dev/null 2>&1; then
    HAVE_NAMED=1
    VER_NAMED="$(named -v 2>&1 | head -n 1 || true)"
    VER_NAMED="${VER_NAMED:-unknown}"
fi
if command -v knotd >/dev/null 2>&1; then
    HAVE_KNOTD=1
    VER_KNOTD="$(knotd -V 2>&1 | head -n 1 || true)"
    VER_KNOTD="${VER_KNOTD:-unknown}"
fi
if command -v nsd >/dev/null 2>&1; then
    HAVE_NSD=1
    VER_NSD="$(nsd -v 2>&1 | head -n 1 || true)"
    VER_NSD="${VER_NSD:-unknown}"
fi
if command -v unbound >/dev/null 2>&1; then
    HAVE_UNBOUND=1
    VER_UNBOUND="$(unbound -V 2>&1 | head -n 1 || true)"
    VER_UNBOUND="${VER_UNBOUND:-unknown}"
fi
if command -v dnsperf >/dev/null 2>&1; then
    VER_DNSPERF="$(dpkg-query -W -f='dnsperf ${Version}\n' dnsperf 2>/dev/null | head -n 1 || true)"
    if [[ -z "${VER_DNSPERF}" ]]; then
        VER_DNSPERF="$(dnsperf -h 2>&1 | head -n 1 || true)"
    fi
    VER_DNSPERF="${VER_DNSPERF:-dnsperf}"
fi

PORT_DNSRD_AUTH=$((PORT_BASE + 0))
PORT_NAMED_AUTH=$((PORT_BASE + 1))
PORT_KNOTD_AUTH=$((PORT_BASE + 2))
PORT_NSD_AUTH=$((PORT_BASE + 3))
PORT_UPSTREAM=$((PORT_BASE + 4))
PORT_DNSRD_FWD=$((PORT_BASE + 5))
PORT_UNBOUND_FWD=$((PORT_BASE + 6))

# Mandatory startup + pre-flight correctness check before any timing run.
wait_preflight() {
    local name="$1"
    local port="$2"
    local proto="${3:-udp}"
    local pid="${SERVER_PIDS[$name]}"
    local log="${SERVER_LOGS[$name]}"
    local dig_extra=()
    if [[ "${proto}" == "tcp" ]]; then
        dig_extra+=(+tcp)
    fi

    local i out
    for i in $(seq 1 50); do
        if ! kill -0 "${pid}" 2>/dev/null; then
            echo "ERROR: ${name} exited prematurely before becoming ready. Log (${log}):" >&2
            cat "${log}" >&2 || true
            exit 1
        fi
        out="$(dig @127.0.0.1 -p "${port}" "${dig_extra[@]}" host-0.bench.example. A +time=1 +tries=1 +noall +comments +answer 2>/dev/null || true)"
        if grep -q "status: NOERROR" <<<"${out}" && grep -q "192\.0\.2\.10" <<<"${out}"; then
            echo "Pre-flight OK: ${name} (127.0.0.1:${port}, ${proto}) -> NOERROR 192.0.2.10"
            return 0
        fi
        sleep 0.1
    done

    echo "ERROR: ${name} failed pre-flight check on 127.0.0.1:${port} (${proto}). Last dig output:" >&2
    printf '%s\n' "${out:-<empty>}" >&2
    echo "Server log (${log}):" >&2
    cat "${log}" >&2 || true
    exit 1
}

# Start authoritative server helper.
start_dnsrd_auth() {
    local name="$1"
    local port="$2"
    local cfg="${TMP_WORK}/${name}.toml"
    local log="${TMP_WORK}/${name}.log"
    cat > "${cfg}" <<EOF
schema_version = 1

[listeners]
udp = ["127.0.0.1:${port}"]
tcp = ["127.0.0.1:${port}"]
udp_workers = ${WORKERS}

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "bench.example."
file = "bench.example.zone"
EOF
    "${SERVER_CMD_PREFIX[@]}" "${DNSRD_BIN}" --config "${cfg}" --workers "${WORKERS}" > "${log}" 2>&1 &
    SERVER_PIDS["${name}"]=$!
    SERVER_LOGS["${name}"]="${log}"
    SERVER_PORTS["${name}"]="${port}"
}

start_named_auth() {
    local port="$1"
    local cfg="${BIND_WORK}/named.conf"
    local log="${BIND_WORK}/named.log"
    local bind_zone="${BIND_WORK}/bench.example.zone"
    cp "${ZONE_FILE}" "${bind_zone}"
    cat > "${cfg}" <<EOF
options {
    directory "${BIND_WORK}";
    pid-file "${BIND_WORK}/named.pid";
    session-keyfile "${BIND_WORK}/session.key";
    dump-file "${BIND_WORK}/named_dump.db";
    statistics-file "${BIND_WORK}/named.stats";
    memstatistics-file "${BIND_WORK}/named.memstats";
    listen-on port ${port} { 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { 127.0.0.1; };
    recursion no;
    minimal-responses yes;
    dnssec-validation no;
    notify no;
    querylog no;
};

controls {};

logging {
    channel null_ch { null; };
    category default { null_ch; };
    category queries { null_ch; };
};

zone "bench.example." IN {
    type primary;
    file "${bind_zone}";
};
EOF
    "${SERVER_CMD_PREFIX[@]}" named -g -n "${WORKERS}" -c "${cfg}" > "${log}" 2>&1 &
    SERVER_PIDS["named"]=$!
    SERVER_LOGS["named"]="${log}"
    SERVER_PORTS["named"]="${port}"
}

start_knotd_auth() {
    local port="$1"
    local cfg="${TMP_WORK}/knot/knot.conf"
    local log="${TMP_WORK}/knot/knot.log"
    cat > "${cfg}" <<EOF
server:
  rundir: "${TMP_WORK}/knot"
  pidfile: "${TMP_WORK}/knot/knot.pid"
  listen: [ 127.0.0.1@${port} ]
  udp-workers: ${WORKERS}
  tcp-workers: ${WORKERS}
  tcp-reuseport: on
  identity: ""
  version: ""

control:
  listen: "${TMP_WORK}/knot/knot.sock"

log:
  - target: stderr
    any: warning

database:
  storage: "${TMP_WORK}/knot/db"
  timer-db: "${TMP_WORK}/knot/timers"
  journal-db: "${TMP_WORK}/knot/journal"
  kasp-db: "${TMP_WORK}/knot/kasp"

zone:
  - domain: bench.example.
    file: "${ZONE_FILE}"
    storage: "${TMP_WORK}/knot"
    journal-content: none
    zonefile-sync: -1
    zonefile-load: whole
EOF
    "${SERVER_CMD_PREFIX[@]}" knotd -c "${cfg}" > "${log}" 2>&1 &
    SERVER_PIDS["knotd"]=$!
    SERVER_LOGS["knotd"]="${log}"
    SERVER_PORTS["knotd"]="${port}"
}

start_nsd_auth() {
    local port="$1"
    local cfg="${TMP_WORK}/nsd/nsd.conf"
    local log="${TMP_WORK}/nsd/nsd.log"
    cat > "${cfg}" <<EOF
server:
    server-count: ${WORKERS}
    ip-address: 127.0.0.1@${port}
    do-ip4: yes
    do-ip6: no
    reuseport: yes
    username: ""
    chroot: ""
    pidfile: "${TMP_WORK}/nsd/nsd.pid"
    database: ""
    zonesdir: "${TMP_WORK}/nsd"
    zonelistfile: "${TMP_WORK}/nsd/zone.list"
    xfrdfile: "${TMP_WORK}/nsd/xfrd.state"
    xfrdir: "${TMP_WORK}/nsd"
    logfile: "${log}"
    verbosity: 0
    hide-version: yes

remote-control:
    control-enable: no

zone:
    name: "bench.example."
    zonefile: "${ZONE_FILE}"
EOF
    "${SERVER_CMD_PREFIX[@]}" nsd -d -c "${cfg}" > "${TMP_WORK}/nsd/nsd-stdout.log" 2>&1 &
    SERVER_PIDS["nsd"]=$!
    SERVER_LOGS["nsd"]="${log}"
    SERVER_PORTS["nsd"]="${port}"
}

start_dnsrd_fwd() {
    local port="$1"
    local upstream_port="$2"
    local cfg="${TMP_WORK}/dnsrd-fwd.toml"
    local log="${TMP_WORK}/dnsrd-fwd.log"
    cat > "${cfg}" <<EOF
schema_version = 1

[listeners]
udp = ["127.0.0.1:${port}"]
tcp = ["127.0.0.1:${port}"]
udp_workers = ${WORKERS}

[forwarding]
upstreams = ["127.0.0.1:${upstream_port}"]
timeout_ms = 2000
cache_max_entries = 10000

[access_control]
unmatched_client_policy = "allow_forwarding"
EOF
    "${SERVER_CMD_PREFIX[@]}" "${DNSRD_BIN}" --config "${cfg}" --workers "${WORKERS}" > "${log}" 2>&1 &
    SERVER_PIDS["dnsrd-fwd"]=$!
    SERVER_LOGS["dnsrd-fwd"]="${log}"
    SERVER_PORTS["dnsrd-fwd"]="${port}"
}

start_unbound_fwd() {
    local port="$1"
    local upstream_port="$2"
    local cfg="${UNBOUND_WORK}/unbound.conf"
    local log="${UNBOUND_WORK}/unbound.log"
    cat > "${cfg}" <<EOF
server:
    interface: 127.0.0.1@${port}
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    num-threads: ${WORKERS}
    so-reuseport: yes
    username: ""
    chroot: ""
    directory: "${UNBOUND_WORK}"
    pidfile: "${UNBOUND_WORK}/unbound.pid"
    logfile: "${log}"
    verbosity: 0
    use-syslog: no
    access-control: 127.0.0.0/8 allow
    do-not-query-localhost: no
    module-config: "iterator"
    local-zone: "bench.example." transparent
    cache-min-ttl: 60
    msg-cache-slabs: 4
    rrset-cache-slabs: 4
    infra-cache-slabs: 4
    key-cache-slabs: 4
    prefetch: no
    hide-identity: yes
    hide-version: yes

remote-control:
    control-enable: no

forward-zone:
    name: "."
    forward-addr: 127.0.0.1@${upstream_port}
EOF
    "${SERVER_CMD_PREFIX[@]}" unbound -d -c "${cfg}" > "${UNBOUND_WORK}/unbound-stdout.log" 2>&1 &
    SERVER_PIDS["unbound"]=$!
    SERVER_LOGS["unbound"]="${log}"
    SERVER_PORTS["unbound"]="${port}"
}

# Run a single warmup or timed probe and save raw output under raw/.
run_one_probe() {
    local workload="$1"
    local name="$2"
    local port="$3"
    local proto="$4"
    local phase="$5" # warmup|cache-warm|rep-<n>
    local out_file="${TMP_WORK}/raw/${workload}__${name}__${phase}.txt"

    if [[ "${LOAD_TOOL}" == "dnsperf" ]]; then
        local args=(-s 127.0.0.1 -p "${port}" -d "${QUERY_FILE}")
        if [[ "${proto}" == "tcp" ]]; then
            args+=(-m tcp)
        fi
        if [[ "${phase}" == "cache-warm" ]]; then
            args+=(-n 2 -c 4 -T 1)
        elif [[ "${phase}" == "warmup" ]]; then
            if [[ "${proto}" == "tcp" ]]; then
                args+=(-l "${WARMUP_DURATION}" -c "${TCP_CLIENTS}" -T "${TCP_THREADS}")
            else
                args+=(-l "${WARMUP_DURATION}" -c "${UDP_CLIENTS}" -T "${UDP_THREADS}")
            fi
        else
            if [[ "${proto}" == "tcp" ]]; then
                args+=(-l "${TCP_DURATION}" -c "${TCP_CLIENTS}" -T "${TCP_THREADS}")
            else
                args+=(-l "${UDP_DURATION}" -c "${UDP_CLIENTS}" -T "${UDP_THREADS}")
            fi
        fi
        "${CLIENT_CMD_PREFIX[@]}" dnsperf "${args[@]}" > "${out_file}" 2>&1
    else
        local qcount="${LOADGEN_QUERIES_UDP}"
        local clients="${UDP_CLIENTS}"
        local warmup="${LOADGEN_WARMUP}"
        if [[ "${proto}" == "tcp" ]]; then
            qcount="${LOADGEN_QUERIES_TCP}"
            clients="${TCP_CLIENTS}"
        fi
        if [[ "${phase}" == "cache-warm" ]]; then
            qcount=$((ZONE_RECORDS * 2))
            clients=4
            warmup=0
        elif [[ "${phase}" == "warmup" ]]; then
            qcount="${LOADGEN_WARMUP}"
            warmup=0
        fi
        "${CLIENT_CMD_PREFIX[@]}" "${LOADGEN_BIN}" \
            --target "127.0.0.1:${port}" \
            --protocol "${proto}" \
            --clients "${clients}" \
            --queries "${qcount}" \
            --warmup "${warmup}" \
            --query-file "${QUERY_FILE}" \
            --json > "${out_file}"
    fi
}

# Run a workload across the ordered list of servers with alternating repetitions.
run_workload() {
    local workload="$1"
    local proto="$2"
    local cache_warm="$3" # 0|1
    shift 3
    local servers=("$@")

    echo ""
    echo "=== Workload: ${workload} (${proto}, ${WORKERS} workers, ${REPS} alternating reps via ${LOAD_TOOL}) ==="

    local s
    if [[ "${cache_warm}" -eq 1 ]]; then
        for s in "${servers[@]}"; do
            echo "  Cache-warming ${s} (2 full passes over ${ZONE_RECORDS} names)..."
            run_one_probe "${workload}" "${s}" "${SERVER_PORTS[$s]}" "${proto}" "cache-warm"
        done
    fi

    for s in "${servers[@]}"; do
        echo "  Warming up ${s}..."
        run_one_probe "${workload}" "${s}" "${SERVER_PORTS[$s]}" "${proto}" "warmup"
    done

    local r idx count="${#servers[@]}"
    for r in $(seq 1 "${REPS}"); do
        # Rotate start server each repetition to balance thermal/scheduler effects.
        for idx in $(seq 0 $((count - 1))); do
            s="${servers[$(((idx + r - 1) % count))]}"
            echo "  Rep ${r}/${REPS}: ${s} (${proto}, 127.0.0.1:${SERVER_PORTS[$s]})"
            local cpu_before cpu_after loaded_pss pss_samples_file sampler_pid median_in_load_pss peak_in_load_pss
            pss_samples_file="${TMP_WORK}/raw/${workload}__${s}__rep-${r}.pss.samples"
            : > "${pss_samples_file}"
            local target_pid="${SERVER_PIDS[$s]}"
            (
                while true; do
                    local sample
                    sample="$(tree_pss_kib "${target_pid}" 2>/dev/null || true)"
                    if [[ -n "${sample}" ]]; then
                        printf '%s\n' "${sample}" >> "${pss_samples_file}"
                    fi
                    sleep 0.5
                done
            ) &
            sampler_pid=$!
            stop_sampler() {
                if [[ -n "${sampler_pid:-}" ]] && kill -0 "${sampler_pid}" 2>/dev/null; then
                    kill "${sampler_pid}" 2>/dev/null || true
                    wait "${sampler_pid}" 2>/dev/null || true
                fi
                sampler_pid=""
            }
            trap 'stop_sampler' RETURN
            cpu_before="$(tree_cpu_secs "${target_pid}")"
            run_one_probe "${workload}" "${s}" "${SERVER_PORTS[$s]}" "${proto}" "rep-${r}"
            cpu_after="$(tree_cpu_secs "${target_pid}")"
            stop_sampler
            trap - RETURN
            loaded_pss="$(tree_pss_kib "${target_pid}")"
            read -r median_in_load_pss peak_in_load_pss < <(
                python3 - "${pss_samples_file}" "${loaded_pss:-}" <<'PY'
import statistics, sys
vals = []
try:
    with open(sys.argv[1], "r") as f:
        for line in f:
            line = line.strip()
            if line.isdigit():
                vals.append(int(line))
except OSError:
    pass
if not vals and sys.argv[2].isdigit():
    vals.append(int(sys.argv[2]))
if vals:
    print(f"{int(round(statistics.median(vals)))} {max(vals)}")
else:
    print("null null")
PY
            )
            printf '%s %s %s %s %s\n' \
                "${cpu_before}" "${cpu_after}" "${loaded_pss:-null}" \
                "${median_in_load_pss}" "${peak_in_load_pss}" \
                > "${TMP_WORK}/raw/${workload}__${s}__rep-${r}.sys.txt"
        done
    done

    for s in "${servers[@]}"; do
        local rss
        rss="$(tree_vmhwm_kib "${SERVER_PIDS[$s]}")"
        printf '%s\n' "${rss}" > "${TMP_WORK}/raw/${workload}__${s}__rss_kib.txt"
    done
}

# 1. Start authoritative servers and verify pre-flight correctness.
AUTH_SERVERS=("dnsrd")
start_dnsrd_auth "dnsrd" "${PORT_DNSRD_AUTH}"
wait_preflight "dnsrd" "${PORT_DNSRD_AUTH}" udp
wait_preflight "dnsrd" "${PORT_DNSRD_AUTH}" tcp
printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["dnsrd"]}")" > "${TMP_WORK}/raw/idle_pss__dnsrd.txt"

if [[ "${HAVE_NAMED}" -eq 1 ]]; then
    start_named_auth "${PORT_NAMED_AUTH}"
    wait_preflight "named" "${PORT_NAMED_AUTH}" udp
    wait_preflight "named" "${PORT_NAMED_AUTH}" tcp
    printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["named"]}")" > "${TMP_WORK}/raw/idle_pss__named.txt"
    AUTH_SERVERS+=("named")
else
    echo "Skipping named: binary not found on PATH."
fi

if [[ "${HAVE_KNOTD}" -eq 1 ]]; then
    start_knotd_auth "${PORT_KNOTD_AUTH}"
    wait_preflight "knotd" "${PORT_KNOTD_AUTH}" udp
    wait_preflight "knotd" "${PORT_KNOTD_AUTH}" tcp
    printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["knotd"]}")" > "${TMP_WORK}/raw/idle_pss__knotd.txt"
    AUTH_SERVERS+=("knotd")
else
    echo "Skipping knotd: binary not found on PATH."
fi

if [[ "${HAVE_NSD}" -eq 1 ]]; then
    start_nsd_auth "${PORT_NSD_AUTH}"
    wait_preflight "nsd" "${PORT_NSD_AUTH}" udp
    wait_preflight "nsd" "${PORT_NSD_AUTH}" tcp
    printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["nsd"]}")" > "${TMP_WORK}/raw/idle_pss__nsd.txt"
    AUTH_SERVERS+=("nsd")
else
    echo "Skipping nsd: binary not found on PATH."
fi

run_workload "authoritative_udp" "udp" 0 "${AUTH_SERVERS[@]}"
run_workload "authoritative_tcp" "tcp" 0 "${AUTH_SERVERS[@]}"

for s in "${AUTH_SERVERS[@]}"; do
    stop_server "${s}"
done

# 2. Start local authoritative upstream + warm-cache forwarding servers.
start_dnsrd_auth "upstream" "${PORT_UPSTREAM}"
wait_preflight "upstream" "${PORT_UPSTREAM}" udp

FWD_SERVERS=("dnsrd")
start_dnsrd_fwd "${PORT_DNSRD_FWD}" "${PORT_UPSTREAM}"
SERVER_PORTS["dnsrd"]="${PORT_DNSRD_FWD}"
SERVER_PIDS["dnsrd"]="${SERVER_PIDS["dnsrd-fwd"]}"
wait_preflight "dnsrd-fwd" "${PORT_DNSRD_FWD}" udp
printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["dnsrd-fwd"]}")" > "${TMP_WORK}/raw/idle_pss_fwd__dnsrd.txt"

if [[ "${HAVE_UNBOUND}" -eq 1 ]]; then
    start_unbound_fwd "${PORT_UNBOUND_FWD}" "${PORT_UPSTREAM}"
    wait_preflight "unbound" "${PORT_UNBOUND_FWD}" udp
    printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["unbound"]}")" > "${TMP_WORK}/raw/idle_pss_fwd__unbound.txt"
    FWD_SERVERS+=("unbound")
else
    echo "Skipping unbound: binary not found on PATH."
fi

run_workload "forwarding_warm_cache_udp" "udp" 1 "${FWD_SERVERS[@]}"

stop_server "dnsrd-fwd"
unset 'SERVER_PIDS[dnsrd]'
if [[ "${HAVE_UNBOUND}" -eq 1 ]]; then
    stop_server "unbound"
fi
stop_server "upstream"

# 3. Parse all raw results, emit structured JSON, and print Markdown summary table.
COMMIT_SHA="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo "unknown")"
CPU_MODEL="$(lscpu 2>/dev/null | awk -F: '/Model name:/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' || true)"
if [[ -z "${CPU_MODEL}" ]]; then
    CPU_MODEL="$(awk -F: '/model name/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo || echo "unknown")"
fi
VCPUS="$(nproc 2>/dev/null || echo 0)"
KERNEL="$(uname -sr)"
ARCH="$(uname -m)"
TIMESTAMP_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - "${TMP_WORK}/raw" "${OUT_JSON}" \
    "${LOAD_TOOL}" "${COMMIT_SHA}" "${TIMESTAMP_UTC}" \
    "${BENCH_MODE}" "${SERVER_CPUSET}" "${CLIENT_CPUSET}" \
    "${WORKERS}" "${REPS}" \
    "${UDP_DURATION}" "${UDP_CLIENTS}" "${UDP_THREADS}" \
    "${TCP_DURATION}" "${TCP_CLIENTS}" "${TCP_THREADS}" \
    "${WARMUP_DURATION}" "${ZONE_RECORDS}" \
    "${CPU_MODEL}" "${VCPUS}" "${KERNEL}" "${ARCH}" \
    "${VER_DNSRD}" "${VER_NAMED}" "${VER_KNOTD}" "${VER_NSD}" "${VER_UNBOUND}" "${VER_DNSPERF}" \
    "${PORT_DNSRD_AUTH}" "${PORT_NAMED_AUTH}" "${PORT_KNOTD_AUTH}" "${PORT_NSD_AUTH}" \
    "${PORT_DNSRD_FWD}" "${PORT_UNBOUND_FWD}" <<'PY'
import datetime, json, os, re, statistics, sys

(
    raw_dir, out_json, load_tool, commit_sha, timestamp_utc,
    bench_mode, server_cpuset, client_cpuset,
    workers, reps,
    udp_dur, udp_clients, udp_threads,
    tcp_dur, tcp_clients, tcp_threads,
    warmup_dur, zone_records,
    cpu_model, vcpus, kernel, arch,
    ver_dnsrd, ver_named, ver_knotd, ver_nsd, ver_unbound, ver_dnsperf,
    p_dnsrd_a, p_named_a, p_knotd_a, p_nsd_a,
    p_dnsrd_f, p_unbound_f,
) = sys.argv[1:]

reps = int(reps)
workers = int(workers)

versions = {
    "dnsrd": ver_dnsrd,
    "named": ver_named or None,
    "knotd": ver_knotd or None,
    "nsd": ver_nsd or None,
    "unbound": ver_unbound or None,
    "dnsperf": ver_dnsperf or None,
}

def parse_dnsperf(text, path):
    def grab(pattern, cast=float):
        m = re.search(pattern, text)
        if not m:
            raise RuntimeError(f"Failed to match /{pattern}/ in {path}:\n{text}")
        return cast(m.group(1))

    sent = grab(r"Queries sent:\s+(\d+)", int)
    completed = grab(r"Queries completed:\s+(\d+)", int)
    lost = grab(r"Queries lost:\s+(\d+)", int)
    elapsed_s = grab(r"Run time \(s\):\s+([0-9.]+)", float)
    qps = grab(r"Queries per second:\s+([0-9.]+)", float)
    avg_lat_s = grab(r"Average Latency \(s\):\s+([0-9.]+)", float)
    noerror_m = re.search(r"NOERROR\s+(\d+)", text)
    noerror = int(noerror_m.group(1)) if noerror_m else 0
    loss_pct = (lost / sent * 100.0) if sent > 0 else 0.0
    return {
        "qps": qps,
        "avg_latency_us": avg_lat_s * 1_000_000.0,
        "sent": sent,
        "completed": completed,
        "lost": lost,
        "loss_pct": loss_pct,
        "noerror": noerror,
        "elapsed_s": elapsed_s,
    }

def parse_loadgen(text, path):
    d = json.loads(text)
    return {
        "qps": d["qps"],
        "avg_latency_us": d["p50_us"],
        "p50_us": d["p50_us"],
        "p95_us": d["p95_us"],
        "p99_us": d["p99_us"],
        "sent": d["queries_sent"],
        "completed": d["responses_ok"],
        "lost": d["timeouts"] + d["errors"],
        "loss_pct": d["loss_pct"],
        "noerror": d["responses_ok"],
        "elapsed_s": d["elapsed_ms"] / 1000.0,
    }

def read_opt_int(path):
    if not os.path.exists(path):
        return None
    with open(path, "r") as f:
        val = f.read().strip()
    if not val or val == "null":
        return None
    return int(val)

def collect_workload(workload, server_ports, idle_prefix):
    rows = []
    for name, port in server_ports:
        rss_path = os.path.join(raw_dir, f"{workload}__{name}__rss_kib.txt")
        if not os.path.exists(rss_path):
            rows.append({
                "server": name,
                "version": versions.get(name),
                "available": False,
            })
            continue
        with open(rss_path, "r") as f:
            peak_rss_kib = int(f.read().strip() or "0")
        idle_pss_kib = read_opt_int(os.path.join(raw_dir, f"{idle_prefix}__{name}.txt"))
        runs = []
        loaded_pss_vals = []
        in_load_med_vals = []
        in_load_peak_vals = []
        for r in range(1, reps + 1):
            p = os.path.join(raw_dir, f"{workload}__{name}__rep-{r}.txt")
            with open(p, "r") as f:
                txt = f.read()
            parsed = parse_dnsperf(txt, p) if load_tool == "dnsperf" else parse_loadgen(txt, p)
            parsed["rep"] = r
            sys_path = os.path.join(raw_dir, f"{workload}__{name}__rep-{r}.sys.txt")
            cpu_secs = None
            loaded_pss = None
            median_in_load_pss = None
            peak_in_load_pss = None
            qps_per_cpu_core = None
            if os.path.exists(sys_path):
                with open(sys_path, "r") as f:
                    parts = f.read().strip().split()
                if len(parts) >= 3:
                    cpu_secs = max(0.0, float(parts[1]) - float(parts[0]))
                    loaded_pss = None if parts[2] == "null" else int(parts[2])
                    if len(parts) >= 5:
                        median_in_load_pss = None if parts[3] == "null" else int(parts[3])
                        peak_in_load_pss = None if parts[4] == "null" else int(parts[4])
                    elapsed_s = parsed.get("elapsed_s", 0.0)
                    if cpu_secs > 0.0 and elapsed_s > 0.0:
                        qps_per_cpu_core = parsed["qps"] / (cpu_secs / elapsed_s)
            parsed["cpu_secs"] = cpu_secs
            parsed["loaded_pss_kib"] = loaded_pss
            parsed["post_load_pss_kib"] = loaded_pss
            parsed["median_in_load_pss_kib"] = median_in_load_pss
            parsed["peak_in_load_pss_kib"] = peak_in_load_pss
            parsed["qps_per_cpu_core"] = qps_per_cpu_core
            if loaded_pss is not None:
                loaded_pss_vals.append(loaded_pss)
            if median_in_load_pss is not None:
                in_load_med_vals.append(median_in_load_pss)
            if peak_in_load_pss is not None:
                in_load_peak_vals.append(peak_in_load_pss)
            runs.append(parsed)
        qps_vals = [x["qps"] for x in runs]
        cpu_vals = [x["cpu_secs"] for x in runs if x["cpu_secs"] is not None]
        eff_vals = [x["qps_per_cpu_core"] for x in runs if x["qps_per_cpu_core"] is not None]
        med_avg_lat = statistics.median(x["avg_latency_us"] for x in runs)
        post_load_pss = int(round(statistics.median(loaded_pss_vals))) if loaded_pss_vals else None
        rows.append({
            "server": name,
            "version": versions.get(name),
            "available": True,
            "port": port,
            "workers": workers,
            "min_qps": min(qps_vals),
            "median_qps": statistics.median(qps_vals),
            "max_qps": max(qps_vals),
            "avg_latency_us": med_avg_lat,
            "median_avg_latency_us": med_avg_lat,
            "median_completed": int(round(statistics.median(x["completed"] for x in runs))),
            "median_lost": int(round(statistics.median(x["lost"] for x in runs))),
            "median_loss_pct": statistics.median(x["loss_pct"] for x in runs),
            "median_noerror": int(round(statistics.median(x["noerror"] for x in runs))),
            "idle_pss_kib": idle_pss_kib,
            "median_in_load_pss_kib": int(round(statistics.median(in_load_med_vals))) if in_load_med_vals else None,
            "peak_in_load_pss_kib": max(in_load_peak_vals) if in_load_peak_vals else None,
            "post_load_pss_kib": post_load_pss,
            "loaded_pss_kib": post_load_pss,
            "peak_rss_kib": peak_rss_kib,
            "cpu_secs": statistics.median(cpu_vals) if cpu_vals else None,
            "qps_per_cpu_core": statistics.median(eff_vals) if eff_vals else None,
            "runs": runs,
        })
    return rows

auth_ports = [
    ("dnsrd", int(p_dnsrd_a)),
    ("named", int(p_named_a)),
    ("knotd", int(p_knotd_a)),
    ("nsd", int(p_nsd_a)),
]
fwd_ports = [
    ("dnsrd", int(p_dnsrd_f)),
    ("unbound", int(p_unbound_f)),
]

payload = {
    "schema_version": 1,
    "kind": "server_comparison_benchmark",
    "commit": commit_sha,
    "timestamp_utc": timestamp_utc,
    "reproduction_command": "benchmarks/compare_servers.sh",
    "load_generator": load_tool,
    "bench_mode": bench_mode,
    "server_cpuset": server_cpuset if bench_mode == "equal_cpu" else None,
    "client_cpuset": client_cpuset if bench_mode == "equal_cpu" else None,
    "udp_duration": int(udp_dur),
    "tcp_duration": int(tcp_dur),
    "reps": reps,
    "config": {
        "bench_mode": bench_mode,
        "server_cpuset": server_cpuset if bench_mode == "equal_cpu" else None,
        "client_cpuset": client_cpuset if bench_mode == "equal_cpu" else None,
        "workers": workers,
        "repetitions": reps,
        "udp_duration_s": int(udp_dur),
        "udp_clients": int(udp_clients),
        "udp_threads": int(udp_threads),
        "tcp_duration_s": int(tcp_dur),
        "tcp_clients": int(tcp_clients),
        "tcp_threads": int(tcp_threads),
        "warmup_duration_s": int(warmup_dur),
        "zone_records": int(zone_records),
    },
    "host": {
        "cpu_model": cpu_model,
        "vcpus": int(vcpus),
        "kernel": kernel,
        "arch": arch,
    },
    "versions": versions,
    "workloads": {
        "authoritative_udp": collect_workload("authoritative_udp", auth_ports, "idle_pss"),
        "authoritative_tcp": collect_workload("authoritative_tcp", auth_ports, "idle_pss"),
        "forwarding_warm_cache_udp": collect_workload("forwarding_warm_cache_udp", fwd_ports, "idle_pss_fwd"),
    },
}

out_dir = os.path.dirname(os.path.abspath(out_json))
if out_dir:
    os.makedirs(out_dir, exist_ok=True)
with open(out_json, "w") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")

print("")
print(
    f"Results written to {out_json} (mode: {bench_mode}, server_cpuset: {payload['server_cpuset']}, "
    f"client_cpuset: {payload['client_cpuset']}, load generator: {load_tool}, workers: {workers}, reps: {reps})"
)
print(f"Host: {cpu_model} ({vcpus} vCPUs, {arch}, {kernel}), commit {commit_sha}")
print("")
def fmt_mib(kib):
    return f"{kib / 1024.0:.1f}" if kib is not None else "n/a"
for title, key in [
    ("Authoritative UDP", "authoritative_udp"),
    ("Authoritative TCP", "authoritative_tcp"),
    ("Warm-Cache Forwarding UDP", "forwarding_warm_cache_udp"),
]:
    print(f"### {title}")
    print("")
    print("| Server | Median QPS | Min–Max QPS | Avg Lat (us) | Loss (%) | Idle/Loaded PSS (MiB) | Peak RSS (MiB) | QPS/Core |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for row in payload["workloads"][key]:
        if not row.get("available"):
            print(f"| {row['server']} | — | — | — | — | — | — | — |")
        else:
            eff = f"{row['qps_per_cpu_core']:,.0f}" if row["qps_per_cpu_core"] is not None else "n/a"
            print(
                f"| {row['server']} | {row['median_qps']:,.0f} | "
                f"{row['min_qps']:,.0f}–{row['max_qps']:,.0f} | "
                f"{row['avg_latency_us']:.1f} | {row['median_loss_pct']:.2f}% | "
                f"{fmt_mib(row['idle_pss_kib'])}/{fmt_mib(row['loaded_pss_kib'])} | "
                f"{fmt_mib(row['peak_rss_kib'])} | {eff} |"
            )
    print("")
PY
