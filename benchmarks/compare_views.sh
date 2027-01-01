#!/usr/bin/env bash
set -euo pipefail

# Reproducible, equal-CPU 4-way 20-view comparative benchmark harness:
#   1. dnsrd_shared      (dnsrd with [zone_sets])
#   2. dnsrd_duplicated  (dnsrd with duplicated per-view zones)
#   3. named_in_view     (BIND 9 with primary in v0 and `in-view "v0";` in v1..default)
#   4. named_duplicated  (BIND 9 with duplicated per-view zones)
#
# Uses AppArmor-sanctioned /var/cache/bind/dnsr-views-bench-$$ when writable (never modifies AppArmor),
# with automatic cleanup on EXIT.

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
MC_VIEWS="${MC_VIEWS:-8}"
MC_CLIENTS_PER_VIEW="${MC_CLIENTS_PER_VIEW:-2}"
MC_THREADS_PER_VIEW="${MC_THREADS_PER_VIEW:-1}"
WARMUP_DURATION="${WARMUP_DURATION:-2}"
SHARED_ZONES="${SHARED_ZONES:-10}"
RECORDS_PER_SHARED_ZONE="${RECORDS_PER_SHARED_ZONE:-50}"
TOTAL_VIEWS="${TOTAL_VIEWS:-20}"
ACTIVE_VIEW_IDX="${ACTIVE_VIEW_IDX:-15}"
PORT_BASE="${PORT_BASE:-15451}"
OUT_JSON="${OUT_JSON:-r4-views-vs-bind.json}"
SERVER_CPUSET="${SERVER_CPUSET:-0-3}"
CLIENT_CPUSET="${CLIENT_CPUSET:-4-15}"
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: benchmarks/compare_views.sh [OPTIONS]

Options:
  --out, --output <PATH> Write structured JSON results to PATH (default: r4-views-vs-bind.json)
  --server-cpuset <SET>  CPU set for servers (default: 0-3)
  --client-cpuset <SET>  CPU set for dnsperf (default: 4-15)
  --workers <N>          Server worker count (default: 4)
  --reps <N>             Alternating timed repetitions per workload (default: 3)
  --udp-duration <SEC>   dnsperf UDP timed duration per rep (default: 10)
  --tcp-duration <SEC>   dnsperf TCP timed duration per rep (default: 5)
  --warmup-duration <S>  dnsperf warmup duration per server (default: 2)
  --port-base <PORT>     First loopback port to bind (default: 15451)
  --skip-build           Skip cargo release build if dnsrd already exists
  -h, --help             Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out|--output|-o) OUT_JSON="$2"; shift 2 ;;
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

for tool in taskset dig dnsperf python3 named; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${tool}' not found on PATH" >&2
        exit 1
    fi
done

TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
if [[ -n "${TMPDIR:-}" ]]; then
    BASE_TMP="${TMPDIR}"
elif [[ -d /mnt/tmp && -w /mnt/tmp ]]; then
    BASE_TMP="/mnt/tmp"
else
    BASE_TMP="/tmp"
fi

TMP_WORK="${BASE_TMP}/dnsr-views-compare-$$"
if [[ -n "${BIND_WORKDIR:-}" ]]; then
    BIND_WORK="${BIND_WORKDIR}"
    BIND_WORK_OWNED=0
elif mkdir -p "/var/cache/bind/dnsr-views-bench-$$" 2>/dev/null; then
    BIND_WORK="/var/cache/bind/dnsr-views-bench-$$"
    BIND_WORK_OWNED=1
else
    BIND_WORK="${TMP_WORK}/bind"
    BIND_WORK_OWNED=0
fi

mkdir -p "${TMP_WORK}/raw" \
    "${TMP_WORK}/dnsrd_shared/zones" \
    "${TMP_WORK}/dnsrd_duplicated/zones" \
    "${BIND_WORK}/zones"

SERVERS=("dnsrd_shared" "dnsrd_duplicated" "named_in_view" "named_duplicated")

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
    if [[ "${BIND_WORK_OWNED}" -eq 1 ]]; then
        rm -rf "${BIND_WORK}"
    else
        rm -f "${BIND_WORK}/named_in_view.conf" "${BIND_WORK}/named_duplicated.conf" \
            "${BIND_WORK}/named_in_view.log" "${BIND_WORK}/named_duplicated.log" \
            "${BIND_WORK}/named_in_view.pid" "${BIND_WORK}/named_duplicated.pid" \
            "${BIND_WORK}/session_in_view.key" "${BIND_WORK}/session_duplicated.key" \
            "${BIND_WORK}/named_dump_in_view.db" "${BIND_WORK}/named_dump_duplicated.db" \
            "${BIND_WORK}/named_in_view.stats" "${BIND_WORK}/named_duplicated.stats" \
            "${BIND_WORK}/named_in_view.memstats" "${BIND_WORK}/named_duplicated.memstats"
        rm -rf "${BIND_WORK}/zones"
    fi
    rm -rf "${TMP_WORK}"
}
trap cleanup EXIT INT TERM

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
            cp = f"/proc/{pid}/task/{entry}/children"
            if os.path.exists(cp):
                with open(cp) as f:
                    for tok in f.read().split():
                        if tok.isdigit():
                            collect(int(tok), seen)
    except OSError:
        pass
def vmhwm(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1])
    except OSError:
        pass
    return 0
pids = set()
collect(int(sys.argv[1]), pids)
print(sum(vmhwm(p) for p in pids))
PY
}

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
            cp = f"/proc/{pid}/task/{entry}/children"
            if os.path.exists(cp):
                with open(cp) as f:
                    for tok in f.read().split():
                        if tok.isdigit():
                            collect(int(tok), seen)
    except OSError:
        pass
def pss(pid):
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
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
pids = set()
collect(int(sys.argv[1]), pids)
total = 0
any_ok = False
for p in pids:
    v = pss(p)
    if v is None:
        print("")
        sys.exit(0)
    total += v
    any_ok = True
print(total if any_ok else "")
PY
}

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
            cp = f"/proc/{pid}/task/{entry}/children"
            if os.path.exists(cp):
                with open(cp) as f:
                    for tok in f.read().split():
                        if tok.isdigit():
                            collect(int(tok), seen)
    except OSError:
        pass
clk = os.sysconf("SC_CLK_TCK")
def cpu_secs(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            raw = f.read()
        rp = raw.rfind(")")
        if rp < 0:
            return 0.0
        fields = raw[rp + 2:].split()
        if len(fields) > 12:
            return (int(fields[11]) + int(fields[12])) / clk
    except (OSError, ValueError):
        pass
    return 0.0
pids = set()
collect(int(sys.argv[1]), pids)
print(f"{sum(cpu_secs(p) for p in pids):.6f}")
PY
}

DNSRD_BIN="${TARGET_DIR}/release/dnsrd"
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    echo "Building dnsrd (--release)..."
    cargo build --release --manifest-path "${ROOT_DIR}/Cargo.toml" -p dnsrd --bin dnsrd
fi
if [[ ! -x "${DNSRD_BIN}" ]]; then
    echo "ERROR: dnsrd binary not found at ${DNSRD_BIN}" >&2
    exit 1
fi

VER_DNSRD="$("${DNSRD_BIN}" --version 2>&1 | head -n 1 || echo "dnsrd (unknown)")"
VER_NAMED="$(named -v 2>&1 | head -n 1 || echo "unknown")"
VER_DNSPERF="$(dpkg-query -W -f='dnsperf ${Version}\n' dnsperf 2>/dev/null | head -n 1 || echo "dnsperf")"

PORT_DNSRD_SHARED=$((PORT_BASE + 0))
PORT_DNSRD_DUP=$((PORT_BASE + 1))
PORT_NAMED_INVIEW=$((PORT_BASE + 2))
PORT_NAMED_DUP=$((PORT_BASE + 3))

# View CIDR mapping:
#   v0..v7    -> 127.0.0.10/32..127.0.0.17/32 (portal override 192.0.2.210..217)
#   v15       -> 127.0.0.1/32                  (portal override 192.0.2.225)
#   remaining -> 10.<v>.0.0/24                 (portal override 192.0.2.<100+v>)
#   default   -> default = true / any          (portal override 192.0.2.119)
EXPECTED_IP="192.0.2.225"
QUERY_FILE="${TMP_WORK}/queries.txt"
DNSRD_SHARED_CFG="${TMP_WORK}/dnsrd_shared/dnsrd.toml"
DNSRD_DUP_CFG="${TMP_WORK}/dnsrd_duplicated/dnsrd.toml"
NAMED_INVIEW_CFG="${BIND_WORK}/named_in_view.conf"
NAMED_DUP_CFG="${BIND_WORK}/named_duplicated.conf"

python3 - "${TMP_WORK}/dnsrd_shared" "${TMP_WORK}/dnsrd_duplicated" "${BIND_WORK}" "${QUERY_FILE}" \
    "${PORT_DNSRD_SHARED}" "${PORT_DNSRD_DUP}" "${PORT_NAMED_INVIEW}" "${PORT_NAMED_DUP}" "${WORKERS}" \
    "${TOTAL_VIEWS}" "${ACTIVE_VIEW_IDX}" "${MC_VIEWS}" "${SHARED_ZONES}" "${RECORDS_PER_SHARED_ZONE}" \
    "${EXPECTED_IP}" <<'PY'
import os, sys

(
    dnsrd_shared_dir, dnsrd_dup_dir, bind_dir, query_path,
    port_dnsrd_shared, port_dnsrd_dup, port_named_inview, port_named_dup, workers,
    total_views, active_idx, mc_views, shared_zones, recs_per_shared,
    expected_ip,
) = sys.argv[1:]

total_views = int(total_views)
active_idx = int(active_idx)
mc_views = int(mc_views)
shared_zones = int(shared_zones)
recs_per_shared = int(recs_per_shared)

def write_zone(path, origin, records):
    lines = [
        f"$ORIGIN {origin}\n",
        "$TTL 300\n",
        f"@ IN SOA ns1.{origin} hostmaster.{origin} 1 3600 900 1209600 300\n",
        f"@ IN NS ns1.{origin}\n",
        "ns1 IN A 192.0.2.1\n",
    ]
    for name, ip in records:
        lines.append(f"{name} IN A {ip}\n")
    content = "".join(lines)
    with open(path, "w") as f:
        f.write(content)

def view_cidr(v):
    if v < mc_views:
        return f"127.0.0.{10 + v}/32"
    if v == active_idx:
        return "127.0.0.1/32"
    return f"10.{v}.0.0/24"

def view_override_ip(v):
    if v < mc_views:
        return f"192.0.2.{210 + v}"
    if v == active_idx:
        return expected_ip
    return f"192.0.2.{100 + v}"

queries = []
for z in range(shared_zones):
    origin = f"common-{z}.example."
    recs = [(f"host-{r}", f"10.50.{z}.{r}") for r in range(recs_per_shared)]
    fname = f"zones/common-{z}.zone"
    for d in (dnsrd_shared_dir, dnsrd_dup_dir, bind_dir):
        write_zone(os.path.join(d, fname), origin, recs)
    for r in range(0, recs_per_shared, 5):
        queries.append(f"host-{r}.{origin} A\n")

for v in range(total_views):
    origin = "portal.corp.example."
    ip = view_override_ip(v)
    fname = f"zones/portal-v{v}.zone"
    for d in (dnsrd_shared_dir, dnsrd_dup_dir, bind_dir):
        write_zone(os.path.join(d, fname), origin, [("www", ip), ("api", ip)])

queries.extend(["www.portal.corp.example. A\n"] * 20)
with open(query_path, "w") as qf:
    qf.writelines(queries)

def write_dnsrd_cfg(path, port, shared):
    dlines = [
        "schema_version = 1\n\n",
        "[listeners]\n",
        f'udp = ["127.0.0.1:{port}"]\n',
        f'tcp = ["127.0.0.1:{port}"]\n',
        f"udp_workers = {workers}\n\n",
    ]
    if shared:
        for z in range(shared_zones):
            dlines.append(
                f'[[zone_sets.shared]]\norigin = "common-{z}.example."\nfile = "zones/common-{z}.zone"\n\n'
            )
    for v in range(total_views):
        if v == total_views - 1:
            dlines.append('[[views]]\nname = "default"\ndefault = true\n')
        else:
            dlines.append(f'[[views]]\nname = "v{v}"\nmatch_clients = ["{view_cidr(v)}"]\n')
        if shared:
            dlines.append('zone_sets = ["shared"]\n\n')
        else:
            dlines.append("\n")
            for z in range(shared_zones):
                dlines.append(
                    f'[[views.zones]]\norigin = "common-{z}.example."\nfile = "zones/common-{z}.zone"\n\n'
                )
        dlines.append(
            f'[[views.zones]]\norigin = "portal.corp.example."\nfile = "zones/portal-v{v}.zone"\n\n'
        )
    with open(path, "w") as f:
        f.writelines(dlines)

write_dnsrd_cfg(os.path.join(dnsrd_shared_dir, "dnsrd.toml"), port_dnsrd_shared, True)
write_dnsrd_cfg(os.path.join(dnsrd_dup_dir, "dnsrd.toml"), port_dnsrd_dup, False)

def write_named_cfg(path, tag, port, use_in_view):
    nlines = [
        "options {\n",
        f'    directory "{bind_dir}";\n',
        f'    pid-file "{bind_dir}/named_{tag}.pid";\n',
        f'    session-keyfile "{bind_dir}/session_{tag}.key";\n',
        f'    dump-file "{bind_dir}/named_dump_{tag}.db";\n',
        f'    statistics-file "{bind_dir}/named_{tag}.stats";\n',
        f'    memstatistics-file "{bind_dir}/named_{tag}.memstats";\n',
        f"    listen-on port {port} {{ 127.0.0.1; }};\n",
        "    listen-on-v6 { none; };\n",
        "    allow-query { any; };\n",
        "    recursion no;\n",
        "    minimal-responses yes;\n",
        "    dnssec-validation no;\n",
        "    notify no;\n",
        "    querylog no;\n",
        "};\n\n",
        "controls {};\n\n",
        "logging {\n",
        "    channel null_ch { null; };\n",
        "    category default { null_ch; };\n",
        "    category queries { null_ch; };\n",
        "};\n\n",
    ]
    for v in range(total_views):
        if v == total_views - 1:
            nlines.append('view "default" {\n    match-clients { any; };\n')
        else:
            nlines.append(f'view "v{v}" {{\n    match-clients {{ {view_cidr(v)}; }};\n')
        for z in range(shared_zones):
            if use_in_view and v > 0:
                nlines.append(
                    f'    zone "common-{z}.example." IN {{ in-view "v0"; }};\n'
                )
            else:
                nlines.append(
                    f'    zone "common-{z}.example." IN {{ type primary; file "{bind_dir}/zones/common-{z}.zone"; }};\n'
                )
        nlines.append(
            f'    zone "portal.corp.example." IN {{ type primary; file "{bind_dir}/zones/portal-v{v}.zone"; }};\n'
        )
        nlines.append("};\n\n")
    with open(path, "w") as f:
        f.writelines(nlines)

write_named_cfg(os.path.join(bind_dir, "named_in_view.conf"), "in_view", port_named_inview, True)
write_named_cfg(os.path.join(bind_dir, "named_duplicated.conf"), "duplicated", port_named_dup, False)
PY

wait_preflight() {
    local name="$1"
    local port="$2"
    local proto="$3"
    local pid="${SERVER_PIDS[$name]}"
    local log="${SERVER_LOGS[$name]}"
    local dig_extra=()
    if [[ "${proto}" == "tcp" ]]; then
        dig_extra+=(+tcp)
    fi
    local i out
    for i in $(seq 1 50); do
        if ! kill -0 "${pid}" 2>/dev/null; then
            echo "ERROR: ${name} exited prematurely. Log (${log}):" >&2
            cat "${log}" >&2 || true
            exit 1
        fi
        out="$(dig @127.0.0.1 -p "${port}" "${dig_extra[@]}" www.portal.corp.example. A +time=1 +tries=1 +noall +comments +answer 2>/dev/null || true)"
        if grep -q "status: NOERROR" <<<"${out}" && grep -q "${EXPECTED_IP}" <<<"${out}"; then
            echo "Pre-flight OK: ${name} (127.0.0.1:${port}, ${proto}) -> NOERROR ${EXPECTED_IP}"
            return 0
        fi
        sleep 0.1
    done
    echo "ERROR: ${name} failed pre-flight on 127.0.0.1:${port} (${proto}). Last dig:" >&2
    printf '%s\n' "${out:-<empty>}" >&2
    cat "${log}" >&2 || true
    exit 1
}

wait_multiclient_preflight() {
    local name="$1"
    local port="$2"
    local k src_ip expected out
    for k in $(seq 0 $((MC_VIEWS - 1))); do
        src_ip="127.0.0.$((10 + k))"
        expected="192.0.2.$((210 + k))"
        out="$(dig @127.0.0.1 -b "${src_ip}" -p "${port}" www.portal.corp.example. A +time=1 +tries=2 +noall +comments +answer 2>/dev/null || true)"
        if ! grep -q "status: NOERROR" <<<"${out}" || ! grep -q "${expected}" <<<"${out}"; then
            echo "ERROR: ${name} failed multi-client pre-flight from ${src_ip} (expected ${expected}). Last dig:" >&2
            printf '%s\n' "${out:-<empty>}" >&2
            cat "${SERVER_LOGS[$name]}" >&2 || true
            exit 1
        fi
    done
    echo "Multi-client pre-flight OK: ${name} (${MC_VIEWS} views, 127.0.0.10..127.0.0.$((9 + MC_VIEWS)))"
}

taskset -c "${SERVER_CPUSET}" "${DNSRD_BIN}" --config "${DNSRD_SHARED_CFG}" --workers "${WORKERS}" \
    > "${TMP_WORK}/dnsrd_shared.log" 2>&1 &
SERVER_PIDS["dnsrd_shared"]=$!
SERVER_LOGS["dnsrd_shared"]="${TMP_WORK}/dnsrd_shared.log"
SERVER_PORTS["dnsrd_shared"]="${PORT_DNSRD_SHARED}"

taskset -c "${SERVER_CPUSET}" "${DNSRD_BIN}" --config "${DNSRD_DUP_CFG}" --workers "${WORKERS}" \
    > "${TMP_WORK}/dnsrd_duplicated.log" 2>&1 &
SERVER_PIDS["dnsrd_duplicated"]=$!
SERVER_LOGS["dnsrd_duplicated"]="${TMP_WORK}/dnsrd_duplicated.log"
SERVER_PORTS["dnsrd_duplicated"]="${PORT_DNSRD_DUP}"

taskset -c "${SERVER_CPUSET}" named -g -n "${WORKERS}" -c "${NAMED_INVIEW_CFG}" \
    > "${BIND_WORK}/named_in_view.log" 2>&1 &
SERVER_PIDS["named_in_view"]=$!
SERVER_LOGS["named_in_view"]="${BIND_WORK}/named_in_view.log"
SERVER_PORTS["named_in_view"]="${PORT_NAMED_INVIEW}"

taskset -c "${SERVER_CPUSET}" named -g -n "${WORKERS}" -c "${NAMED_DUP_CFG}" \
    > "${BIND_WORK}/named_duplicated.log" 2>&1 &
SERVER_PIDS["named_duplicated"]=$!
SERVER_LOGS["named_duplicated"]="${BIND_WORK}/named_duplicated.log"
SERVER_PORTS["named_duplicated"]="${PORT_NAMED_DUP}"

for s in "${SERVERS[@]}"; do
    wait_preflight "${s}" "${SERVER_PORTS[$s]}" udp
    wait_preflight "${s}" "${SERVER_PORTS[$s]}" tcp
    wait_multiclient_preflight "${s}" "${SERVER_PORTS[$s]}"
    printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS[$s]}")" > "${TMP_WORK}/raw/idle_pss__${s}.txt"
done

run_one_probe() {
    local workload="$1"
    local name="$2"
    local port="$3"
    local proto="$4"
    local phase="$5"
    local out_file="${TMP_WORK}/raw/${workload}__${name}__${phase}.txt"
    if [[ "${proto}" == "mc_udp" ]]; then
        local dur="${UDP_DURATION}"
        if [[ "${phase}" == "warmup" ]]; then
            dur="${WARMUP_DURATION}"
        fi
        local pids=()
        local k src_ip inst_file
        for k in $(seq 0 $((MC_VIEWS - 1))); do
            src_ip="127.0.0.$((10 + k))"
            inst_file="${TMP_WORK}/raw/${workload}__${name}__${phase}__v${k}.txt"
            taskset -c "${CLIENT_CPUSET}" dnsperf \
                -s 127.0.0.1 -a "${src_ip}" -p "${port}" -d "${QUERY_FILE}" \
                -l "${dur}" -c "${MC_CLIENTS_PER_VIEW}" -T "${MC_THREADS_PER_VIEW}" \
                > "${inst_file}" 2>&1 &
            pids+=($!)
        done
        local p rc=0
        for p in "${pids[@]}"; do
            if ! wait "${p}"; then
                rc=1
            fi
        done
        return "${rc}"
    fi
    local args=(-s 127.0.0.1 -p "${port}" -d "${QUERY_FILE}")
    if [[ "${proto}" == "tcp" ]]; then
        args+=(-m tcp)
    fi
    if [[ "${phase}" == "warmup" ]]; then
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
    taskset -c "${CLIENT_CPUSET}" dnsperf "${args[@]}" > "${out_file}" 2>&1
}

run_workload() {
    local workload="$1"
    local proto="$2"
    echo ""
    echo "=== Workload: ${workload} (${proto}, ${TOTAL_VIEWS} views, ${SHARED_ZONES} shared zones, ${WORKERS} workers, ${REPS} alternating reps) ==="
    local s r idx count="${#SERVERS[@]}"
    for s in "${SERVERS[@]}"; do
        echo "  Warming up ${s}..."
        run_one_probe "${workload}" "${s}" "${SERVER_PORTS[$s]}" "${proto}" "warmup"
    done
    for r in $(seq 1 "${REPS}"); do
        for idx in $(seq 0 $((count - 1))); do
            s="${SERVERS[$(((idx + r - 1) % count))]}"
            echo "  Rep ${r}/${REPS}: ${s} (${proto}, 127.0.0.1:${SERVER_PORTS[$s]})"
            local cpu_before cpu_after loaded_pss pss_file sampler_pid med_pss peak_pss
            pss_file="${TMP_WORK}/raw/${workload}__${s}__rep-${r}.pss.samples"
            : > "${pss_file}"
            local target_pid="${SERVER_PIDS[$s]}"
            (
                while true; do
                    local sample
                    sample="$(tree_pss_kib "${target_pid}" 2>/dev/null || true)"
                    if [[ -n "${sample}" ]]; then
                        printf '%s\n' "${sample}" >> "${pss_file}"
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
            read -r med_pss peak_pss < <(
                python3 - "${pss_file}" "${loaded_pss:-}" <<'PY'
import statistics, sys
vals = []
try:
    with open(sys.argv[1]) as f:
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
                "${med_pss}" "${peak_pss}" \
                > "${TMP_WORK}/raw/${workload}__${s}__rep-${r}.sys.txt"
        done
    done
    for s in "${SERVERS[@]}"; do
        printf '%s\n' "$(tree_vmhwm_kib "${SERVER_PIDS[$s]}")" > "${TMP_WORK}/raw/${workload}__${s}__rss_kib.txt"
    done
}

run_workload "multiview_authoritative_udp" "udp"
run_workload "multiview_authoritative_tcp" "tcp"
run_workload "multiview_multi_client_udp" "mc_udp"

for s in "${SERVERS[@]}"; do
    stop_server "${s}"
done

COMMIT_SHA="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo "unknown")"
CPU_MODEL="$(lscpu 2>/dev/null | awk -F: '/Model name:/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' || echo "unknown")"
VCPUS="$(nproc 2>/dev/null || echo 0)"
KERNEL="$(uname -sr)"
ARCH="$(uname -m)"
TIMESTAMP_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - "${TMP_WORK}/raw" "${OUT_JSON}" \
    "${COMMIT_SHA}" "${TIMESTAMP_UTC}" \
    "${SERVER_CPUSET}" "${CLIENT_CPUSET}" \
    "${WORKERS}" "${REPS}" \
    "${UDP_DURATION}" "${UDP_CLIENTS}" "${UDP_THREADS}" \
    "${TCP_DURATION}" "${TCP_CLIENTS}" "${TCP_THREADS}" \
    "${MC_VIEWS}" "${MC_CLIENTS_PER_VIEW}" "${MC_THREADS_PER_VIEW}" \
    "${WARMUP_DURATION}" "${TOTAL_VIEWS}" "${ACTIVE_VIEW_IDX}" \
    "${SHARED_ZONES}" "${RECORDS_PER_SHARED_ZONE}" \
    "${CPU_MODEL}" "${VCPUS}" "${KERNEL}" "${ARCH}" \
    "${VER_DNSRD}" "${VER_NAMED}" "${VER_DNSPERF}" \
    "${PORT_DNSRD_SHARED}" "${PORT_DNSRD_DUP}" "${PORT_NAMED_INVIEW}" "${PORT_NAMED_DUP}" <<'PY'
import json, os, re, statistics, sys

(
    raw_dir, out_json, commit_sha, timestamp_utc,
    server_cpuset, client_cpuset, workers, reps,
    udp_dur, udp_clients, udp_threads,
    tcp_dur, tcp_clients, tcp_threads,
    mc_views, mc_clients_per_view, mc_threads_per_view,
    warmup_dur, total_views, active_idx, shared_zones, recs_per_shared,
    cpu_model, vcpus, kernel, arch,
    ver_dnsrd, ver_named, ver_dnsperf,
    p_ds, p_dd, p_ni, p_nd,
) = sys.argv[1:]

reps = int(reps)
workers = int(workers)
mc_views = int(mc_views)
versions = {
    "dnsrd_shared": ver_dnsrd,
    "dnsrd_duplicated": ver_dnsrd,
    "named_in_view": ver_named,
    "named_duplicated": ver_named,
    "dnsperf": ver_dnsperf,
}
server_ports = [
    ("dnsrd_shared", int(p_ds)),
    ("dnsrd_duplicated", int(p_dd)),
    ("named_in_view", int(p_ni)),
    ("named_duplicated", int(p_nd)),
]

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
    return {
        "qps": qps,
        "avg_latency_us": avg_lat_s * 1_000_000.0,
        "sent": sent,
        "completed": completed,
        "lost": lost,
        "loss_pct": (lost / sent * 100.0) if sent > 0 else 0.0,
        "noerror": noerror,
        "elapsed_s": elapsed_s,
    }

def parse_multi_client(workload, name, rep):
    insts = []
    for k in range(mc_views):
        p = os.path.join(raw_dir, f"{workload}__{name}__rep-{rep}__v{k}.txt")
        with open(p) as f:
            insts.append(parse_dnsperf(f.read(), p))
    sent = sum(x["sent"] for x in insts)
    completed = sum(x["completed"] for x in insts)
    lost = sum(x["lost"] for x in insts)
    noerror = sum(x["noerror"] for x in insts)
    elapsed_s = max(x["elapsed_s"] for x in insts)
    qps = (completed / elapsed_s) if elapsed_s > 0.0 else 0.0
    avg_lat = (
        sum(x["avg_latency_us"] * x["completed"] for x in insts) / completed
        if completed > 0
        else 0.0
    )
    return {
        "qps": qps,
        "avg_latency_us": avg_lat,
        "sent": sent,
        "completed": completed,
        "lost": lost,
        "loss_pct": (lost / sent * 100.0) if sent > 0 else 0.0,
        "noerror": noerror,
        "elapsed_s": elapsed_s,
        "active_views": mc_views,
    }

def read_opt_int(path):
    if not os.path.exists(path):
        return None
    with open(path) as f:
        val = f.read().strip()
    return int(val) if val and val != "null" else None

def collect(workload, multi_client=False):
    rows = []
    for name, port in server_ports:
        rss = read_opt_int(os.path.join(raw_dir, f"{workload}__{name}__rss_kib.txt")) or 0
        idle_pss = read_opt_int(os.path.join(raw_dir, f"idle_pss__{name}.txt"))
        runs, loaded_vals, med_vals, peak_vals = [], [], [], []
        for r in range(1, reps + 1):
            if multi_client:
                parsed = parse_multi_client(workload, name, r)
            else:
                p = os.path.join(raw_dir, f"{workload}__{name}__rep-{r}.txt")
                with open(p) as f:
                    parsed = parse_dnsperf(f.read(), p)
            parsed["rep"] = r
            sp = os.path.join(raw_dir, f"{workload}__{name}__rep-{r}.sys.txt")
            cpu_secs = loaded_pss = med_pss = peak_pss = qps_core = None
            if os.path.exists(sp):
                with open(sp) as f:
                    parts = f.read().strip().split()
                if len(parts) >= 3:
                    cpu_secs = max(0.0, float(parts[1]) - float(parts[0]))
                    loaded_pss = None if parts[2] == "null" else int(parts[2])
                    if len(parts) >= 5:
                        med_pss = None if parts[3] == "null" else int(parts[3])
                        peak_pss = None if parts[4] == "null" else int(parts[4])
                    if cpu_secs > 0.0 and parsed["elapsed_s"] > 0.0:
                        qps_core = parsed["qps"] / (cpu_secs / parsed["elapsed_s"])
            parsed.update({
                "cpu_secs": cpu_secs,
                "loaded_pss_kib": loaded_pss,
                "median_in_load_pss_kib": med_pss,
                "peak_in_load_pss_kib": peak_pss,
                "qps_per_cpu_core": qps_core,
            })
            if loaded_pss is not None:
                loaded_vals.append(loaded_pss)
            if med_pss is not None:
                med_vals.append(med_pss)
            if peak_pss is not None:
                peak_vals.append(peak_pss)
            runs.append(parsed)
        qps_vals = [x["qps"] for x in runs]
        cpu_vals = [x["cpu_secs"] for x in runs if x["cpu_secs"] is not None]
        eff_vals = [x["qps_per_cpu_core"] for x in runs if x["qps_per_cpu_core"] is not None]
        med_lat = statistics.median(x["avg_latency_us"] for x in runs)
        post_pss = int(round(statistics.median(loaded_vals))) if loaded_vals else None
        total_lost = sum(x["lost"] for x in runs)
        rows.append({
            "server": name,
            "version": versions.get(name),
            "available": True,
            "port": port,
            "workers": workers,
            "min_qps": min(qps_vals),
            "median_qps": statistics.median(qps_vals),
            "max_qps": max(qps_vals),
            "avg_latency_us": med_lat,
            "median_avg_latency_us": med_lat,
            "median_completed": int(round(statistics.median(x["completed"] for x in runs))),
            "median_lost": int(round(statistics.median(x["lost"] for x in runs))),
            "total_lost": total_lost,
            "median_loss_pct": statistics.median(x["loss_pct"] for x in runs),
            "median_noerror": int(round(statistics.median(x["noerror"] for x in runs))),
            "idle_pss_kib": idle_pss,
            "median_in_load_pss_kib": int(round(statistics.median(med_vals))) if med_vals else None,
            "peak_in_load_pss_kib": max(peak_vals) if peak_vals else None,
            "loaded_pss_kib": post_pss,
            "peak_rss_kib": rss,
            "cpu_secs": statistics.median(cpu_vals) if cpu_vals else None,
            "qps_per_cpu_core": statistics.median(eff_vals) if eff_vals else None,
            "runs": runs,
        })
    return rows

payload = {
    "schema_version": 1,
    "kind": "server_comparison_benchmark",
    "commit": commit_sha,
    "timestamp_utc": timestamp_utc,
    "reproduction_command": "benchmarks/compare_views.sh",
    "load_generator": "dnsperf",
    "bench_mode": "equal_cpu",
    "server_cpuset": server_cpuset,
    "client_cpuset": client_cpuset,
    "udp_duration": int(udp_dur),
    "tcp_duration": int(tcp_dur),
    "reps": reps,
    "config": {
        "bench_mode": "equal_cpu",
        "server_cpuset": server_cpuset,
        "client_cpuset": client_cpuset,
        "workers": workers,
        "repetitions": reps,
        "total_views": int(total_views),
        "active_view_idx": int(active_idx),
        "multi_client_active_views": mc_views,
        "multi_client_clients_per_view": int(mc_clients_per_view),
        "multi_client_threads_per_view": int(mc_threads_per_view),
        "shared_zones": int(shared_zones),
        "records_per_shared_zone": int(recs_per_shared),
        "udp_duration_s": int(udp_dur),
        "udp_clients": int(udp_clients),
        "udp_threads": int(udp_threads),
        "tcp_duration_s": int(tcp_dur),
        "tcp_clients": int(tcp_clients),
        "tcp_threads": int(tcp_threads),
        "warmup_duration_s": int(warmup_dur),
    },
    "host": {
        "cpu_model": cpu_model,
        "vcpus": int(vcpus),
        "kernel": kernel,
        "arch": arch,
    },
    "versions": versions,
    "workloads": {
        "multiview_authoritative_udp": collect("multiview_authoritative_udp"),
        "multiview_authoritative_tcp": collect("multiview_authoritative_tcp"),
        "multiview_multi_client_udp": collect("multiview_multi_client_udp", multi_client=True),
    },
}

out_dir = os.path.dirname(os.path.abspath(out_json))
if out_dir:
    os.makedirs(out_dir, exist_ok=True)
with open(out_json, "w") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")

def fmt_mib(kib):
    return f"{kib / 1024.0:.1f}" if kib is not None else "n/a"

print(f"\nResults written to {out_json} (commit {commit_sha}, {total_views} views, {shared_zones} shared zones)")
for title, key in [
    ("Multi-View Authoritative UDP (20 views, single late view)", "multiview_authoritative_udp"),
    ("Multi-View Authoritative TCP (20 views, single late view)", "multiview_authoritative_tcp"),
    (f"Multi-View Multi-Client UDP (20 views, {mc_views} active views)", "multiview_multi_client_udp"),
]:
    print(f"\n### {title}\n")
    print("| Server | Median QPS | Min–Max QPS | Avg Lat (us) | Lost (med/tot) | Loss (%) | Idle/Loaded PSS (MiB) | Peak RSS (MiB) | QPS/Core |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for row in payload["workloads"][key]:
        eff = f"{row['qps_per_cpu_core']:,.0f}" if row["qps_per_cpu_core"] is not None else "n/a"
        print(
            f"| {row['server']} | {row['median_qps']:,.0f} | "
            f"{row['min_qps']:,.0f}–{row['max_qps']:,.0f} | "
            f"{row['avg_latency_us']:.1f} | {row['median_lost']}/{row['total_lost']} | "
            f"{row['median_loss_pct']:.2f}% | "
            f"{fmt_mib(row['idle_pss_kib'])}/{fmt_mib(row['loaded_pss_kib'])} | "
            f"{fmt_mib(row['peak_rss_kib'])} | {eff} |"
        )
PY
