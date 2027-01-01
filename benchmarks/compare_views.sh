#!/usr/bin/env bash
set -euo pipefail

# Reproducible, equal-CPU 20-view comparative benchmark harness: dnsrd vs BIND 9 (named).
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

mkdir -p "${TMP_WORK}/raw" "${TMP_WORK}/dnsrd/zones" "${BIND_WORK}/zones"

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
        rm -f "${BIND_WORK}/named.conf" "${BIND_WORK}/named.log" "${BIND_WORK}/named.pid" \
            "${BIND_WORK}/session.key" "${BIND_WORK}/named_dump.db" "${BIND_WORK}/named.stats" \
            "${BIND_WORK}/named.memstats"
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

PORT_DNSRD=$((PORT_BASE + 0))
PORT_NAMED=$((PORT_BASE + 1))

# Generate identical 20-view config (19 CIDR views + 1 default catch-all, 10 shared zones,
# per-view portal.corp.example override zone). Client 127.0.0.1 matches view v15.
EXPECTED_IP="192.0.2.$((200 + ACTIVE_VIEW_IDX))"
QUERY_FILE="${TMP_WORK}/queries.txt"
DNSRD_CFG="${TMP_WORK}/dnsrd/dnsrd.toml"
NAMED_CFG="${BIND_WORK}/named.conf"

python3 - "${TMP_WORK}/dnsrd" "${BIND_WORK}" "${QUERY_FILE}" \
    "${PORT_DNSRD}" "${PORT_NAMED}" "${WORKERS}" \
    "${TOTAL_VIEWS}" "${ACTIVE_VIEW_IDX}" "${SHARED_ZONES}" "${RECORDS_PER_SHARED_ZONE}" \
    "${EXPECTED_IP}" <<'PY'
import os, sys

(
    dnsrd_dir, bind_dir, query_path,
    port_dnsrd, port_named, workers,
    total_views, active_idx, shared_zones, recs_per_shared,
    expected_ip,
) = sys.argv[1:]

total_views = int(total_views)
active_idx = int(active_idx)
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

queries = []
for z in range(shared_zones):
    origin = f"common-{z}.example."
    recs = [(f"host-{r}", f"10.50.{z}.{r}") for r in range(recs_per_shared)]
    fname = f"zones/common-{z}.zone"
    write_zone(os.path.join(dnsrd_dir, fname), origin, recs)
    write_zone(os.path.join(bind_dir, fname), origin, recs)
    for r in range(0, recs_per_shared, 5):
        queries.append(f"host-{r}.{origin} A\n")

for v in range(total_views):
    origin = "portal.corp.example."
    ip = expected_ip if v == active_idx else f"192.0.2.{100 + v}"
    fname = f"zones/portal-v{v}.zone"
    write_zone(os.path.join(dnsrd_dir, fname), origin, [("www", ip), ("api", ip)])
    write_zone(os.path.join(bind_dir, fname), origin, [("www", ip), ("api", ip)])

queries.extend(["www.portal.corp.example. A\n"] * 20)
with open(query_path, "w") as qf:
    qf.writelines(queries)

# dnsrd TOML config with [zone_sets.shared]
dlines = [
    "schema_version = 1\n\n",
    "[listeners]\n",
    f'udp = ["127.0.0.1:{port_dnsrd}"]\n',
    f'tcp = ["127.0.0.1:{port_dnsrd}"]\n',
    f"udp_workers = {workers}\n\n",
]
for z in range(shared_zones):
    dlines.append(
        f'[[zone_sets.shared]]\norigin = "common-{z}.example."\nfile = "zones/common-{z}.zone"\n\n'
    )
for v in range(total_views):
    if v == total_views - 1:
        dlines.append(
            f'[[views]]\nname = "default"\ndefault = true\nzone_sets = ["shared"]\n\n'
        )
    else:
        cidr = "127.0.0.1/32" if v == active_idx else f"10.{v}.0.0/24"
        dlines.append(
            f'[[views]]\nname = "v{v}"\nmatch_clients = ["{cidr}"]\nzone_sets = ["shared"]\n\n'
        )
    dlines.append(
        f'[[views.zones]]\norigin = "portal.corp.example."\nfile = "zones/portal-v{v}.zone"\n\n'
    )
with open(os.path.join(dnsrd_dir, "dnsrd.toml"), "w") as f:
    f.writelines(dlines)

# BIND 9 named.conf with equivalent 20 views and shared zone files
nlines = [
    "options {\n",
    f'    directory "{bind_dir}";\n',
    f'    pid-file "{bind_dir}/named.pid";\n',
    f'    session-keyfile "{bind_dir}/session.key";\n',
    f'    dump-file "{bind_dir}/named_dump.db";\n',
    f'    statistics-file "{bind_dir}/named.stats";\n',
    f'    memstatistics-file "{bind_dir}/named.memstats";\n',
    f"    listen-on port {port_named} {{ 127.0.0.1; }};\n",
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
        cidr = "127.0.0.1/32" if v == active_idx else f"10.{v}.0.0/24"
        nlines.append(f'view "v{v}" {{\n    match-clients {{ {cidr}; }};\n')
    for z in range(shared_zones):
        nlines.append(
            f'    zone "common-{z}.example." IN {{ type primary; file "{bind_dir}/zones/common-{z}.zone"; }};\n'
        )
    nlines.append(
        f'    zone "portal.corp.example." IN {{ type primary; file "{bind_dir}/zones/portal-v{v}.zone"; }};\n'
    )
    nlines.append("};\n\n")
with open(os.path.join(bind_dir, "named.conf"), "w") as f:
    f.writelines(nlines)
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

taskset -c "${SERVER_CPUSET}" "${DNSRD_BIN}" --config "${DNSRD_CFG}" --workers "${WORKERS}" \
    > "${TMP_WORK}/dnsrd.log" 2>&1 &
SERVER_PIDS["dnsrd"]=$!
SERVER_LOGS["dnsrd"]="${TMP_WORK}/dnsrd.log"
SERVER_PORTS["dnsrd"]="${PORT_DNSRD}"

taskset -c "${SERVER_CPUSET}" named -g -n "${WORKERS}" -c "${NAMED_CFG}" \
    > "${BIND_WORK}/named.log" 2>&1 &
SERVER_PIDS["named"]=$!
SERVER_LOGS["named"]="${BIND_WORK}/named.log"
SERVER_PORTS["named"]="${PORT_NAMED}"

wait_preflight "dnsrd" "${PORT_DNSRD}" udp
wait_preflight "dnsrd" "${PORT_DNSRD}" tcp
wait_preflight "named" "${PORT_NAMED}" udp
wait_preflight "named" "${PORT_NAMED}" tcp

printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["dnsrd"]}")" > "${TMP_WORK}/raw/idle_pss__dnsrd.txt"
printf '%s\n' "$(tree_pss_kib "${SERVER_PIDS["named"]}")" > "${TMP_WORK}/raw/idle_pss__named.txt"

run_one_probe() {
    local workload="$1"
    local name="$2"
    local port="$3"
    local proto="$4"
    local phase="$5"
    local out_file="${TMP_WORK}/raw/${workload}__${name}__${phase}.txt"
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
    local servers=("dnsrd" "named")
    echo ""
    echo "=== Workload: ${workload} (${proto}, ${TOTAL_VIEWS} views, ${SHARED_ZONES} shared zones, ${WORKERS} workers, ${REPS} alternating reps) ==="
    local s r idx count=2
    for s in "${servers[@]}"; do
        echo "  Warming up ${s}..."
        run_one_probe "${workload}" "${s}" "${SERVER_PORTS[$s]}" "${proto}" "warmup"
    done
    for r in $(seq 1 "${REPS}"); do
        for idx in $(seq 0 $((count - 1))); do
            s="${servers[$(((idx + r - 1) % count))]}"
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
    for s in "${servers[@]}"; do
        printf '%s\n' "$(tree_vmhwm_kib "${SERVER_PIDS[$s]}")" > "${TMP_WORK}/raw/${workload}__${s}__rss_kib.txt"
    done
}

run_workload "multiview_authoritative_udp" "udp"
run_workload "multiview_authoritative_tcp" "tcp"

stop_server "dnsrd"
stop_server "named"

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
    "${WARMUP_DURATION}" "${TOTAL_VIEWS}" "${ACTIVE_VIEW_IDX}" \
    "${SHARED_ZONES}" "${RECORDS_PER_SHARED_ZONE}" \
    "${CPU_MODEL}" "${VCPUS}" "${KERNEL}" "${ARCH}" \
    "${VER_DNSRD}" "${VER_NAMED}" "${VER_DNSPERF}" \
    "${PORT_DNSRD}" "${PORT_NAMED}" <<'PY'
import json, os, re, statistics, sys

(
    raw_dir, out_json, commit_sha, timestamp_utc,
    server_cpuset, client_cpuset, workers, reps,
    udp_dur, udp_clients, udp_threads,
    tcp_dur, tcp_clients, tcp_threads,
    warmup_dur, total_views, active_idx, shared_zones, recs_per_shared,
    cpu_model, vcpus, kernel, arch,
    ver_dnsrd, ver_named, ver_dnsperf,
    p_dnsrd, p_named,
) = sys.argv[1:]

reps = int(reps)
workers = int(workers)
versions = {"dnsrd": ver_dnsrd, "named": ver_named, "dnsperf": ver_dnsperf}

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

def read_opt_int(path):
    if not os.path.exists(path):
        return None
    with open(path) as f:
        val = f.read().strip()
    return int(val) if val and val != "null" else None

def collect(workload):
    rows = []
    for name, port in [("dnsrd", int(p_dnsrd)), ("named", int(p_named))]:
        rss = read_opt_int(os.path.join(raw_dir, f"{workload}__{name}__rss_kib.txt")) or 0
        idle_pss = read_opt_int(os.path.join(raw_dir, f"idle_pss__{name}.txt"))
        runs, loaded_vals, med_vals, peak_vals = [], [], [], []
        for r in range(1, reps + 1):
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
    ("Multi-View Authoritative UDP (20 views)", "multiview_authoritative_udp"),
    ("Multi-View Authoritative TCP (20 views)", "multiview_authoritative_tcp"),
]:
    print(f"\n### {title}\n")
    print("| Server | Median QPS | Min–Max QPS | Avg Lat (us) | Loss (%) | Idle/Loaded PSS (MiB) | Peak RSS (MiB) | QPS/Core |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for row in payload["workloads"][key]:
        eff = f"{row['qps_per_cpu_core']:,.0f}" if row["qps_per_cpu_core"] is not None else "n/a"
        print(
            f"| {row['server']} | {row['median_qps']:,.0f} | "
            f"{row['min_qps']:,.0f}–{row['max_qps']:,.0f} | "
            f"{row['avg_latency_us']:.1f} | {row['median_loss_pct']:.2f}% | "
            f"{fmt_mib(row['idle_pss_kib'])}/{fmt_mib(row['loaded_pss_kib'])} | "
            f"{fmt_mib(row['peak_rss_kib'])} | {eff} |"
        )
PY