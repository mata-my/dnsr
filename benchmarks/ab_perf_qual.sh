#!/usr/bin/env bash
set -euo pipefail

# Controlled separate-process alternating A/B/C performance reproducibility harness.
# Builds BOTH base_rev and head_rev from clean detached git worktrees (default fail-closed
# if the working tree is dirty when --head-rev is HEAD).
# Runs two experiments using pinned dnsrd and dnsperf processes:
#   1. revision_ab_udp & revision_ab_tcp: alternating [base_rev, head_rev] on identical
#      authoritative 20-view [zone_sets] config (Admin HTTP + counters + histograms ON).
#   2. observability_isolation_abc_udp: rotating [A_admin_only, B_counters_only,
#      C_counters_and_histograms, D_global_hist_and_view_counters] on head_rev
#      with Admin HTTP ON in all four modes.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

BASE_REV="79d0dac"
HEAD_REV="HEAD"
UDP_DURATION=15
TCP_DURATION=10
WARMUP_DURATION=2
REPS=3
WORKERS=4
UDP_CLIENTS=16
UDP_THREADS=4
TCP_CLIENTS=8
TCP_THREADS=2
SERVER_CPUSET="0-3"
CLIENT_CPUSET="4-15"
PORT_BASE=15551
TOTAL_VIEWS=20
ACTIVE_VIEW_IDX=15
MC_VIEWS=8
SHARED_ZONES=10
RECORDS_PER_SHARED_ZONE=50
ALLOW_DIRTY=0
OUT_JSON="coverage/evidence/r4-perf-reproducibility.json"

usage() {
    cat <<'EOF'
Usage: benchmarks/ab_perf_qual.sh [OPTIONS]

Options:
  --base-rev <REV>       Base git revision (default: 79d0dac)
  --head-rev <REV>       Head git revision (default: HEAD)
  --udp-duration <SEC>   dnsperf UDP timed duration per rep (default: 15)
  --tcp-duration <SEC>   dnsperf TCP timed duration per rep (default: 10)
  --warmup-duration <S>  dnsperf warmup duration per server (default: 2)
  --reps <N>             Alternating/rotating repetitions per experiment (default: 3)
  --workers <N>          Server worker count (default: 4)
  --server-cpuset <SET>  CPU set for dnsrd (default: 0-3)
  --client-cpuset <SET>  CPU set for dnsperf (default: 4-15)
  --port-base <PORT>     First loopback port to bind (default: 15551)
  --allow-dirty          Allow running with dirty working tree (recorded in JSON)
  --out, --output <PATH> Output JSON path (default: coverage/evidence/r4-perf-reproducibility.json)
  -h, --help             Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --base-rev) BASE_REV="$2"; shift 2 ;;
        --head-rev) HEAD_REV="$2"; shift 2 ;;
        --udp-duration) UDP_DURATION="$2"; shift 2 ;;
        --tcp-duration) TCP_DURATION="$2"; shift 2 ;;
        --warmup-duration) WARMUP_DURATION="$2"; shift 2 ;;
        --reps) REPS="$2"; shift 2 ;;
        --workers) WORKERS="$2"; shift 2 ;;
        --server-cpuset) SERVER_CPUSET="$2"; shift 2 ;;
        --client-cpuset) CLIENT_CPUSET="$2"; shift 2 ;;
        --port-base) PORT_BASE="$2"; shift 2 ;;
        --allow-dirty) ALLOW_DIRTY=1; shift ;;
        --out|--output|-o) OUT_JSON="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

for tool in git cargo rustc sha256sum taskset dig dnsperf python3; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${tool}' not found on PATH" >&2
        exit 1
    fi
done

DIRTY_STATUS="$(git -C "${ROOT_DIR}" status --porcelain)"
if [[ -n "${DIRTY_STATUS}" ]]; then
    WORKING_TREE_CLEAN="false"
    if [[ "${HEAD_REV}" == "HEAD" && "${ALLOW_DIRTY}" -eq 0 ]]; then
        echo "ERROR: working tree is dirty; commit changes first or pass --allow-dirty" >&2
        printf '%s\n' "${DIRTY_STATUS}" >&2
        exit 1
    fi
else
    WORKING_TREE_CLEAN="true"
fi

if [[ -n "${TMPDIR:-}" && -d "${TMPDIR}" && -w "${TMPDIR}" ]]; then
    BASE_TMP="${TMPDIR}"
else
    BASE_TMP="/tmp"
fi

TMP_WORK="${BASE_TMP}/dnsr-ab-work-$$"
BASE_WT="${BASE_TMP}/dnsr-ab-base-$$"
BASE_TARGET="${BASE_TMP}/dnsr-target-ab-base-$$"
HEAD_WT="${BASE_TMP}/dnsr-ab-head-$$"
HEAD_TARGET="${BASE_TMP}/dnsr-target-ab-head-$$"
HEAD_DEFAULT_TARGET="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"

mkdir -p "${TMP_WORK}/raw" "${TMP_WORK}/cfg/zones"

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
    if [[ -n "${BASE_WT}" && -d "${BASE_WT}" ]]; then
        git -C "${ROOT_DIR}" worktree remove --force "${BASE_WT}" >/dev/null 2>&1 || rm -rf "${BASE_WT}"
    fi
    if [[ -n "${BASE_TARGET}" && -d "${BASE_TARGET}" ]]; then
        rm -rf "${BASE_TARGET}"
    fi
    if [[ -n "${HEAD_WT}" && -d "${HEAD_WT}" ]]; then
        git -C "${ROOT_DIR}" worktree remove --force "${HEAD_WT}" >/dev/null 2>&1 || rm -rf "${HEAD_WT}"
    fi
    if [[ -n "${HEAD_TARGET}" && -d "${HEAD_TARGET}" ]]; then
        rm -rf "${HEAD_TARGET}"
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

BASE_COMMIT="$(git -C "${ROOT_DIR}" rev-parse --short "${BASE_REV}")"
BASE_COMMIT_FULL="$(git -C "${ROOT_DIR}" rev-parse "${BASE_REV}")"
HEAD_COMMIT="$(git -C "${ROOT_DIR}" rev-parse --short "${HEAD_REV}")"
HEAD_COMMIT_FULL="$(git -C "${ROOT_DIR}" rev-parse "${HEAD_REV}")"
BUILD_COMMAND="cargo build --release --locked -p dnsrd --bin dnsrd"
RUSTC_VERSION="$(rustc --version)"
CARGO_VERSION="$(cargo --version)"

echo "Building base revision ${BASE_REV} (${BASE_COMMIT}) from detached worktree ${BASE_WT}..."
git -C "${ROOT_DIR}" worktree add --detach "${BASE_WT}" "${BASE_REV}" >/dev/null
CARGO_TARGET_DIR="${BASE_TARGET}" TMPDIR="${BASE_TMP}" \
    cargo build --release --locked --manifest-path "${BASE_WT}/Cargo.toml" -p dnsrd --bin dnsrd
BASE_BIN="${BASE_TARGET}/release/dnsrd"

if [[ "${HEAD_REV}" == "HEAD" && "${WORKING_TREE_CLEAN}" == "false" && "${ALLOW_DIRTY}" -eq 1 ]]; then
    echo "WARNING: --allow-dirty enabled; building head from dirty working tree ${ROOT_DIR}..." >&2
    HEAD_WT=""
    HEAD_TARGET=""
    CARGO_TARGET_DIR="${HEAD_DEFAULT_TARGET}" TMPDIR="${BASE_TMP}" \
        cargo build --release --locked --manifest-path "${ROOT_DIR}/Cargo.toml" -p dnsrd --bin dnsrd
    HEAD_BIN="${HEAD_DEFAULT_TARGET}/release/dnsrd"
else
    echo "Building head revision ${HEAD_REV} (${HEAD_COMMIT}) from detached worktree ${HEAD_WT}..."
    git -C "${ROOT_DIR}" worktree add --detach "${HEAD_WT}" "${HEAD_REV}" >/dev/null
    CARGO_TARGET_DIR="${HEAD_TARGET}" TMPDIR="${BASE_TMP}" \
        cargo build --release --locked --manifest-path "${HEAD_WT}/Cargo.toml" -p dnsrd --bin dnsrd
    HEAD_BIN="${HEAD_TARGET}/release/dnsrd"
fi

if [[ ! -x "${BASE_BIN}" ]]; then
    echo "ERROR: base dnsrd binary not found at ${BASE_BIN}" >&2
    exit 1
fi
if [[ ! -x "${HEAD_BIN}" ]]; then
    echo "ERROR: head dnsrd binary not found at ${HEAD_BIN}" >&2
    exit 1
fi

BASE_BIN_SHA256="$(sha256sum "${BASE_BIN}" | awk '{print $1}')"
HEAD_BIN_SHA256="$(sha256sum "${HEAD_BIN}" | awk '{print $1}')"
VER_BASE="$("${BASE_BIN}" --version 2>&1 | head -n 1 || echo "dnsrd (${BASE_COMMIT})")"
VER_HEAD="$("${HEAD_BIN}" --version 2>&1 | head -n 1 || echo "dnsrd (${HEAD_COMMIT})")"
VER_DNSPERF="$(dpkg-query -W -f='dnsperf ${Version}\n' dnsperf 2>/dev/null | head -n 1 || echo "dnsperf")"

PORT_REV_BASE=$((PORT_BASE + 0))
PORT_REV_HEAD=$((PORT_BASE + 1))
PORT_REV_BASE_ADMIN=$((PORT_BASE + 2))
PORT_REV_HEAD_ADMIN=$((PORT_BASE + 3))
PORT_OBS_A=$((PORT_BASE + 4))
PORT_OBS_B=$((PORT_BASE + 5))
PORT_OBS_C=$((PORT_BASE + 6))
PORT_OBS_D=$((PORT_BASE + 7))
PORT_OBS_A_ADMIN=$((PORT_BASE + 8))
PORT_OBS_B_ADMIN=$((PORT_BASE + 9))
PORT_OBS_C_ADMIN=$((PORT_BASE + 10))
PORT_OBS_D_ADMIN=$((PORT_BASE + 11))
EXPECTED_IP="192.0.2.225"
QUERY_FILE="${TMP_WORK}/queries.txt"

python3 - "${TMP_WORK}/cfg" "${QUERY_FILE}" \
    "${PORT_REV_BASE}" "${PORT_REV_HEAD}" "${PORT_REV_BASE_ADMIN}" "${PORT_REV_HEAD_ADMIN}" \
    "${PORT_OBS_A}" "${PORT_OBS_B}" "${PORT_OBS_C}" "${PORT_OBS_D}" \
    "${PORT_OBS_A_ADMIN}" "${PORT_OBS_B_ADMIN}" "${PORT_OBS_C_ADMIN}" "${PORT_OBS_D_ADMIN}" \
    "${WORKERS}" "${TOTAL_VIEWS}" "${ACTIVE_VIEW_IDX}" "${MC_VIEWS}" \
    "${SHARED_ZONES}" "${RECORDS_PER_SHARED_ZONE}" "${EXPECTED_IP}" <<'PY'
import os, sys

(
    cfg_dir, query_path,
    port_rev_base, port_rev_head, port_rev_base_admin, port_rev_head_admin,
    port_obs_a, port_obs_b, port_obs_c, port_obs_d,
    port_obs_a_admin, port_obs_b_admin, port_obs_c_admin, port_obs_d_admin,
    workers, total_views, active_idx, mc_views,
    shared_zones, recs_per_shared, expected_ip,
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
    with open(path, "w") as f:
        f.writelines(lines)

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
    write_zone(os.path.join(cfg_dir, f"zones/common-{z}.zone"), origin, recs)
    for r in range(0, recs_per_shared, 5):
        queries.append(f"host-{r}.{origin} A\n")

for v in range(total_views):
    ip = view_override_ip(v)
    write_zone(
        os.path.join(cfg_dir, f"zones/portal-v{v}.zone"),
        "portal.corp.example.",
        [("www", ip), ("api", ip)],
    )

queries.extend(["www.portal.corp.example. A\n"] * 20)
with open(query_path, "w") as qf:
    qf.writelines(queries)

def write_cfg(filename, port, admin_port, global_histograms=None, view_metrics=None, view_histograms=None):
    lines = [
        "schema_version = 1\n\n",
        "[listeners]\n",
        f'udp = ["127.0.0.1:{port}"]\n',
        f'tcp = ["127.0.0.1:{port}"]\n',
        f"udp_workers = {workers}\n",
        f'admin_http = "127.0.0.1:{admin_port}"\n\n',
        "[observability]\n",
        "enabled = true\n",
    ]
    if global_histograms is not None:
        lines.append(f"global_histograms = {'true' if global_histograms else 'false'}\n")
    if view_metrics is not None:
        lines.append(f"view_metrics = {'true' if view_metrics else 'false'}\n")
    if view_histograms is not None:
        lines.append(f"view_histograms = {'true' if view_histograms else 'false'}\n")
    lines.append("\n")
    for z in range(shared_zones):
        lines.append(
            f'[[zone_sets.shared]]\norigin = "common-{z}.example."\nfile = "zones/common-{z}.zone"\n\n'
        )
    for v in range(total_views):
        if v == total_views - 1:
            lines.append('[[views]]\nname = "default"\ndefault = true\n')
        else:
            lines.append(f'[[views]]\nname = "v{v}"\nmatch_clients = ["{view_cidr(v)}"]\n')
        lines.append('zone_sets = ["shared"]\n\n')
        lines.append(
            f'[[views.zones]]\norigin = "portal.corp.example."\nfile = "zones/portal-v{v}.zone"\n\n'
        )
    with open(os.path.join(cfg_dir, filename), "w") as f:
        f.writelines(lines)

# Omit new keys on rev_base/rev_head so older base revisions (e.g. 79d0dac) accept identical config.
write_cfg("rev_base.toml", port_rev_base, port_rev_base_admin)
write_cfg("rev_head.toml", port_rev_head, port_rev_head_admin)
write_cfg("obs_a.toml", port_obs_a, port_obs_a_admin, global_histograms=False, view_metrics=False, view_histograms=False)
write_cfg("obs_b.toml", port_obs_b, port_obs_b_admin, global_histograms=False, view_metrics=True, view_histograms=False)
write_cfg("obs_c.toml", port_obs_c, port_obs_c_admin, global_histograms=True, view_metrics=True, view_histograms=True)
write_cfg("obs_d.toml", port_obs_d, port_obs_d_admin, global_histograms=True, view_metrics=True, view_histograms=False)
PY

wait_preflight() {
    local name="$1"
    local port="$2"
    local proto="$3"
    local log="${SERVER_LOGS[$name]}"
    local i out=""
    local extra=()
    if [[ "${proto}" == "tcp" ]]; then
        extra=(+tcp)
    fi
    for i in $(seq 1 40); do
        out="$(dig @127.0.0.1 -p "${port}" www.portal.corp.example. A "${extra[@]}" +time=1 +tries=1 +noall +comments +answer 2>/dev/null || true)"
        if grep -q "status: NOERROR" <<<"${out}" && grep -q "${EXPECTED_IP}" <<<"${out}"; then
            echo "Pre-flight OK: ${name} (${proto}, 127.0.0.1:${port})"
            return 0
        fi
        sleep 0.1
    done
    echo "ERROR: ${name} failed pre-flight on 127.0.0.1:${port} (${proto}). Last dig:" >&2
    printf '%s\n' "${out:-<empty>}" >&2
    cat "${log}" >&2 || true
    exit 1
}

check_metrics_mode() {
    local name="$1"
    local port="$2"
    local expect_view_counters="$3"
    local expect_view_histograms="$4"
    local expect_global_histograms="$5"
    python3 - "${name}" "${port}" "${expect_view_counters}" "${expect_view_histograms}" "${expect_global_histograms}" <<'PY'
import re, sys, time, urllib.request
name, port, exp_c, exp_h, exp_gh = (
    sys.argv[1],
    sys.argv[2],
    sys.argv[3] == "true",
    sys.argv[4] == "true",
    sys.argv[5] == "true",
)
url = f"http://127.0.0.1:{port}/metrics"
last_err = None
for _ in range(20):
    try:
        body = urllib.request.urlopen(url, timeout=3).read().decode("utf-8", errors="replace")
        has_c = "dnsr_view_queries_total" in body
        has_h = "dnsr_view_latency_microseconds_bucket" in body
        if has_c != exp_c:
            raise SystemExit(f"ERROR: {name} view counters expected={exp_c} got={has_c} ({url})")
        if has_h != exp_h:
            raise SystemExit(f"ERROR: {name} view histograms expected={exp_h} got={has_h} ({url})")
        if exp_h and ('le="2000"' not in body or 'le="10000"' not in body):
            raise SystemExit(f"ERROR: {name} missing 2ms/10ms histogram buckets ({url})")
        m = re.search(r"^dnsr_query_latency_microseconds_count\s+([0-9]+)$", body, re.M)
        if m is None:
            raise SystemExit(f"ERROR: {name} missing dnsr_query_latency_microseconds_count ({url})")
        gcount = int(m.group(1))
        if exp_gh and gcount <= 0:
            raise SystemExit(f"ERROR: {name} expected global histogram count > 0, got {gcount} ({url})")
        if not exp_gh and gcount != 0:
            raise SystemExit(f"ERROR: {name} expected global histogram count == 0, got {gcount} ({url})")
        print(f"Metrics pre-flight OK: {name} ({url}, counters={has_c}, histograms={has_h}, global_hist_count={gcount})")
        sys.exit(0)
    except Exception as exc:
        last_err = exc
        time.sleep(0.1)
raise SystemExit(f"ERROR: metrics endpoint {url} failed for {name}: {last_err}")
PY
}

start_dnsrd() {
    local name="$1"
    local bin="$2"
    local cfg="$3"
    local port="$4"
    local log="${TMP_WORK}/${name}.log"
    taskset -c "${SERVER_CPUSET}" "${bin}" --config "${cfg}" --workers "${WORKERS}" > "${log}" 2>&1 &
    SERVER_PIDS["${name}"]=$!
    SERVER_LOGS["${name}"]="${log}"
    SERVER_PORTS["${name}"]="${port}"
}

run_one_probe() {
    local exp="$1"
    local name="$2"
    local port="$3"
    local proto="$4"
    local phase="$5"
    local out_file="${TMP_WORK}/raw/${exp}__${name}__${phase}.txt"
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

run_rotating_experiment() {
    local exp="$1"
    local proto="$2"
    shift 2
    local names=("$@")
    local count="${#names[@]}"
    local dur
    if [[ "${proto}" == "tcp" ]]; then
        dur="${TCP_DURATION}"
    else
        dur="${UDP_DURATION}"
    fi
    echo ""
    echo "=== Experiment: ${exp} (${proto}, ${names[*]}, ${dur}s x ${REPS} rotating reps) ==="
    local s r idx
    for s in "${names[@]}"; do
        echo "  Warming up ${s}..."
        run_one_probe "${exp}" "${s}" "${SERVER_PORTS[$s]}" "${proto}" "warmup"
    done
    for r in $(seq 1 "${REPS}"); do
        for idx in $(seq 0 $((count - 1))); do
            s="${names[$(((idx + r - 1) % count))]}"
            echo "  Rep ${r}/${REPS}: ${s} (${proto}, 127.0.0.1:${SERVER_PORTS[$s]})"
            local cpu_before cpu_after loaded_pss pss_file sampler_pid med_pss peak_pss
            local target_pid="${SERVER_PIDS[$s]}"
            pss_file="${TMP_WORK}/raw/${exp}__${s}__rep-${r}.pss.samples"
            : > "${pss_file}"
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
            run_one_probe "${exp}" "${s}" "${SERVER_PORTS[$s]}" "${proto}" "rep-${r}"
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
                > "${TMP_WORK}/raw/${exp}__${s}__rep-${r}.sys.txt"
        done
    done
    for s in "${names[@]}"; do
        printf '%s\n' "$(tree_vmhwm_kib "${SERVER_PIDS[$s]}")" > "${TMP_WORK}/raw/${exp}__${s}__rss_kib.txt"
    done
}

# Experiment 1: base_rev vs head_rev (UDP and TCP, Admin HTTP + counters + histograms ON in both)
start_dnsrd "rev_base" "${BASE_BIN}" "${TMP_WORK}/cfg/rev_base.toml" "${PORT_REV_BASE}"
start_dnsrd "rev_head" "${HEAD_BIN}" "${TMP_WORK}/cfg/rev_head.toml" "${PORT_REV_HEAD}"
wait_preflight "rev_base" "${PORT_REV_BASE}" udp
wait_preflight "rev_base" "${PORT_REV_BASE}" tcp
wait_preflight "rev_head" "${PORT_REV_HEAD}" udp
wait_preflight "rev_head" "${PORT_REV_HEAD}" tcp
check_metrics_mode "rev_head" "${PORT_REV_HEAD_ADMIN}" true true true

run_rotating_experiment "revision_ab_udp" "udp" "rev_base" "rev_head"
run_rotating_experiment "revision_ab_tcp" "tcp" "rev_base" "rev_head"
stop_server "rev_base"
stop_server "rev_head"

# Experiment 2: 4-way observability isolation on head_rev (Admin HTTP ON in all four)
start_dnsrd "obs_a" "${HEAD_BIN}" "${TMP_WORK}/cfg/obs_a.toml" "${PORT_OBS_A}"
start_dnsrd "obs_b" "${HEAD_BIN}" "${TMP_WORK}/cfg/obs_b.toml" "${PORT_OBS_B}"
start_dnsrd "obs_c" "${HEAD_BIN}" "${TMP_WORK}/cfg/obs_c.toml" "${PORT_OBS_C}"
start_dnsrd "obs_d" "${HEAD_BIN}" "${TMP_WORK}/cfg/obs_d.toml" "${PORT_OBS_D}"
wait_preflight "obs_a" "${PORT_OBS_A}" udp
wait_preflight "obs_b" "${PORT_OBS_B}" udp
wait_preflight "obs_c" "${PORT_OBS_C}" udp
wait_preflight "obs_d" "${PORT_OBS_D}" udp
check_metrics_mode "A_admin_only" "${PORT_OBS_A_ADMIN}" false false false
check_metrics_mode "B_counters_only" "${PORT_OBS_B_ADMIN}" true false false
check_metrics_mode "C_counters_and_histograms" "${PORT_OBS_C_ADMIN}" true true true
check_metrics_mode "D_global_hist_and_view_counters" "${PORT_OBS_D_ADMIN}" true false true

run_rotating_experiment "observability_isolation_abc_udp" "udp" "obs_a" "obs_b" "obs_c" "obs_d"
stop_server "obs_a"
stop_server "obs_b"
stop_server "obs_c"
stop_server "obs_d"

CPU_MODEL="$(lscpu 2>/dev/null | awk -F: '/Model name:/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' || echo "unknown")"
VCPUS="$(nproc 2>/dev/null || echo 0)"
KERNEL="$(uname -sr)"
ARCH="$(uname -m)"
TIMESTAMP_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

if [[ -f /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]]; then
    GOVERNOR="$(tr -d '[:space:]' < /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
else
    GOVERNOR="virtualized/unavailable"
fi

python3 - "${TMP_WORK}/raw" "${OUT_JSON}" \
    "${BASE_REV}" "${BASE_COMMIT}" "${BASE_COMMIT_FULL}" \
    "${HEAD_REV}" "${HEAD_COMMIT}" "${HEAD_COMMIT_FULL}" \
    "${WORKING_TREE_CLEAN}" "${BASE_BIN_SHA256}" "${HEAD_BIN_SHA256}" \
    "${RUSTC_VERSION}" "${CARGO_VERSION}" "${BUILD_COMMAND}" \
    "${TIMESTAMP_UTC}" "${SERVER_CPUSET}" "${CLIENT_CPUSET}" \
    "${WORKERS}" "${REPS}" "${UDP_DURATION}" "${TCP_DURATION}" "${WARMUP_DURATION}" \
    "${UDP_CLIENTS}" "${UDP_THREADS}" "${TCP_CLIENTS}" "${TCP_THREADS}" \
    "${TOTAL_VIEWS}" "${SHARED_ZONES}" "${RECORDS_PER_SHARED_ZONE}" \
    "${CPU_MODEL}" "${VCPUS}" "${KERNEL}" "${ARCH}" "${GOVERNOR}" \
    "${VER_BASE}" "${VER_HEAD}" "${VER_DNSPERF}" <<'PY'
import json, os, re, statistics, sys

(
    raw_dir, out_json,
    base_rev, base_commit, base_commit_full,
    head_rev, head_commit, head_commit_full,
    working_tree_clean, base_bin_sha256, head_bin_sha256,
    rustc_version, cargo_version, build_command,
    timestamp_utc, server_cpuset, client_cpuset,
    workers, reps, udp_dur, tcp_dur, warmup_dur,
    udp_clients, udp_threads, tcp_clients, tcp_threads,
    total_views, shared_zones, recs_per_shared,
    cpu_model, vcpus, kernel, arch, governor,
    ver_base, ver_head, ver_dnsperf,
) = sys.argv[1:]

reps = int(reps)
workers = int(workers)

def read_cpu_mhz_summary():
    vals = []
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("cpu MHz"):
                    _, _, rhs = line.partition(":")
                    try:
                        vals.append(float(rhs.strip()))
                    except ValueError:
                        pass
    except OSError:
        return None
    if not vals:
        return None
    return {
        "samples": len(vals),
        "min_mhz": round(min(vals), 2),
        "median_mhz": round(statistics.median(vals), 2),
        "max_mhz": round(max(vals), 2),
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

    rcodes = {}
    rc_section = re.search(r"Response codes:\s+(.*?)(?:\n\s*\n|\n\s*[A-Z][a-z]+ [a-z]+:|\Z)", text, re.S)
    if rc_section:
        for name, count in re.findall(r"([A-Z0-9_]+)\s+(\d+)\s+\(", rc_section.group(1)):
            rcodes[name] = rcodes.get(name, 0) + int(count)
    noerror = rcodes.get("NOERROR", 0)
    nxdomain = rcodes.get("NXDOMAIN", 0)
    servfail = rcodes.get("SERVFAIL", 0)
    refused = rcodes.get("REFUSED", 0)
    other_rcodes = sum(
        cnt for code, cnt in rcodes.items()
        if code not in ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED")
    )
    unexpected_rcodes = max(0, completed - noerror)
    if unexpected_rcodes > 0:
        raise RuntimeError(
            f"Unexpected non-NOERROR responses ({unexpected_rcodes}) in {path}: {rcodes}"
        )
    successful_qps = (noerror / elapsed_s) if elapsed_s > 0.0 else 0.0
    return {
        "sent": sent,
        "completed": completed,
        "lost": lost,
        "elapsed_s": elapsed_s,
        "qps": qps,
        "avg_latency_us": avg_lat_s * 1_000_000.0,
        "noerror": noerror,
        "nxdomain": nxdomain,
        "servfail": servfail,
        "refused": refused,
        "other_rcodes": other_rcodes,
        "unexpected_rcodes": unexpected_rcodes,
        "successful_qps": successful_qps,
    }

def parse_opt_int(tok):
    return int(tok) if tok and tok.isdigit() else None

def summarize(exp, name):
    rows = []
    for r in range(1, reps + 1):
        dp_path = os.path.join(raw_dir, f"{exp}__{name}__rep-{r}.txt")
        sys_path = os.path.join(raw_dir, f"{exp}__{name}__rep-{r}.sys.txt")
        with open(dp_path) as f:
            dp = parse_dnsperf(f.read(), dp_path)
        with open(sys_path) as f:
            parts = f.read().strip().split()
        cpu_before = float(parts[0])
        cpu_after = float(parts[1])
        cpu_secs = max(0.0, cpu_after - cpu_before)
        loaded_pss = parse_opt_int(parts[2]) if len(parts) > 2 else None
        med_pss = parse_opt_int(parts[3]) if len(parts) > 3 else loaded_pss
        qps_per_core = (dp["completed"] / cpu_secs) if cpu_secs > 0.0 else None
        cpu_util_cores = (cpu_secs / dp["elapsed_s"]) if dp["elapsed_s"] > 0.0 else None
        rows.append({
            "rep": r,
            "qps": round(dp["qps"], 2),
            "sent": dp["sent"],
            "completed": dp["completed"],
            "lost": dp["lost"],
            "elapsed_s": round(dp["elapsed_s"], 4),
            "cpu_secs": round(cpu_secs, 4),
            "cpu_util_cores": round(cpu_util_cores, 4) if cpu_util_cores is not None else None,
            "qps_per_cpu_core": round(qps_per_core, 2) if qps_per_core is not None else None,
            "avg_latency_us": round(dp["avg_latency_us"], 2),
            "noerror": dp["noerror"],
            "nxdomain": dp["nxdomain"],
            "servfail": dp["servfail"],
            "refused": dp["refused"],
            "other_rcodes": dp["other_rcodes"],
            "unexpected_rcodes": dp["unexpected_rcodes"],
            "successful_qps": round(dp["successful_qps"], 2),
            "loaded_pss_kib": med_pss,
        })
    rss_path = os.path.join(raw_dir, f"{exp}__{name}__rss_kib.txt")
    peak_rss = None
    try:
        with open(rss_path) as f:
            peak_rss = parse_opt_int(f.read().strip())
    except OSError:
        pass
    qps_vals = [x["qps"] for x in rows]
    succ_qps_vals = [x["successful_qps"] for x in rows]
    noerror_vals = [x["noerror"] for x in rows]
    core_vals = [x["qps_per_cpu_core"] for x in rows if x["qps_per_cpu_core"] is not None]
    cpu_vals = [x["cpu_secs"] for x in rows]
    util_vals = [x["cpu_util_cores"] for x in rows if x["cpu_util_cores"] is not None]
    lat_vals = [x["avg_latency_us"] for x in rows]
    lost_vals = [x["lost"] for x in rows]
    pss_vals = [x["loaded_pss_kib"] for x in rows if x["loaded_pss_kib"] is not None]
    med_util = statistics.median(util_vals) if util_vals else None
    total_lost = sum(lost_vals)
    total_unexpected_rcodes = sum(x["unexpected_rcodes"] for x in rows)
    if total_lost > 0 or total_unexpected_rcodes > 0:
        validity_classification = "invalid"
    elif med_util is not None and med_util >= 0.5 * workers:
        validity_classification = "capacity"
    else:
        validity_classification = "comparative_throttled"
    return {
        "median_qps": round(statistics.median(qps_vals), 2),
        "median_successful_qps": round(statistics.median(succ_qps_vals), 2),
        "min_qps": round(min(qps_vals), 2),
        "max_qps": round(max(qps_vals), 2),
        "qps_per_cpu_core": round(statistics.median(core_vals), 2) if core_vals else None,
        "cpu_secs": round(statistics.median(cpu_vals), 4),
        "cpu_util_cores": round(med_util, 4) if med_util is not None else None,
        "validity_classification": validity_classification,
        "avg_latency_us": round(statistics.median(lat_vals), 2),
        "median_lost": int(round(statistics.median(lost_vals))),
        "total_lost": total_lost,
        "median_noerror": int(round(statistics.median(noerror_vals))),
        "total_nxdomain": sum(x["nxdomain"] for x in rows),
        "total_servfail": sum(x["servfail"] for x in rows),
        "total_refused": sum(x["refused"] for x in rows),
        "total_unexpected_rcodes": total_unexpected_rcodes,
        "loaded_pss_kib": int(round(statistics.median(pss_vals))) if pss_vals else None,
        "peak_rss_kib": peak_rss,
        "reps": rows,
    }

def pct_delta(after, before):
    if after is None or before is None or before == 0:
        return None
    return round(((after - before) / before) * 100.0, 2)

rev_udp_base = summarize("revision_ab_udp", "rev_base")
rev_udp_head = summarize("revision_ab_udp", "rev_head")
rev_tcp_base = summarize("revision_ab_tcp", "rev_base")
rev_tcp_head = summarize("revision_ab_tcp", "rev_head")
obs_a = summarize("observability_isolation_abc_udp", "obs_a")
obs_b = summarize("observability_isolation_abc_udp", "obs_b")
obs_c = summarize("observability_isolation_abc_udp", "obs_c")
obs_d = summarize("observability_isolation_abc_udp", "obs_d")

report = {
    "schema_version": 1,
    "kind": "perf_reproducibility_ab",
    "base_rev": base_rev,
    "base_commit": base_commit,
    "base_commit_full": base_commit_full,
    "head_rev": head_rev,
    "head_commit": head_commit,
    "head_commit_full": head_commit_full,
    "working_tree_clean": working_tree_clean == "true",
    "base_binary_sha256": base_bin_sha256,
    "head_binary_sha256": head_bin_sha256,
    "rustc_version": rustc_version,
    "cargo_version": cargo_version,
    "build_command": build_command,
    "timestamp_utc": timestamp_utc,
    "reproduction_command": (
        f"benchmarks/ab_perf_qual.sh --base-rev {base_rev} --head-rev {head_rev} "
        f"--udp-duration {udp_dur} --tcp-duration {tcp_dur} --reps {reps} --out {out_json}"
    ),
    "versions": {
        "base": ver_base,
        "head": ver_head,
        "dnsperf": ver_dnsperf,
    },
    "config": {
        "workers": workers,
        "reps": reps,
        "udp_duration_s": int(udp_dur),
        "tcp_duration_s": int(tcp_dur),
        "warmup_duration_s": int(warmup_dur),
        "udp_clients": int(udp_clients),
        "udp_threads": int(udp_threads),
        "tcp_clients": int(tcp_clients),
        "tcp_threads": int(tcp_threads),
        "server_cpuset": server_cpuset,
        "client_cpuset": client_cpuset,
        "total_views": int(total_views),
        "shared_zones": int(shared_zones),
        "records_per_shared_zone": int(recs_per_shared),
    },
    "host": {
        "cpu_model": cpu_model,
        "vcpus": int(vcpus),
        "kernel": kernel,
        "arch": arch,
        "cpu_mhz_summary": read_cpu_mhz_summary(),
        "scaling_governor": governor,
    },
    "revision_ab_udp": {
        "base": rev_udp_base,
        "head": rev_udp_head,
        "delta_qps_pct": pct_delta(rev_udp_head["median_qps"], rev_udp_base["median_qps"]),
        "delta_qps_per_core_pct": pct_delta(rev_udp_head["qps_per_cpu_core"], rev_udp_base["qps_per_cpu_core"]),
        "delta_avg_latency_us_pct": pct_delta(rev_udp_head["avg_latency_us"], rev_udp_base["avg_latency_us"]),
    },
    "revision_ab_tcp": {
        "base": rev_tcp_base,
        "head": rev_tcp_head,
        "delta_qps_pct": pct_delta(rev_tcp_head["median_qps"], rev_tcp_base["median_qps"]),
        "delta_qps_per_core_pct": pct_delta(rev_tcp_head["qps_per_cpu_core"], rev_tcp_base["qps_per_cpu_core"]),
        "delta_avg_latency_us_pct": pct_delta(rev_tcp_head["avg_latency_us"], rev_tcp_base["avg_latency_us"]),
    },
    "observability_isolation_abc_udp": {
        "A_admin_only": obs_a,
        "B_counters_only": obs_b,
        "C_counters_and_histograms": obs_c,
        "D_global_hist_and_view_counters": obs_d,
        "counter_delta_qps_pct": pct_delta(obs_b["median_qps"], obs_a["median_qps"]),
        "counter_delta_qps_per_core_pct": pct_delta(obs_b["qps_per_cpu_core"], obs_a["qps_per_cpu_core"]),
        "histogram_delta_qps_pct": pct_delta(obs_c["median_qps"], obs_b["median_qps"]),
        "histogram_delta_qps_per_core_pct": pct_delta(obs_c["qps_per_cpu_core"], obs_b["qps_per_cpu_core"]),
        "global_hist_only_delta_qps_pct": pct_delta(obs_d["median_qps"], obs_b["median_qps"]),
        "global_hist_only_delta_qps_per_core_pct": pct_delta(obs_d["qps_per_cpu_core"], obs_b["qps_per_cpu_core"]),
        "view_hist_only_delta_qps_pct": pct_delta(obs_c["median_qps"], obs_d["median_qps"]),
        "view_hist_only_delta_qps_per_core_pct": pct_delta(obs_c["qps_per_cpu_core"], obs_d["qps_per_cpu_core"]),
        "global_hist_and_view_counters_delta_qps_pct": pct_delta(obs_d["median_qps"], obs_a["median_qps"]),
        "global_hist_and_view_counters_delta_qps_per_core_pct": pct_delta(obs_d["qps_per_cpu_core"], obs_a["qps_per_cpu_core"]),
        "total_delta_qps_pct": pct_delta(obs_c["median_qps"], obs_a["median_qps"]),
        "total_delta_qps_per_core_pct": pct_delta(obs_c["qps_per_cpu_core"], obs_a["qps_per_cpu_core"]),
    },
}

out_dir = os.path.dirname(out_json)
if out_dir:
    os.makedirs(out_dir, exist_ok=True)
with open(out_json, "w") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

print(f"\nWrote {out_json}")
PY
