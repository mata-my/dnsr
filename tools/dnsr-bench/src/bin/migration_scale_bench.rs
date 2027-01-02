//! Scale benchmark for the read-only BIND configuration migration auditor (`audit_named_conf_text`).
//!
//! Benchmarks all 4 view/CIDR tiers:
//! - `small_org`: 10 views, 100 CIDRs
//! - `university`: 100 views, 10,000 CIDRs
//! - `large_gov`: 500 views, 50,000 CIDRs
//! - `stress_qual`: 1,000 views, 100,000 CIDRs

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use dnsr_server::bind_migration::{
    BindAuditOptions, DEFAULT_MAX_SELECTOR_PROBES, MigrationAssuranceLevel,
    audit_named_conf_text_with_options,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct MigrationScaleReport {
    schema_version: u32,
    kind: &'static str,
    commit: String,
    timestamp_utc: String,
    tiers: Vec<TierReport>,
}

#[derive(Debug, Serialize)]
struct ModeResult {
    total_ms: f64,
    peak_rss_kib: Option<u64>,
    probes_evaluated: usize,
    assurance_level: MigrationAssuranceLevel,
    selector_equivalence_verified: bool,
    namespace_matrix_verified: bool,
}

#[derive(Debug, Serialize)]
struct TierReport {
    tier: &'static str,
    views: usize,
    cidrs: usize,
    interactive: ModeResult,
    full_qualification: ModeResult,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn git_head_short() -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("unknown"))
}

fn timestamp_utc() -> String {
    Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("unknown"))
}

fn read_self_peak_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/self/status").ok()?;
        for line in raw.lines() {
            if line.starts_with("VmHWM:") {
                return line.split_whitespace().nth(1)?.parse().ok();
            }
        }
    }
    None
}

/// Generates a valid BIND `named.conf` with `views` views (last view is catch-all `default`)
/// and `total_cidrs` disjoint `/30` CIDRs distributed evenly across the non-default views.
fn generate_named_conf(views: usize, total_cidrs: usize) -> String {
    let mut out = String::with_capacity(total_cidrs.saturating_mul(24).saturating_add(views * 128));
    let named_views = views.saturating_sub(1);
    let mut addr_cursor = 0x0a00_0000u32; // 10.0.0.0/8 base
    let mut remaining = total_cidrs;
    for v in 0..named_views {
        let views_left = named_views.saturating_sub(v);
        let quota = if views_left > 0 {
            remaining.div_ceil(views_left)
        } else {
            0
        };
        remaining = remaining.saturating_sub(quota);
        let _ = writeln!(out, "view \"v{v}\" {{");
        let _ = write!(out, "  match-clients {{");
        for _ in 0..quota {
            let a = (addr_cursor >> 24) & 0xFF;
            let b = (addr_cursor >> 16) & 0xFF;
            let c = (addr_cursor >> 8) & 0xFF;
            let d = addr_cursor & 0xFF;
            let _ = write!(out, " {a}.{b}.{c}.{d}/30;");
            addr_cursor = addr_cursor.wrapping_add(4);
        }
        let _ = writeln!(out, " }};");
        let _ = writeln!(
            out,
            "  zone \"z{v}.corp.example.\" IN {{ type primary; file \"z{v}.zone\"; }};"
        );
        let _ = writeln!(out, "}};");
    }
    let _ = writeln!(out, "view \"default\" {{");
    let _ = writeln!(out, "  match-clients {{ any; }};");
    let _ = writeln!(
        out,
        "  zone \"public.example.\" IN {{ type primary; file \"public.zone\"; }};"
    );
    let _ = writeln!(out, "}};");
    out
}

enum CliAction {
    Help,
    Run(Option<PathBuf>),
}

fn parse_out_arg() -> Result<CliAction, String> {
    let mut args = env::args().skip(1);
    let mut out = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" | "--output" | "-o" => {
                let p = args
                    .next()
                    .ok_or_else(|| String::from("--out requires a path"))?;
                out = Some(PathBuf::from(p));
            }
            "-h" | "--help" => {
                println!("Usage: migration_scale_bench [--out <PATH>]");
                return Ok(CliAction::Help);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(CliAction::Run(out))
}

fn write_json(path: &Path, report: &MigrationScaleReport) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create output dir: {e}"))?;
    }
    let json = sonic_rs::to_string_pretty(report).map_err(|e| format!("serialize JSON: {e}"))?;
    fs::write(path, format!("{json}\n")).map_err(|e| format!("write `{}`: {e}", path.display()))
}

fn main() -> ExitCode {
    let out_path = match parse_out_arg() {
        Ok(CliAction::Help) => return ExitCode::SUCCESS,
        Ok(CliAction::Run(p)) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let configs: &[(&'static str, usize, usize)] = &[
        ("small_org", 10, 100),
        ("university", 100, 10_000),
        ("large_gov", 500, 50_000),
        ("stress_qual", 1_000, 100_000),
    ];

    let mut tiers = Vec::with_capacity(configs.len());
    for &(tier, views, cidrs) in configs {
        let conf = generate_named_conf(views, cidrs);
        let t_int = Instant::now();
        let int_report = match audit_named_conf_text_with_options(
            "named.conf",
            &conf,
            BindAuditOptions {
                max_probes: Some(DEFAULT_MAX_SELECTOR_PROBES),
                ..Default::default()
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "error auditing interactive tier `{tier}` ({views} views, {cidrs} CIDRs): {e}"
                );
                return ExitCode::FAILURE;
            }
        };
        let int_ms = t_int.elapsed().as_secs_f64() * 1_000.0;
        let int_rss = read_self_peak_rss_kib();

        let t_full = Instant::now();
        let full_report = match audit_named_conf_text_with_options(
            "named.conf",
            &conf,
            BindAuditOptions {
                max_probes: None,
                ..Default::default()
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error auditing full tier `{tier}` ({views} views, {cidrs} CIDRs): {e}");
                return ExitCode::FAILURE;
            }
        };
        let full_ms = t_full.elapsed().as_secs_f64() * 1_000.0;
        let full_rss = read_self_peak_rss_kib();

        println!(
            "tier={tier} views={views} cidrs={cidrs} interactive={int_ms:.2}ms/{}probes/{:?} full={full_ms:.2}ms/{}probes/{:?}",
            int_report.completeness.selector_probes_evaluated,
            int_report.assurance_level,
            full_report.completeness.selector_probes_evaluated,
            full_report.assurance_level,
        );
        tiers.push(TierReport {
            tier,
            views,
            cidrs,
            interactive: ModeResult {
                total_ms: round2(int_ms),
                peak_rss_kib: int_rss,
                probes_evaluated: int_report.completeness.selector_probes_evaluated,
                assurance_level: int_report.assurance_level,
                selector_equivalence_verified: int_report
                    .completeness
                    .selector_equivalence_verified,
                namespace_matrix_verified: int_report.completeness.namespace_matrix_verified,
            },
            full_qualification: ModeResult {
                total_ms: round2(full_ms),
                peak_rss_kib: full_rss,
                probes_evaluated: full_report.completeness.selector_probes_evaluated,
                assurance_level: full_report.assurance_level,
                selector_equivalence_verified: full_report
                    .completeness
                    .selector_equivalence_verified,
                namespace_matrix_verified: full_report.completeness.namespace_matrix_verified,
            },
        });
    }

    let report = MigrationScaleReport {
        schema_version: 1,
        kind: "migration_auditor_scale_benchmark",
        commit: git_head_short(),
        timestamp_utc: timestamp_utc(),
        tiers,
    };

    if let Some(ref path) = out_path {
        if let Err(e) = write_json(path, &report) {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
        println!("Wrote {}", path.display());
    } else if let Ok(json) = sonic_rs::to_string_pretty(&report) {
        println!("{json}");
    }

    ExitCode::SUCCESS
}
