//! Benchmark evidence metadata schema and comparative performance formulas for **dnsr**.
//!
//! Implements the comparative formulas (`R_throughput`, `R_latency`, `R_memory`, `E_n`) and
//! qualified sustainable throughput checks required for reproducible engineering scoreboards.

use serde::{Deserialize, Serialize};

/// Complete evidence metadata required alongside every published benchmark run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkEvidence {
    /// Benchmark suite identifier (for example, `B01`).
    pub suite_id: String,
    /// Workload identifier (for example, `W01`).
    pub workload_id: String,
    /// Git commit SHA under test.
    pub git_commit: String,
    /// UTC build date (ISO-8601).
    pub build_date: String,
    /// Rust toolchain version string.
    pub rust_toolchain: String,
    /// Compiler flags (`RUSTFLAGS` and profile).
    pub compiler_flags: String,
    /// Operating system and kernel description.
    pub operating_system: String,
    /// CPU model and RAM summary.
    pub hardware_summary: String,
    /// Worker count used for this measurement.
    pub workers: u32,
    /// Number of measured repetitions (must be >= 5 for server qualification).
    pub repetitions: u32,
    /// Exact reproduction command.
    pub reproduction_command: String,
}

impl BenchmarkEvidence {
    /// Serializes this evidence metadata record as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Summary metrics for one server or microbenchmark measurement.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MeasurementSummary {
    /// Completed queries per second (median).
    pub completed_qps: f64,
    /// Incorrect DNS responses observed during the run.
    pub incorrect_responses: u64,
    /// Packet loss ratio in `[0.0, 1.0]`.
    pub packet_loss_ratio: f64,
    /// 99th-percentile response latency in microseconds.
    pub p99_latency_us: f64,
    /// Steady-state resident set size in bytes.
    pub steady_rss_bytes: u64,
}

/// Qualification thresholds defining sustainable throughput (`QPS_qualified`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QualificationThresholds {
    /// Maximum acceptable packet loss ratio (for example, `0.001` for 0.1%).
    pub max_loss_ratio: f64,
    /// Maximum acceptable p99 latency in microseconds.
    pub max_p99_latency_us: f64,
    /// Maximum acceptable resident set size in bytes.
    pub max_rss_bytes: u64,
}

/// Checks whether a measured run meets sustainable throughput qualification gates.
#[must_use]
pub fn is_qualified(
    measurement: &MeasurementSummary,
    thresholds: &QualificationThresholds,
) -> bool {
    measurement.completed_qps.is_finite()
        && measurement.completed_qps >= 0.0
        && measurement.packet_loss_ratio.is_finite()
        && (0.0..=1.0).contains(&measurement.packet_loss_ratio)
        && measurement.p99_latency_us.is_finite()
        && measurement.p99_latency_us >= 0.0
        && measurement.incorrect_responses == 0
        && measurement.packet_loss_ratio <= thresholds.max_loss_ratio
        && measurement.p99_latency_us <= thresholds.max_p99_latency_us
        && measurement.steady_rss_bytes <= thresholds.max_rss_bytes
}

/// Throughput ratio `QPS_dnsr / QPS_reference`. Values above `1.0` favor `dnsr`.
#[must_use]
pub fn throughput_ratio(dnsr_qps: f64, reference_qps: f64) -> Option<f64> {
    if dnsr_qps < 0.0 || reference_qps <= 0.0 || !dnsr_qps.is_finite() || !reference_qps.is_finite()
    {
        return None;
    }
    Some(dnsr_qps / reference_qps)
}

/// Latency ratio `Latency_reference / Latency_dnsr`. Values above `1.0` favor `dnsr`.
#[must_use]
pub fn latency_ratio(dnsr_latency: f64, reference_latency: f64) -> Option<f64> {
    if dnsr_latency <= 0.0
        || reference_latency < 0.0
        || !dnsr_latency.is_finite()
        || !reference_latency.is_finite()
    {
        return None;
    }
    Some(reference_latency / dnsr_latency)
}

/// Memory efficiency ratio `RSS_reference / RSS_dnsr`. Values above `1.0` favor `dnsr`.
#[must_use]
pub fn memory_ratio(dnsr_rss_bytes: u64, reference_rss_bytes: u64) -> Option<f64> {
    if dnsr_rss_bytes == 0 {
        return None;
    }
    Some(reference_rss_bytes as f64 / dnsr_rss_bytes as f64)
}

/// Multi-core scaling efficiency `QPS_n / (n * QPS_1)`.
#[must_use]
pub fn scaling_efficiency(qps_n: f64, qps_1: f64, workers: u32) -> Option<f64> {
    if workers == 0 || qps_n < 0.0 || qps_1 <= 0.0 || !qps_n.is_finite() || !qps_1.is_finite() {
        return None;
    }
    Some(qps_n / (f64::from(workers) * qps_1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparative_ratios_favor_faster_and_leaner_dnsr() {
        assert_eq!(throughput_ratio(110_000.0, 100_000.0), Some(1.1));
        assert_eq!(latency_ratio(80.0, 100.0), Some(1.25));
        assert_eq!(memory_ratio(8_000_000, 16_000_000), Some(2.0));
        assert_eq!(scaling_efficiency(360_000.0, 100_000.0, 4), Some(0.9));
        assert_eq!(throughput_ratio(100.0, 0.0), None);
        assert_eq!(throughput_ratio(-10.0, 100.0), None);
        assert_eq!(latency_ratio(0.0, 100.0), None);
        assert_eq!(latency_ratio(10.0, -5.0), None);
        assert_eq!(memory_ratio(0, 100), None);
        assert_eq!(scaling_efficiency(100.0, 100.0, 0), None);
        assert_eq!(scaling_efficiency(-1.0, 100.0, 2), None);
    }

    #[test]
    fn qualification_rejects_any_incorrect_or_negative_metric() {
        let thresholds = QualificationThresholds {
            max_loss_ratio: 0.001,
            max_p99_latency_us: 1_000.0,
            max_rss_bytes: 64 * 1024 * 1024,
        };
        let passing = MeasurementSummary {
            completed_qps: 250_000.0,
            incorrect_responses: 0,
            packet_loss_ratio: 0.0,
            p99_latency_us: 450.0,
            steady_rss_bytes: 16 * 1024 * 1024,
        };
        assert!(is_qualified(&passing, &thresholds));

        let invalid = MeasurementSummary {
            incorrect_responses: 1,
            ..passing
        };
        assert!(!is_qualified(&invalid, &thresholds));

        let neg_loss = MeasurementSummary {
            packet_loss_ratio: -0.01,
            ..passing
        };
        assert!(!is_qualified(&neg_loss, &thresholds));

        let neg_latency = MeasurementSummary {
            p99_latency_us: -1.0,
            ..passing
        };
        assert!(!is_qualified(&neg_latency, &thresholds));

        let nan_qps = MeasurementSummary {
            completed_qps: f64::NAN,
            ..passing
        };
        assert!(!is_qualified(&nan_qps, &thresholds));
    }
}
