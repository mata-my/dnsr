//! Zero-dependency Prometheus text exposition formatter for [`MetricsSnapshot`].

use std::fmt::Write;

use crate::metrics::{LATENCY_BUCKET_BOUNDS_US, MetricsSnapshot, VIEW_LATENCY_BUCKET_BOUNDS_US};

/// Renders `snapshot` in Prometheus text exposition format (`version=0.0.4`).
///
/// Uses fixed cardinality labels only (`transport`, `rcode`, `qtype`, `le`).
/// Histogram bucket values are accumulated to satisfy Prometheus monotonicity rules.
#[must_use]
pub fn render_prometheus(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(out, "# HELP dnsr_queries_total Total DNS queries observed.");
    let _ = writeln!(out, "# TYPE dnsr_queries_total counter");
    let _ = writeln!(out, "dnsr_queries_total {}", snapshot.queries_total);

    let _ = writeln!(
        out,
        "# HELP dnsr_responses_total Total DNS responses emitted."
    );
    let _ = writeln!(out, "# TYPE dnsr_responses_total counter");
    let _ = writeln!(out, "dnsr_responses_total {}", snapshot.responses_total);

    let _ = writeln!(
        out,
        "# HELP dnsr_queries_by_transport_total DNS queries by transport."
    );
    let _ = writeln!(out, "# TYPE dnsr_queries_by_transport_total counter");
    let _ = writeln!(
        out,
        "dnsr_queries_by_transport_total{{transport=\"udp\"}} {}",
        snapshot.udp_queries
    );
    let _ = writeln!(
        out,
        "dnsr_queries_by_transport_total{{transport=\"tcp\"}} {}",
        snapshot.tcp_queries
    );
    let _ = writeln!(
        out,
        "dnsr_queries_by_transport_total{{transport=\"in_memory\"}} {}",
        snapshot.in_memory_queries
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_dropped_queries_total Queries shed due to limits."
    );
    let _ = writeln!(out, "# TYPE dnsr_dropped_queries_total counter");
    let _ = writeln!(
        out,
        "dnsr_dropped_queries_total {}",
        snapshot.dropped_queries
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_errors_total Internal query processing errors."
    );
    let _ = writeln!(out, "# TYPE dnsr_errors_total counter");
    let _ = writeln!(out, "dnsr_errors_total {}", snapshot.errors_total);

    let _ = writeln!(
        out,
        "# HELP dnsr_truncated_responses_total Responses emitted with TC=1."
    );
    let _ = writeln!(out, "# TYPE dnsr_truncated_responses_total counter");
    let _ = writeln!(
        out,
        "dnsr_truncated_responses_total {}",
        snapshot.truncated_responses
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_response_bytes_total Total response wire bytes emitted."
    );
    let _ = writeln!(out, "# TYPE dnsr_response_bytes_total counter");
    let _ = writeln!(
        out,
        "dnsr_response_bytes_total {}",
        snapshot.response_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_responses_by_rcode_total Responses grouped by RCODE."
    );
    let _ = writeln!(out, "# TYPE dnsr_responses_by_rcode_total counter");
    for (label, count) in [
        ("NOERROR", snapshot.rcodes.noerror),
        ("FORMERR", snapshot.rcodes.formerr),
        ("SERVFAIL", snapshot.rcodes.servfail),
        ("NXDOMAIN", snapshot.rcodes.nxdomain),
        ("NOTIMP", snapshot.rcodes.notimp),
        ("REFUSED", snapshot.rcodes.refused),
        ("BADVERS", snapshot.rcodes.badvers),
        ("OTHER", snapshot.rcodes.other),
    ] {
        let _ = writeln!(
            out,
            "dnsr_responses_by_rcode_total{{rcode=\"{label}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP dnsr_queries_by_qtype_total Queries grouped by QTYPE bucket."
    );
    let _ = writeln!(out, "# TYPE dnsr_queries_by_qtype_total counter");
    for (label, count) in [
        ("A", snapshot.qtypes.a),
        ("AAAA", snapshot.qtypes.aaaa),
        ("NS", snapshot.qtypes.ns),
        ("CNAME", snapshot.qtypes.cname),
        ("SOA", snapshot.qtypes.soa),
        ("MX", snapshot.qtypes.mx),
        ("TXT", snapshot.qtypes.txt),
        ("SRV", snapshot.qtypes.srv),
        ("SVCB_HTTPS", snapshot.qtypes.svcb_https),
        ("DNSSEC", snapshot.qtypes.dnssec),
        ("OTHER", snapshot.qtypes.other),
    ] {
        let _ = writeln!(
            out,
            "dnsr_queries_by_qtype_total{{qtype=\"{label}\"}} {count}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP dnsr_query_latency_microseconds Query latency histogram in microseconds."
    );
    let _ = writeln!(out, "# TYPE dnsr_query_latency_microseconds histogram");
    let mut cumulative: u64 = 0;
    for (idx, &bound) in LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
        let bucket = snapshot.latency_buckets.get(idx).copied().unwrap_or(0);
        cumulative = cumulative.saturating_add(bucket);
        let _ = writeln!(
            out,
            "dnsr_query_latency_microseconds_bucket{{le=\"{bound}\"}} {cumulative}"
        );
    }
    let inf_bucket = snapshot
        .latency_buckets
        .get(LATENCY_BUCKET_BOUNDS_US.len())
        .copied()
        .unwrap_or(0);
    cumulative = cumulative.saturating_add(inf_bucket);
    let _ = writeln!(
        out,
        "dnsr_query_latency_microseconds_bucket{{le=\"+Inf\"}} {cumulative}"
    );
    let _ = writeln!(
        out,
        "dnsr_query_latency_microseconds_sum {}",
        snapshot.latency_sum_us
    );
    let _ = writeln!(
        out,
        "dnsr_query_latency_microseconds_count {}",
        snapshot.latency_count
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_zone_reloads_total Total zone or config reload attempts."
    );
    let _ = writeln!(out, "# TYPE dnsr_zone_reloads_total counter");
    let _ = writeln!(
        out,
        "dnsr_zone_reloads_total {}",
        snapshot.zone_reloads_total
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_zone_reload_errors_total Failed zone or config reload attempts."
    );
    let _ = writeln!(out, "# TYPE dnsr_zone_reload_errors_total counter");
    let _ = writeln!(
        out,
        "dnsr_zone_reload_errors_total {}",
        snapshot.zone_reload_errors_total
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_active_zones Number of currently loaded authoritative zones."
    );
    let _ = writeln!(out, "# TYPE dnsr_active_zones gauge");
    let _ = writeln!(out, "dnsr_active_zones {}", snapshot.active_zones);

    let _ = writeln!(
        out,
        "# HELP dnsr_telemetry_dropped_events_total Dropped bounded operational events."
    );
    let _ = writeln!(out, "# TYPE dnsr_telemetry_dropped_events_total counter");
    let _ = writeln!(
        out,
        "dnsr_telemetry_dropped_events_total {}",
        snapshot.telemetry_dropped_events
    );

    let _ = writeln!(
        out,
        "# HELP dnsr_lkg_persist_total Last-known-good bundle persistence outcomes."
    );
    let _ = writeln!(out, "# TYPE dnsr_lkg_persist_total counter");
    let _ = writeln!(
        out,
        "dnsr_lkg_persist_total{{status=\"success\"}} {}",
        snapshot.lkg_persist_success_total
    );
    let _ = writeln!(
        out,
        "dnsr_lkg_persist_total{{status=\"failure\"}} {}",
        snapshot.lkg_persist_failures_total
    );

    if !snapshot.view_metrics.is_empty() {
        let _ = writeln!(
            out,
            "# HELP dnsr_view_queries_total Total DNS queries routed per view."
        );
        let _ = writeln!(out, "# TYPE dnsr_view_queries_total counter");
        for vm in &snapshot.view_metrics {
            let _ = write!(out, "dnsr_view_queries_total{{view=\"");
            write_escaped_label(&mut out, &vm.view);
            let _ = writeln!(out, "\"}} {}", vm.queries_total);
        }

        if snapshot.view_metrics.iter().any(|vm| vm.histograms_enabled) {
            let _ = writeln!(
                out,
                "# HELP dnsr_view_latency_microseconds Per-view query latency histogram in microseconds."
            );
            let _ = writeln!(out, "# TYPE dnsr_view_latency_microseconds histogram");
            for vm in snapshot
                .view_metrics
                .iter()
                .filter(|vm| vm.histograms_enabled)
            {
                for (idx, &bound) in VIEW_LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
                    let val = vm.latency_buckets_cumulative.get(idx).copied().unwrap_or(0);
                    let _ = write!(out, "dnsr_view_latency_microseconds_bucket{{view=\"");
                    write_escaped_label(&mut out, &vm.view);
                    let _ = writeln!(out, "\",le=\"{bound}\"}} {val}");
                }
                let inf = vm
                    .latency_buckets_cumulative
                    .get(VIEW_LATENCY_BUCKET_BOUNDS_US.len())
                    .copied()
                    .unwrap_or(0);
                let _ = write!(out, "dnsr_view_latency_microseconds_bucket{{view=\"");
                write_escaped_label(&mut out, &vm.view);
                let _ = writeln!(out, "\",le=\"+Inf\"}} {inf}");
                let _ = write!(out, "dnsr_view_latency_microseconds_sum{{view=\"");
                write_escaped_label(&mut out, &vm.view);
                let _ = writeln!(out, "\"}} {}", vm.latency_sum_us);
                let _ = write!(out, "dnsr_view_latency_microseconds_count{{view=\"");
                write_escaped_label(&mut out, &vm.view);
                let _ = writeln!(out, "\"}} {inf}");
            }
        }

        let _ = writeln!(
            out,
            "# HELP dnsr_view_cache_outcomes_total Per-view cache outcomes."
        );
        let _ = writeln!(out, "# TYPE dnsr_view_cache_outcomes_total counter");
        for vm in &snapshot.view_metrics {
            for (outcome, count) in [
                ("hit", vm.cache_hits),
                ("miss", vm.cache_misses),
                ("stale", vm.cache_stale),
            ] {
                let _ = write!(out, "dnsr_view_cache_outcomes_total{{view=\"");
                write_escaped_label(&mut out, &vm.view);
                let _ = writeln!(out, "\",outcome=\"{outcome}\"}} {count}");
            }
        }

        let _ = writeln!(
            out,
            "# HELP dnsr_view_policy_outcomes_total Per-view policy outcomes."
        );
        let _ = writeln!(out, "# TYPE dnsr_view_policy_outcomes_total counter");
        for vm in &snapshot.view_metrics {
            for (action, count) in [
                ("allow", vm.policy_allow),
                ("block", vm.policy_block),
                ("redirect", vm.policy_redirect),
                ("log", vm.policy_log),
            ] {
                let _ = write!(out, "dnsr_view_policy_outcomes_total{{view=\"");
                write_escaped_label(&mut out, &vm.view);
                let _ = writeln!(out, "\",action=\"{action}\"}} {count}");
            }
        }
    }

    out
}

fn write_escaped_label(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dnsr_proto::{RecordType, ResponseCode};

    use super::*;
    use crate::metrics::MetricsRegistry;
    use crate::observer::{QueryObservation, TransportKind};

    #[test]
    fn prometheus_output_emits_cumulative_buckets_and_fixed_labels() {
        let reg = MetricsRegistry::new();
        reg.record_query(&QueryObservation {
            transport: TransportKind::Udp,
            qtype: Some(RecordType::A),
            rcode: ResponseCode::NOERROR,
            truncated: false,
            latency_us: 30,
            response_bytes: 50,
        });
        reg.record_query(&QueryObservation {
            transport: TransportKind::Tcp,
            qtype: Some(RecordType::AAAA),
            rcode: ResponseCode::NXDOMAIN,
            truncated: true,
            latency_us: 2_000,
            response_bytes: 120,
        });
        reg.record_query(&QueryObservation {
            transport: TransportKind::Udp,
            qtype: Some(RecordType::TXT),
            rcode: ResponseCode::REFUSED,
            truncated: false,
            latency_us: 1_000_000,
            response_bytes: 40,
        });
        reg.set_active_zones(2);
        reg.record_lkg_persist(true);
        reg.record_lkg_persist(false);

        let text = render_prometheus(&reg.snapshot());
        assert!(text.contains("# TYPE dnsr_queries_total counter\ndnsr_queries_total 3\n"));
        assert!(text.contains("dnsr_queries_by_transport_total{transport=\"udp\"} 2\n"));
        assert!(text.contains("dnsr_queries_by_transport_total{transport=\"tcp\"} 1\n"));
        assert!(text.contains("dnsr_responses_by_rcode_total{rcode=\"NOERROR\"} 1\n"));
        assert!(text.contains("dnsr_responses_by_rcode_total{rcode=\"NXDOMAIN\"} 1\n"));
        assert!(text.contains("dnsr_responses_by_rcode_total{rcode=\"REFUSED\"} 1\n"));
        assert!(text.contains("dnsr_queries_by_qtype_total{qtype=\"A\"} 1\n"));
        assert!(text.contains("dnsr_queries_by_qtype_total{qtype=\"AAAA\"} 1\n"));
        assert!(text.contains("dnsr_queries_by_qtype_total{qtype=\"TXT\"} 1\n"));
        assert!(text.contains("dnsr_query_latency_microseconds_bucket{le=\"50\"} 1\n"));
        assert!(text.contains("dnsr_query_latency_microseconds_bucket{le=\"5000\"} 2\n"));
        assert!(text.contains("dnsr_query_latency_microseconds_bucket{le=\"+Inf\"} 3\n"));
        assert!(text.contains("dnsr_query_latency_microseconds_count 3\n"));
        assert!(text.contains("dnsr_active_zones 2\n"));
        assert!(text.contains("dnsr_lkg_persist_total{status=\"success\"} 1\n"));
        assert!(text.contains("dnsr_lkg_persist_total{status=\"failure\"} 1\n"));
    }

    #[test]
    fn prometheus_output_renders_per_view_series_with_escaped_labels() {
        use std::sync::Arc;

        use crate::metrics::{PolicyOutcome, ViewCacheOutcome, ViewMetricsRegistry};

        let vm = Arc::new(ViewMetricsRegistry::new(["alpha\"1\\x\ny"]));
        vm.record(
            0,
            150,
            Some(ViewCacheOutcome::Hit),
            Some(PolicyOutcome::Allow),
        );
        vm.record(
            0,
            250,
            Some(ViewCacheOutcome::Miss),
            Some(PolicyOutcome::Block),
        );
        vm.record(
            0,
            100,
            Some(ViewCacheOutcome::Stale),
            Some(PolicyOutcome::Redirect),
        );
        vm.record(0, 50, None, Some(PolicyOutcome::Log));

        let reg = MetricsRegistry::new();
        reg.set_view_metrics(Some(vm));
        let text = render_prometheus(&reg.snapshot());
        let escaped = "alpha\\\"1\\\\x\\ny";
        assert!(text.contains(&format!(
            "dnsr_view_queries_total{{view=\"{escaped}\"}} 4\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_bucket{{view=\"{escaped}\",le=\"50\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_bucket{{view=\"{escaped}\",le=\"100\"}} 2\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_bucket{{view=\"{escaped}\",le=\"250\"}} 4\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_bucket{{view=\"{escaped}\",le=\"2000\"}} 4\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_bucket{{view=\"{escaped}\",le=\"10000\"}} 4\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_bucket{{view=\"{escaped}\",le=\"+Inf\"}} 4\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_sum{{view=\"{escaped}\"}} 550\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_latency_microseconds_count{{view=\"{escaped}\"}} 4\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_cache_outcomes_total{{view=\"{escaped}\",outcome=\"hit\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_cache_outcomes_total{{view=\"{escaped}\",outcome=\"miss\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_cache_outcomes_total{{view=\"{escaped}\",outcome=\"stale\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_policy_outcomes_total{{view=\"{escaped}\",action=\"allow\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_policy_outcomes_total{{view=\"{escaped}\",action=\"block\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_policy_outcomes_total{{view=\"{escaped}\",action=\"redirect\"}} 1\n"
        )));
        assert!(text.contains(&format!(
            "dnsr_view_policy_outcomes_total{{view=\"{escaped}\",action=\"log\"}} 1\n"
        )));
    }

    #[test]
    fn counters_only_view_metrics_omits_latency_histogram_series() {
        use crate::metrics::{PolicyOutcome, ViewCacheOutcome, ViewMetricsRegistry};
        use std::sync::Arc;
        let vm = Arc::new(ViewMetricsRegistry::new(["alpha"]).with_histograms_enabled(false));
        vm.record(
            0,
            1_500,
            Some(ViewCacheOutcome::Hit),
            Some(PolicyOutcome::Allow),
        );
        let snap = vm.snapshot();
        assert_eq!(snap.len(), 1);
        if let Some(first) = snap.first() {
            assert_eq!(first.queries_total, 1);
            assert_eq!(first.latency_count, 0);
            assert_eq!(first.latency_sum_us, 0);
            assert!(!first.histograms_enabled);
        }
        let reg = MetricsRegistry::new();
        reg.set_view_metrics(Some(vm));
        let text = render_prometheus(&reg.snapshot());
        assert!(text.contains("dnsr_view_queries_total{view=\"alpha\"} 1\n"));
        assert!(
            text.contains("dnsr_view_cache_outcomes_total{view=\"alpha\",outcome=\"hit\"} 1\n")
        );
        assert!(
            text.contains("dnsr_view_policy_outcomes_total{view=\"alpha\",action=\"allow\"} 1\n")
        );
        assert!(!text.contains("dnsr_view_latency_microseconds"));
    }
}
