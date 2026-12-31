//! Bounded, secret-free decision log for protective DNS policy and routing diagnostics.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use dnsr_proto::{RecordType, ResponseCode};

/// One structured decision record emitted by a DNS query pipeline.
///
/// Intentionally excludes secrets, credentials, and raw wire query payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionRecord {
    /// Event timestamp in Unix epoch seconds.
    pub timestamp_epoch_secs: u64,
    /// Source IP address of the DNS client.
    pub client_ip: IpAddr,
    /// Selected client profile name (for example, `staff`, `student`, or `default`).
    pub profile: String,
    /// Queried domain name in presentation form.
    pub qname: String,
    /// Queried DNS record type when a single question was parsed.
    pub qtype: Option<RecordType>,
    /// Fixed label naming the action taken (`allow`, `nxdomain`, `redirect`, `forward`, etc.).
    pub action: &'static str,
    /// Identifier of the matching policy rule, when one fired.
    pub matched_rule_id: Option<String>,
    /// Optional RFC 8914 Extended DNS Error code attached to the response.
    pub ede_code: Option<u16>,
    /// Final DNS response code returned to the client.
    pub rcode: ResponseCode,
    /// `true` when answered from stale cache under RFC 8767.
    pub served_stale: bool,
    /// Human-readable reason explaining the decision.
    pub reason: String,
}

/// Thread-safe bounded ring buffer retaining the most recent [`DecisionRecord`] entries.
#[derive(Debug)]
pub struct DecisionLog {
    capacity: usize,
    entries: Mutex<VecDeque<DecisionRecord>>,
    dropped_total: AtomicU64,
}

impl DecisionLog {
    /// Creates a `DecisionLog` retaining at most `capacity` recent entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
            dropped_total: AtomicU64::new(0),
        }
    }

    /// Returns the maximum number of retained decision entries.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently buffered decision entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }

    /// Returns `true` when no decision entries are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the cumulative count of entries evicted or dropped due to capacity limits.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    /// Appends `entry`, evicting the oldest entry when the buffer is full.
    pub fn record(&self, entry: DecisionRecord) {
        if self.capacity == 0 {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(|err| err.into_inner());
        if guard.len() >= self.capacity {
            let _ = guard.pop_front();
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
        guard.push_back(entry);
    }

    /// Returns a cloned snapshot of all retained entries in oldest-first order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<DecisionRecord> {
        self.entries
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Serializes all retained decision entries as an RFC 8259 JSON array string.
    #[must_use]
    pub fn to_json(&self) -> String {
        let items = self.snapshot();
        serialize_decisions_json(&items)
    }

    /// Serializes at most the `limit` most recent decision entries as an RFC 8259 JSON array.
    #[must_use]
    pub fn to_json_recent(&self, limit: usize) -> String {
        let items = self.snapshot();
        let start = items.len().saturating_sub(limit);
        serialize_decisions_json(items.get(start..).unwrap_or(&[]))
    }
}

fn serialize_decisions_json(items: &[DecisionRecord]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        let _ = write!(
            out,
            "\"timestamp_epoch_secs\":{},",
            item.timestamp_epoch_secs
        );
        out.push_str("\"client_ip\":");
        write_json_str(&mut out, &item.client_ip.to_string());
        out.push_str(",\"profile\":");
        write_json_str(&mut out, &item.profile);
        out.push_str(",\"qname\":");
        write_json_str(&mut out, &item.qname);
        out.push_str(",\"qtype\":");
        match item.qtype {
            Some(qt) => write_json_str(&mut out, &qt.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"action\":");
        write_json_str(&mut out, item.action);
        out.push_str(",\"matched_rule_id\":");
        match &item.matched_rule_id {
            Some(id) => write_json_str(&mut out, id),
            None => out.push_str("null"),
        }
        out.push_str(",\"ede_code\":");
        match item.ede_code {
            Some(code) => {
                let _ = write!(out, "{code}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"rcode\":");
        write_json_str(&mut out, &item.rcode.to_string());
        let _ = write!(out, ",\"served_stale\":{},", item.served_stale);
        out.push_str("\"reason\":");
        write_json_str(&mut out, &item.reason);
        out.push('}');
    }
    out.push(']');
    out
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn decision_log_bounds_eviction_and_json_escaping() {
        let log = DecisionLog::new(2);
        for i in 0..3u64 {
            log.record(DecisionRecord {
                timestamp_epoch_secs: i + 100,
                client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                profile: String::from("student"),
                qname: String::from("bad.example."),
                qtype: Some(RecordType::A),
                action: "nxdomain",
                matched_rule_id: Some(format!("rule-{i}")),
                ede_code: Some(15),
                rcode: ResponseCode::NXDOMAIN,
                served_stale: false,
                reason: String::from("blocked \"quoted\"\nline"),
            });
        }
        assert_eq!(log.len(), 2);
        assert_eq!(log.dropped_total(), 1);
        let snap = log.snapshot();
        assert_eq!(
            snap.first().unwrap().matched_rule_id.as_deref(),
            Some("rule-1")
        );
        assert_eq!(
            snap.get(1).unwrap().matched_rule_id.as_deref(),
            Some("rule-2")
        );

        let json = log.to_json();
        assert!(json.starts_with('[') && json.ends_with(']'));
        assert!(json.contains("\"rule-2\""));
        assert!(json.contains("blocked \\\"quoted\\\"\\nline"));
        assert!(json.contains("\"ede_code\":15"));
    }
}
