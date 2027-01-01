//! Bounded, privacy-aware decision log for protective DNS policy and routing diagnostics.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use dnsr_proto::{RecordType, ResponseCode};

/// Recording mode controlling allocation, lock acquisition, and retention in [`DecisionLog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DecisionLogMode {
    /// Disable decision recording and counters.
    Disabled,
    /// Increment atomic counters only without buffering entries or taking the mutex.
    CountersOnly,
    /// Buffer blocked/policy-enforced decisions only.
    BlockedOnly,
    /// Buffer one in every `one_in` decisions (values `< 1` clamp to `1`).
    Sampled {
        /// Sampling interval (`1` records every decision, `100` records 1 in 100).
        one_in: u32,
    },
    /// Buffer every decision up to capacity.
    #[default]
    Full,
}

/// Client IP address redaction policy applied before entries enter [`DecisionLog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientRedaction {
    /// Retain the full client IP address.
    #[default]
    None,
    /// Truncate IPv4 to `/24` and IPv6 to `/48` before buffering.
    SubnetPrefix,
    /// Omit client IP entirely, recording `"[redacted]"`.
    Omitted,
}

/// Configuration controlling [`DecisionLog`] capacity, mode, and privacy redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionLogConfig {
    /// Maximum number of retained decision entries.
    pub capacity: usize,
    /// Recording mode governing sampling and lock avoidance.
    pub mode: DecisionLogMode,
    /// Client IP redaction mode applied before storing entries.
    pub client_redaction: ClientRedaction,
    /// Replaces queried domain names with `"[redacted]"` when `true`.
    pub redact_qname: bool,
}

impl Default for DecisionLogConfig {
    fn default() -> Self {
        Self {
            capacity: 256,
            mode: DecisionLogMode::Full,
            client_redaction: ClientRedaction::SubnetPrefix,
            redact_qname: false,
        }
    }
}

/// Formats `ip` according to `mode` without exposing raw addresses when redacted.
#[must_use]
pub fn redact_client_ip(ip: IpAddr, mode: ClientRedaction) -> String {
    match mode {
        ClientRedaction::None => ip.to_string(),
        ClientRedaction::SubnetPrefix => match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                format!("{a}.{b}.{c}.0/24")
            }
            IpAddr::V6(v6) => {
                let [s0, s1, s2, _, _, _, _, _] = v6.segments();
                format!("{s0:x}:{s1:x}:{s2:x}::/48")
            }
        },
        ClientRedaction::Omitted => String::from("[redacted]"),
    }
}

/// One structured decision record emitted by a DNS query pipeline.
///
/// Intentionally excludes secrets, credentials, and raw wire query payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionRecord {
    /// Event timestamp in Unix epoch seconds.
    pub timestamp_epoch_secs: u64,
    /// Redacted or raw client IP address string.
    pub client_ip: String,
    /// Selected client profile name (for example, `staff`, `student`, or `default`).
    pub profile: String,
    /// Queried domain name in presentation form, or `"[redacted]"` when `redact_qname` is set.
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

/// Thread-safe bounded ring buffer retaining the most recent [`DecisionRecord`] entries with
/// lock-free mode gating and client IP redaction.
#[derive(Debug)]
pub struct DecisionLog {
    config: DecisionLogConfig,
    entries: Mutex<VecDeque<DecisionRecord>>,
    dropped_total: AtomicU64,
    total_decisions: AtomicU64,
    blocked_decisions: AtomicU64,
    sample_counter: AtomicU64,
}

impl DecisionLog {
    /// Creates a `DecisionLog` retaining at most `capacity` entries in [`DecisionLogMode::Full`]
    /// with privacy-preserving [`ClientRedaction::SubnetPrefix`] redaction.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::with_config(DecisionLogConfig {
            capacity,
            ..DecisionLogConfig::default()
        })
    }

    /// Creates a `DecisionLog` honoring explicit `config` mode and privacy controls.
    #[must_use]
    pub fn with_config(config: DecisionLogConfig) -> Self {
        let initial_cap = match config.mode {
            DecisionLogMode::Disabled | DecisionLogMode::CountersOnly => 0,
            _ => config.capacity.min(1024),
        };
        Self {
            config,
            entries: Mutex::new(VecDeque::with_capacity(initial_cap)),
            dropped_total: AtomicU64::new(0),
            total_decisions: AtomicU64::new(0),
            blocked_decisions: AtomicU64::new(0),
            sample_counter: AtomicU64::new(0),
        }
    }

    /// Returns the active [`DecisionLogConfig`].
    #[must_use]
    pub const fn config(&self) -> DecisionLogConfig {
        self.config
    }

    /// Returns the maximum number of retained decision entries.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.config.capacity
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

    /// Returns the total number of decisions evaluated (except in [`DecisionLogMode::Disabled`]).
    #[must_use]
    pub fn total_decisions(&self) -> u64 {
        self.total_decisions.load(Ordering::Relaxed)
    }

    /// Returns the number of blocked/policy-enforced decisions observed.
    #[must_use]
    pub fn blocked_decisions(&self) -> u64 {
        self.blocked_decisions.load(Ordering::Relaxed)
    }

    /// Updates lock-free counters and returns `true` when the caller should allocate and record
    /// a full [`DecisionRecord`].
    #[must_use]
    pub fn should_record(&self, is_blocked: bool) -> bool {
        match self.config.mode {
            DecisionLogMode::Disabled => false,
            DecisionLogMode::CountersOnly => {
                self.total_decisions.fetch_add(1, Ordering::Relaxed);
                if is_blocked {
                    self.blocked_decisions.fetch_add(1, Ordering::Relaxed);
                }
                false
            }
            DecisionLogMode::BlockedOnly => {
                self.total_decisions.fetch_add(1, Ordering::Relaxed);
                if is_blocked {
                    self.blocked_decisions.fetch_add(1, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            }
            DecisionLogMode::Sampled { one_in } => {
                self.total_decisions.fetch_add(1, Ordering::Relaxed);
                if is_blocked {
                    self.blocked_decisions.fetch_add(1, Ordering::Relaxed);
                }
                let step = u64::from(one_in.max(1));
                let seq = self.sample_counter.fetch_add(1, Ordering::Relaxed);
                seq.is_multiple_of(step)
            }
            DecisionLogMode::Full => {
                self.total_decisions.fetch_add(1, Ordering::Relaxed);
                if is_blocked {
                    self.blocked_decisions.fetch_add(1, Ordering::Relaxed);
                }
                true
            }
        }
    }

    /// Appends `entry`, evicting the oldest entry when the buffer is full.
    pub fn record(&self, entry: DecisionRecord) {
        if self.config.capacity == 0 {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(|err| err.into_inner());
        if guard.len() >= self.config.capacity {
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
        write_json_str(&mut out, &item.client_ip);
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
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn decision_log_bounds_eviction_and_json_escaping() {
        let log = DecisionLog::new(2);
        for i in 0..3u64 {
            log.record(DecisionRecord {
                timestamp_epoch_secs: i + 100,
                client_ip: String::from("10.0.0.1"),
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

    #[test]
    fn decision_log_modes_and_redaction_controls() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x1234, 0, 0, 0, 1));

        assert_eq!(redact_client_ip(v4, ClientRedaction::None), "192.0.2.42");
        assert_eq!(
            redact_client_ip(v4, ClientRedaction::SubnetPrefix),
            "192.0.2.0/24"
        );
        assert_eq!(
            redact_client_ip(v6, ClientRedaction::SubnetPrefix),
            "2001:db8:abcd::/48"
        );
        assert_eq!(redact_client_ip(v4, ClientRedaction::Omitted), "[redacted]");

        // Disabled mode records nothing and increments no counters.
        let disabled = DecisionLog::with_config(DecisionLogConfig {
            capacity: 10,
            mode: DecisionLogMode::Disabled,
            client_redaction: ClientRedaction::SubnetPrefix,
            redact_qname: true,
        });
        assert!(!disabled.should_record(false));
        assert!(!disabled.should_record(true));
        assert_eq!(disabled.total_decisions(), 0);
        assert_eq!(disabled.blocked_decisions(), 0);

        // CountersOnly counts both total and blocked without buffering.
        let counters = DecisionLog::with_config(DecisionLogConfig {
            capacity: 10,
            mode: DecisionLogMode::CountersOnly,
            client_redaction: ClientRedaction::SubnetPrefix,
            redact_qname: false,
        });
        assert!(!counters.should_record(false));
        assert!(!counters.should_record(true));
        assert_eq!(counters.total_decisions(), 2);
        assert_eq!(counters.blocked_decisions(), 1);

        // BlockedOnly admits only blocked decisions.
        let blocked = DecisionLog::with_config(DecisionLogConfig {
            capacity: 10,
            mode: DecisionLogMode::BlockedOnly,
            client_redaction: ClientRedaction::SubnetPrefix,
            redact_qname: false,
        });
        assert!(!blocked.should_record(false));
        assert!(blocked.should_record(true));
        assert_eq!(blocked.total_decisions(), 2);
        assert_eq!(blocked.blocked_decisions(), 1);

        // Sampled records every Nth decision (seq 0, 3, ...).
        let sampled = DecisionLog::with_config(DecisionLogConfig {
            capacity: 10,
            mode: DecisionLogMode::Sampled { one_in: 3 },
            client_redaction: ClientRedaction::None,
            redact_qname: false,
        });
        let hits: Vec<bool> = (0..6).map(|_| sampled.should_record(false)).collect();
        assert_eq!(hits, vec![true, false, false, true, false, false]);
        assert_eq!(sampled.total_decisions(), 6);

        // Sampled one_in == 0 clamps safely to 1 (records every decision).
        let sampled_zero = DecisionLog::with_config(DecisionLogConfig {
            capacity: 10,
            mode: DecisionLogMode::Sampled { one_in: 0 },
            client_redaction: ClientRedaction::None,
            redact_qname: false,
        });
        assert!(sampled_zero.should_record(false));
        assert!(sampled_zero.should_record(false));

        // Full records every decision.
        let full = DecisionLog::with_config(DecisionLogConfig {
            capacity: 10,
            mode: DecisionLogMode::Full,
            client_redaction: ClientRedaction::SubnetPrefix,
            redact_qname: true,
        });
        assert!(full.should_record(false));
        assert!(full.should_record(true));
        assert_eq!(full.total_decisions(), 2);
        assert_eq!(full.blocked_decisions(), 1);
    }
}
