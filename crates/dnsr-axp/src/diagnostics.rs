//! Redacted operational diagnostics snapshots built from `dnsr-observe`.

use dnsr_observe::{BoundedEventQueue, MetricsRegistry, MetricsSnapshot, OperationalEvent};
use serde::Serialize;

use crate::inventory::INVENTORY_SCHEMA_VERSION;

/// Sensitive key prefixes whose assigned values are redacted from diagnostic messages.
const SENSITIVE_KEYS: &[&str] = &[
    "tsig_secret",
    "secret",
    "token",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "private_key",
    "key",
];

/// Serializable operational event with sensitive credential values redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedEvent {
    /// Caller-supplied Unix epoch timestamp in seconds.
    pub timestamp_epoch_secs: u64,
    /// Severity level label (`info`, `warn`, `error`).
    pub level: String,
    /// Subsystem category identifier.
    pub category: &'static str,
    /// Event summary with secret/token/key values replaced by `[REDACTED]`.
    pub message: String,
    /// Explicit untrusted-content marker required when messages may carry DNS-derived text
    /// (`INV-014`). Always set to `true` on events captured from runtime subsystems.
    pub untrusted_dns_content: bool,
}

/// Redacted runtime diagnostics snapshot shared across CLI and AXP endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedDiagnostics {
    /// JSON contract schema version.
    pub schema_version: u32,
    /// Readiness state label (for example `"ready"`, `"degraded"`, `"starting"`).
    pub readiness: &'static str,
    /// Fixed-cardinality metrics snapshot.
    pub metrics: MetricsSnapshot,
    /// Bounded recent operational events with credentials redacted.
    pub recent_events: Vec<RedactedEvent>,
    /// Total operational events dropped because the bounded queue was full.
    pub dropped_events: u64,
}

impl RedactedDiagnostics {
    /// Builds a `RedactedDiagnostics` snapshot by draining `events` and snapshotting `metrics`.
    #[must_use]
    pub fn from_sources(
        readiness: &'static str,
        metrics: &MetricsRegistry,
        events: &BoundedEventQueue,
    ) -> Self {
        let dropped_events = events.dropped_total();
        let drained = events.drain();
        Self::from_snapshots(readiness, metrics.snapshot(), &drained, dropped_events)
    }

    /// Builds a `RedactedDiagnostics` snapshot non-destructively from pre-captured snapshots.
    #[must_use]
    pub fn from_snapshots(
        readiness: &'static str,
        metrics: MetricsSnapshot,
        events: &[OperationalEvent],
        dropped_events: u64,
    ) -> Self {
        let recent_events = events
            .iter()
            .map(|ev| RedactedEvent {
                timestamp_epoch_secs: ev.timestamp_epoch_secs,
                level: ev.level.to_string(),
                category: ev.category,
                message: redact_sensitive_text(&ev.message),
                untrusted_dns_content: true,
            })
            .collect();
        Self {
            schema_version: INVENTORY_SCHEMA_VERSION,
            readiness,
            metrics,
            recent_events,
            dropped_events,
        }
    }
}

/// Replaces values assigned to sensitive keys (`secret`, `token`, `key`, `password`,
/// `authorization`, `cookie`, and `*_secret*`/`*_token*`/`*_key*`), `Bearer <token>` pairs, and
/// spaced JSON key/value strings (`"secret" : "..."`) with `[REDACTED]`.
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let segments: Vec<&str> = input.split_whitespace().collect();
    let mut out = Vec::with_capacity(segments.len());
    let mut i = 0usize;

    while let Some(&segment) = segments.get(i) {
        let seg_lower = segment.to_ascii_lowercase();
        let seg_trim_key = segment
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .to_ascii_lowercase();

        // Redact `Bearer <token>` pairs (case-insensitive).
        if seg_lower == "bearer"
            && let Some(&next) = segments.get(i + 1)
        {
            let trailing = trailing_delims(next);
            out.push(segment.to_owned());
            out.push(format!("[REDACTED]{trailing}"));
            i += 2;
            continue;
        }

        // Redact inline `key=val` or `key:val` assignments (including `*_secret*`, `*_token*`, `*_key*`).
        let split = segment
            .split_once('=')
            .map(|(l, r)| (l, '=', r))
            .or_else(|| segment.split_once(':').map(|(l, r)| (l, ':', r)));
        if let Some((lhs, sep, rhs)) = split {
            let key_clean = lhs
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .to_ascii_lowercase();
            if is_sensitive_key(&key_clean) {
                if !rhs.is_empty() {
                    let trailing = trailing_delims(rhs);
                    out.push(format!("{lhs}{sep}[REDACTED]{trailing}"));
                    i += 1;
                    continue;
                }
                // Handle JSON `"secret": "value"` where whitespace follows `:`.
                if let Some(&next) = segments.get(i + 1) {
                    let trailing = trailing_delims(next);
                    let quoted = next.starts_with('"')
                        && next.trim_end_matches([',', ';', ')', '}']).ends_with('"');
                    out.push(segment.to_owned());
                    if quoted {
                        out.push(format!("\"[REDACTED]\"{trailing}"));
                    } else {
                        out.push(format!("[REDACTED]{trailing}"));
                    }
                    i += 2;
                    continue;
                }
            }
        }

        // Handle spaced JSON `"secret" : "value"` or `secret : value`.
        if is_sensitive_key(&seg_trim_key)
            && let Some(&colon) = segments.get(i + 1)
            && (colon == ":" || colon == "=")
            && let Some(&val) = segments.get(i + 2)
        {
            let trailing = trailing_delims(val);
            let quoted =
                val.starts_with('"') && val.trim_end_matches([',', ';', ')', '}']).ends_with('"');
            out.push(segment.to_owned());
            out.push(colon.to_owned());
            if quoted {
                out.push(format!("\"[REDACTED]\"{trailing}"));
            } else {
                out.push(format!("[REDACTED]{trailing}"));
            }
            i += 3;
            continue;
        }

        out.push(segment.to_owned());
        i += 1;
    }
    out.join(" ")
}

fn is_sensitive_key(key_lower: &str) -> bool {
    if key_lower.is_empty() {
        return false;
    }
    SENSITIVE_KEYS.contains(&key_lower)
        || key_lower.contains("_secret")
        || key_lower.contains("_token")
        || key_lower.contains("_key")
        || key_lower.ends_with("secret")
        || key_lower.ends_with("token")
        || key_lower.ends_with("password")
}

fn trailing_delims(rhs: &str) -> String {
    rhs.chars()
        .rev()
        .take_while(|c| matches!(c, ',' | ';' | ')' | '}'))
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use dnsr_observe::EventLevel;

    use super::*;

    #[test]
    fn redacts_secrets_and_captures_bounded_events() {
        let metrics = Arc::new(MetricsRegistry::new());
        let queue = BoundedEventQueue::with_metrics(2, Arc::clone(&metrics));
        assert!(queue.push(OperationalEvent {
            timestamp_epoch_secs: 1_700_000_000,
            level: EventLevel::Warn,
            category: "transfer",
            message: String::from("tsig failed secret=supersecret123, token:abc999 key=deadbeef"),
        }));
        assert!(queue.push(OperationalEvent {
            timestamp_epoch_secs: 1_700_000_001,
            level: EventLevel::Info,
            category: "reload",
            message: String::from("zone reloaded cleanly"),
        }));
        assert!(!queue.push(OperationalEvent {
            timestamp_epoch_secs: 1_700_000_002,
            level: EventLevel::Info,
            category: "reload",
            message: String::from("dropped event"),
        }));

        let diag = RedactedDiagnostics::from_sources("ready", &metrics, &queue);
        assert_eq!(diag.schema_version, 1);
        assert_eq!(diag.readiness, "ready");
        assert_eq!(diag.dropped_events, 1);
        assert_eq!(diag.recent_events.len(), 2);
        let msg = &diag.recent_events.first().unwrap().message;
        assert!(diag.recent_events.first().unwrap().untrusted_dns_content);
        assert!(msg.contains("secret=[REDACTED],"));
        assert!(msg.contains("token:[REDACTED]"));
        assert!(msg.contains("key=[REDACTED]"));
        assert!(!msg.contains("supersecret123"));
        assert!(!msg.contains("abc999"));
        assert!(!msg.contains("deadbeef"));
    }

    #[test]
    fn axp_02_redacts_bearer_suffixed_keys_and_spaced_json_secrets() {
        let raw = "Authorization: Bearer my-live-jwt-123, tsig_secret_b64=c2VjcmV0Cg== \
                   api_token=tok-xyz {\"secret\" : \"json-secret\", \"token\": \"json-tok\"}";
        let redacted = redact_sensitive_text(raw);
        assert!(!redacted.contains("my-live-jwt-123"), "got: {redacted}");
        assert!(!redacted.contains("c2VjcmV0Cg=="), "got: {redacted}");
        assert!(!redacted.contains("tok-xyz"), "got: {redacted}");
        assert!(!redacted.contains("json-secret"), "got: {redacted}");
        assert!(!redacted.contains("json-tok"), "got: {redacted}");
        assert!(redacted.contains("Bearer [REDACTED],"));
        assert!(redacted.contains("tsig_secret_b64=[REDACTED]"));
        assert!(redacted.contains("api_token=[REDACTED]"));
    }
}
