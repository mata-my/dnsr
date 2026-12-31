//! Bounded in-memory zone delta journal supporting contiguous RFC 1995 IXFR history.

use std::cmp::Ordering;
use std::collections::VecDeque;

use dnsr_proto::{Name, RecordClass, Serial};
use dnsr_zone::ZoneDiff;

use crate::transfer::error::TransferError;

/// One contiguous serial transition recorded inside a [`ZoneJournal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// Serial number prior to this transition.
    pub old_serial: Serial,
    /// Serial number produced by this transition.
    pub new_serial: Serial,
    /// Canonical RRset delta from `old_serial` to `new_serial`.
    pub diff: ZoneDiff,
}

/// Bounded FIFO journal storing contiguous [`ZoneDiff`] entries for incremental zone transfers.
///
/// When `max_entries` is reached, the oldest entry is evicted so memory stays bounded. Missing
/// or evicted history causes [`Self::deltas_since`] to return `None`, signaling AXFR fallback.
#[derive(Debug, Clone)]
pub struct ZoneJournal {
    origin: Name,
    class: RecordClass,
    max_entries: usize,
    entries: VecDeque<JournalEntry>,
}

impl ZoneJournal {
    /// Creates an empty `ZoneJournal` for `(origin, class)` holding at most `max_entries` deltas.
    #[must_use]
    pub fn new(origin: Name, class: RecordClass, max_entries: usize) -> Self {
        Self {
            origin,
            class,
            max_entries,
            entries: VecDeque::with_capacity(max_entries.min(64)),
        }
    }

    /// Returns the zone apex origin name.
    #[must_use]
    pub const fn origin(&self) -> &Name {
        &self.origin
    }

    /// Returns the zone record class.
    #[must_use]
    pub const fn class(&self) -> RecordClass {
        self.class
    }

    /// Returns the configured maximum number of retained delta entries.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Returns the number of retained delta entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero delta entries are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Appends `diff` after checking matching `(origin, class)`, RFC 1982 serial advance, and
    /// serial-chain continuity with the most recent entry.
    pub fn record_diff(&mut self, diff: ZoneDiff) -> Result<(), TransferError> {
        if *diff.origin() != self.origin {
            return Err(TransferError::InvalidStream(
                "journal diff origin does not match zone",
            ));
        }
        if diff.class() != self.class {
            return Err(TransferError::InvalidStream(
                "journal diff class does not match zone",
            ));
        }
        if !diff.is_serial_advance() {
            return Err(TransferError::InvalidStream(
                "journal diff must advance serial under RFC 1982",
            ));
        }
        if let Some(last) = self.entries.back()
            && diff.old_serial() != last.new_serial
        {
            return Err(TransferError::InvalidStream(
                "journal diff old_serial breaks chain continuity",
            ));
        }

        if self.max_entries == 0 {
            return Ok(());
        }
        while self.entries.len() >= self.max_entries {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(JournalEntry {
            old_serial: diff.old_serial(),
            new_serial: diff.new_serial(),
            diff,
        });
        Ok(())
    }

    /// Returns the contiguous delta sequence from `client_serial` to the journal tip.
    ///
    /// Returns `None` when `client_serial` is absent, evicted, or not RFC-1982 older than the
    /// current tip (signaling the caller to fall back to full AXFR).
    #[must_use]
    pub fn deltas_since(&self, client_serial: Serial) -> Option<Vec<&ZoneDiff>> {
        let tip = self.entries.back()?;
        if !matches!(
            client_serial.rfc1982_cmp(tip.new_serial),
            Some(Ordering::Less)
        ) {
            return None;
        }
        let start_idx = self
            .entries
            .iter()
            .position(|entry| entry.old_serial == client_serial)?;
        Some(
            self.entries
                .iter()
                .skip(start_idx)
                .map(|entry| &entry.diff)
                .collect(),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use dnsr_zone::{
        ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot, diff_snapshots, parse_zone,
    };

    use super::*;

    fn snap(serial: u32, ip: &str) -> Arc<ZoneSnapshot> {
        let origin = Name::from_presentation("example.my.").unwrap();
        let src = format!(
            "$TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. {serial} 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             www IN A {ip}\n"
        );
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        compile_snapshot(
            &doc,
            ZoneGeneration::new(u64::from(serial), Serial::new(serial), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap()
    }

    #[test]
    fn journal_chains_evicts_and_handles_rfc1982_wrap_around() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let mut journal = ZoneJournal::new(origin.clone(), RecordClass::IN, 2);

        let s_max = snap(u32::MAX, "192.0.2.1");
        let s0 = snap(0, "192.0.2.2");
        let s1 = snap(1, "192.0.2.3");
        let s2 = snap(2, "192.0.2.4");

        journal
            .record_diff(diff_snapshots(&s_max, &s0).unwrap())
            .unwrap();
        journal
            .record_diff(diff_snapshots(&s0, &s1).unwrap())
            .unwrap();
        assert_eq!(journal.len(), 2);

        let chain = journal.deltas_since(Serial::new(u32::MAX)).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(journal.deltas_since(Serial::new(0)).unwrap().len(), 1);
        assert!(journal.deltas_since(Serial::new(1)).is_none());

        // Recording a 3rd entry evicts u32::MAX -> 0.
        journal
            .record_diff(diff_snapshots(&s1, &s2).unwrap())
            .unwrap();
        assert_eq!(journal.len(), 2);
        assert!(journal.deltas_since(Serial::new(u32::MAX)).is_none());
        assert_eq!(journal.deltas_since(Serial::new(0)).unwrap().len(), 2);

        // Broken chain and non-advance rejected.
        assert!(
            journal
                .record_diff(diff_snapshots(&s_max, &s0).unwrap())
                .is_err()
        );
        assert!(
            journal
                .record_diff(diff_snapshots(&s2, &s1).unwrap())
                .is_err()
        );

        // Zero-capacity journal accepts valid diffs without storing anything.
        let mut zero = ZoneJournal::new(origin, RecordClass::IN, 0);
        zero.record_diff(diff_snapshots(&s_max, &s0).unwrap())
            .unwrap();
        assert!(zero.is_empty());
        assert!(zero.deltas_since(Serial::new(u32::MAX)).is_none());
    }
}
