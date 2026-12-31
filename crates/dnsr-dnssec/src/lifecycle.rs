//! RFC 5011 automated trust-anchor lifecycle tracking and RFC 7646 Negative Trust Anchor store.

use dnsr_proto::{Dnskey, Name};

use crate::error::DnssecError;
use crate::trust::compute_key_tag;

/// `DNSKEY` `REVOKE` flag bit (RFC 5011 section 7).
pub const DNSKEY_FLAG_REVOKE: u16 = 0x0080;

/// Default RFC 5011 add hold-down duration (30 days in seconds).
pub const DEFAULT_ADD_HOLD_DOWN_SECS: u64 = 30 * 24 * 60 * 60;

/// Default RFC 5011 remove hold-down duration (30 days in seconds).
pub const DEFAULT_REMOVE_HOLD_DOWN_SECS: u64 = 30 * 24 * 60 * 60;

/// Lifecycle state of an RFC 5011 managed trust anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnchorState {
    /// Newly seen candidate not yet entered into hold-down.
    Start,
    /// Candidate waiting for the add hold-down timer to elapse.
    AddPend,
    /// Active, trusted anchor accepted for DNSSEC validation.
    Valid,
    /// Previously valid anchor absent from an authenticated `DNSKEY` RRset.
    Missing,
    /// Anchor explicitly revoked via an authenticated `DNSKEY` carrying `REVOKE` (`0x0080`).
    Revoked,
    /// Anchor removed after completing the remove hold-down timer.
    Removed,
}

/// Tracked RFC 5011 trust anchor record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedAnchor {
    /// Zone apex anchored by `dnskey`.
    pub zone: Name,
    /// Computed 16-bit RFC 4034 key tag.
    pub key_tag: u16,
    /// DNSSEC signing algorithm identifier.
    pub algorithm: u8,
    /// Public key material.
    pub dnskey: Dnskey,
    /// Current RFC 5011 state.
    pub state: AnchorState,
    /// Timestamp (Unix epoch seconds) when `state` was entered.
    pub state_since_secs: u64,
    /// Hold-down expiry timestamp when in `AddPend` or `Missing`.
    pub hold_down_until_secs: Option<u64>,
}

/// Stateful RFC 5011 trust-anchor rollover tracker with clock-rollback protection.
#[derive(Debug, Clone)]
pub struct Rfc5011Tracker {
    add_hold_down_secs: u64,
    remove_hold_down_secs: u64,
    last_observed_secs: Option<u64>,
    generation: u64,
    entries: Vec<TrackedAnchor>,
}

impl Default for Rfc5011Tracker {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl Rfc5011Tracker {
    /// Creates a tracker with explicit add and remove hold-down durations (seconds).
    #[must_use]
    pub const fn new(add_hold_down_secs: u64, remove_hold_down_secs: u64) -> Self {
        Self {
            add_hold_down_secs,
            remove_hold_down_secs,
            last_observed_secs: None,
            generation: 0,
            entries: Vec::new(),
        }
    }

    /// Creates a tracker using RFC 5011 default 30-day add and remove hold-down timers.
    #[must_use]
    pub const fn with_defaults() -> Self {
        Self::new(DEFAULT_ADD_HOLD_DOWN_SECS, DEFAULT_REMOVE_HOLD_DOWN_SECS)
    }

    /// Returns the monotonic generation counter incremented on active anchor transitions.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the last monotonically accepted observation timestamp (Unix epoch seconds).
    #[must_use]
    pub const fn last_observed_secs(&self) -> Option<u64> {
        self.last_observed_secs
    }

    /// Returns all tracked anchor records.
    #[must_use]
    pub fn entries(&self) -> &[TrackedAnchor] {
        &self.entries
    }

    /// Seeds a pre-configured anchor directly in [`AnchorState::Valid`] and bumps generation.
    pub fn seed_valid(&mut self, zone: Name, dnskey: Dnskey, now_secs: u64) {
        let key_tag = compute_key_tag(&dnskey);
        let algorithm = dnskey.algorithm;
        self.entries.push(TrackedAnchor {
            zone,
            key_tag,
            algorithm,
            dnskey,
            state: AnchorState::Valid,
            state_since_secs: now_secs,
            hold_down_until_secs: None,
        });
        self.generation = self.generation.wrapping_add(1);
    }

    /// Returns all anchors currently in [`AnchorState::Valid`] for `zone`.
    #[must_use]
    pub fn valid_anchors_for(&self, zone: &Name) -> Vec<&TrackedAnchor> {
        self.entries
            .iter()
            .filter(|e| e.zone == *zone && e.state == AnchorState::Valid)
            .collect()
    }

    /// Advances RFC 5011 anchor state from an authenticated `DNSKEY` RRset for `zone`.
    ///
    /// Rejects clock rollback (`now_secs < last_observed_secs`) with [`DnssecError::ClockRollback`]
    /// without altering timers or anchor states.
    pub fn observe_authenticated_dnskeys(
        &mut self,
        zone: &Name,
        dnskeys: &[Dnskey],
        now_secs: u64,
    ) -> Result<(), DnssecError> {
        if let Some(last) = self.last_observed_secs
            && now_secs < last
        {
            return Err(DnssecError::ClockRollback {
                last,
                observed: now_secs,
            });
        }
        self.last_observed_secs = Some(now_secs);

        let mut changed_active = false;
        for entry in &mut self.entries {
            if entry.zone != *zone {
                continue;
            }
            if matches!(entry.state, AnchorState::Revoked | AnchorState::Removed) {
                continue;
            }

            let matching = dnskeys.iter().find(|dk| same_key_material(entry, dk));
            match matching {
                Some(dk) if (dk.flags & DNSKEY_FLAG_REVOKE) != 0 => {
                    entry.state = AnchorState::Revoked;
                    entry.state_since_secs = now_secs;
                    entry.hold_down_until_secs = None;
                    changed_active = true;
                }
                Some(_) => match entry.state {
                    AnchorState::Start => {
                        entry.state = AnchorState::AddPend;
                        entry.state_since_secs = now_secs;
                        entry.hold_down_until_secs =
                            Some(now_secs.saturating_add(self.add_hold_down_secs));
                    }
                    AnchorState::AddPend => {
                        if entry
                            .hold_down_until_secs
                            .is_some_and(|until| now_secs >= until)
                        {
                            entry.state = AnchorState::Valid;
                            entry.state_since_secs = now_secs;
                            entry.hold_down_until_secs = None;
                            changed_active = true;
                        }
                    }
                    AnchorState::Missing => {
                        entry.state = AnchorState::Valid;
                        entry.state_since_secs = now_secs;
                        entry.hold_down_until_secs = None;
                        changed_active = true;
                    }
                    AnchorState::Valid | AnchorState::Revoked | AnchorState::Removed => {}
                },
                None => match entry.state {
                    AnchorState::Valid => {
                        entry.state = AnchorState::Missing;
                        entry.state_since_secs = now_secs;
                        entry.hold_down_until_secs =
                            Some(now_secs.saturating_add(self.remove_hold_down_secs));
                        changed_active = true;
                    }
                    AnchorState::Missing => {
                        if entry
                            .hold_down_until_secs
                            .is_some_and(|until| now_secs >= until)
                        {
                            entry.state = AnchorState::Removed;
                            entry.state_since_secs = now_secs;
                            entry.hold_down_until_secs = None;
                            changed_active = true;
                        }
                    }
                    AnchorState::AddPend => {
                        entry.state = AnchorState::Start;
                        entry.state_since_secs = now_secs;
                        entry.hold_down_until_secs = None;
                    }
                    AnchorState::Start | AnchorState::Revoked | AnchorState::Removed => {}
                },
            }
        }

        // Introduce newly observed non-revoked SEP keys into AddPend.
        for dk in dnskeys {
            if !dk.is_dnssec_protocol()
                || !dk.is_zone_key()
                || !dk.is_sep()
                || (dk.flags & DNSKEY_FLAG_REVOKE) != 0
            {
                continue;
            }
            let already_tracked = self
                .entries
                .iter()
                .any(|e| e.zone == *zone && same_key_material(e, dk));
            if !already_tracked {
                self.entries.push(TrackedAnchor {
                    zone: zone.clone(),
                    key_tag: compute_key_tag(dk),
                    algorithm: dk.algorithm,
                    dnskey: dk.clone(),
                    state: AnchorState::AddPend,
                    state_since_secs: now_secs,
                    hold_down_until_secs: Some(now_secs.saturating_add(self.add_hold_down_secs)),
                });
            }
        }

        if changed_active {
            self.generation = self.generation.wrapping_add(1);
        }
        Ok(())
    }
}

fn same_key_material(entry: &TrackedAnchor, dk: &Dnskey) -> bool {
    entry.algorithm == dk.algorithm && entry.dnskey.public_key == dk.public_key
}

/// RFC 7646 Negative Trust Anchor temporarily treating a signed zone as insecure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeTrustAnchor {
    /// Zone apex temporarily exempted from DNSSEC failure.
    pub zone: Name,
    /// Expiry timestamp (Unix epoch seconds); inactive once `now_secs >= expires_at_secs`.
    pub expires_at_secs: u64,
    /// Operator-supplied audit reason.
    pub reason: String,
}

/// Store of RFC 7646 Negative Trust Anchors with cache-busting generation tracking.
#[derive(Debug, Clone, Default)]
pub struct NegativeTrustAnchorStore {
    entries: Vec<NegativeTrustAnchor>,
    generation: u64,
}

impl NegativeTrustAnchorStore {
    /// Creates an empty [`NegativeTrustAnchorStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            generation: 0,
        }
    }

    /// Returns the monotonic generation counter incremented on add, remove, and expiry prune.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns `true` when zero entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of stored NTA entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Adds or replaces an NTA for `zone` expiring at `expires_at_secs` and bumps generation.
    pub fn add(&mut self, zone: Name, expires_at_secs: u64, reason: impl Into<String>) {
        self.entries.retain(|entry| entry.zone != zone);
        self.entries.push(NegativeTrustAnchor {
            zone,
            expires_at_secs,
            reason: reason.into(),
        });
        self.generation = self.generation.wrapping_add(1);
    }

    /// Removes the NTA for `zone`, bumping generation when an entry existed.
    pub fn remove(&mut self, zone: &Name) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.zone != *zone);
        let removed = self.entries.len() < before;
        if removed {
            self.generation = self.generation.wrapping_add(1);
        }
        removed
    }

    /// Returns `true` when an unexpired NTA covers `qname` at `now_secs`.
    #[must_use]
    pub fn is_active(&self, qname: &Name, now_secs: u64) -> bool {
        self.entries.iter().any(|entry| {
            entry.expires_at_secs > now_secs
                && qname
                    .as_name_ref()
                    .is_subdomain_of(entry.zone.as_name_ref())
        })
    }

    /// Removes all entries with `expires_at_secs <= now_secs`.
    ///
    /// Increments the generation counter when at least one entry expires so cached `Insecure`
    /// results created under that NTA are immediately invalidated.
    pub fn prune_expired(&mut self, now_secs: u64) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|entry| entry.expires_at_secs > now_secs);
        let pruned = self.entries.len() < before;
        if pruned {
            self.generation = self.generation.wrapping_add(1);
        }
        pruned
    }
}
