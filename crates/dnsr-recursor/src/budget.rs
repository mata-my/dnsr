//! Inherited resolution-wide budget preventing resource amplification across recursive sub-queries.

use std::time::{Duration, Instant};

use crate::error::RecursorError;

/// Default maximum cryptographic signature verifications per top-level resolution.
pub const DEFAULT_MAX_CRYPTO_VERIFICATIONS: u32 = 128;

/// Default maximum NSEC3 hash iterations per top-level resolution.
pub const DEFAULT_MAX_NSEC3_HASHES: u32 = 256;

/// Default maximum `CNAME` / `DNAME` hops per top-level resolution.
pub const DEFAULT_MAX_CNAME_HOPS: u32 = 16;

/// Default maximum delegation referral hops per top-level resolution.
pub const DEFAULT_MAX_DELEGATION_HOPS: u32 = 32;

/// Default maximum glueless nameserver dependency resolutions per top-level resolution.
pub const DEFAULT_MAX_NS_DEPENDENCIES: u32 = 16;

/// Shared, strictly monotonically decreasing budget inherited by every descendant query,
/// glueless nameserver chase, `CNAME` hop, and DNSSEC verification within one resolution.
#[derive(Debug, Clone)]
pub struct ResolutionBudget {
    /// Absolute monotonic deadline bounding all outgoing exchanges.
    pub deadline: Option<Instant>,
    /// Remaining outgoing UDP/TCP queries.
    pub remaining_queries: u32,
    /// Remaining cryptographic signature verifications across all RRsets.
    pub remaining_crypto_verifications: u32,
    /// Remaining NSEC3 hash computations across all denial proofs.
    pub remaining_nsec3_hashes: u32,
    /// Remaining `CNAME` hops.
    pub remaining_cname_hops: u32,
    /// Remaining delegation referral hops.
    pub remaining_delegation_hops: u32,
    /// Remaining glueless nameserver sub-resolutions.
    pub remaining_ns_dependencies: u32,
}

impl ResolutionBudget {
    /// Creates a `ResolutionBudget` initialized with `max_queries`, `overall_timeout`, and the
    /// default security sub-budgets.
    #[must_use]
    pub fn new(max_queries: u32, overall_timeout: Duration) -> Self {
        Self {
            deadline: Instant::now().checked_add(overall_timeout),
            remaining_queries: max_queries,
            remaining_crypto_verifications: DEFAULT_MAX_CRYPTO_VERIFICATIONS,
            remaining_nsec3_hashes: DEFAULT_MAX_NSEC3_HASHES,
            remaining_cname_hops: DEFAULT_MAX_CNAME_HOPS,
            remaining_delegation_hops: DEFAULT_MAX_DELEGATION_HOPS,
            remaining_ns_dependencies: DEFAULT_MAX_NS_DEPENDENCIES,
        }
    }

    /// Creates a `ResolutionBudget` using explicit `max_queries`, `max_cname_hops`,
    /// `max_delegation_hops`, and `overall_timeout`.
    #[must_use]
    pub fn with_config(
        max_queries: usize,
        max_cname_hops: usize,
        max_delegation_hops: usize,
        overall_timeout: Duration,
    ) -> Self {
        let to_u32 = |v: usize| u32::try_from(v).unwrap_or(u32::MAX);
        Self {
            deadline: Instant::now().checked_add(overall_timeout),
            remaining_queries: to_u32(max_queries),
            remaining_crypto_verifications: DEFAULT_MAX_CRYPTO_VERIFICATIONS,
            remaining_nsec3_hashes: DEFAULT_MAX_NSEC3_HASHES,
            remaining_cname_hops: to_u32(max_cname_hops),
            remaining_delegation_hops: to_u32(max_delegation_hops),
            remaining_ns_dependencies: DEFAULT_MAX_NS_DEPENDENCIES,
        }
    }

    /// Returns remaining wall-clock time capped to `hop_timeout`, or [`RecursorError::Timeout`]
    /// if the shared deadline has elapsed.
    pub fn remaining_time(&self, hop_timeout: Duration) -> Result<Duration, RecursorError> {
        let Some(deadline) = self.deadline else {
            return Ok(hop_timeout);
        };
        let now = Instant::now();
        if now >= deadline {
            return Err(RecursorError::Timeout);
        }
        Ok(hop_timeout.min(deadline.saturating_duration_since(now)))
    }

    /// Consumes one outgoing query unit from the shared budget.
    pub const fn consume_query(&mut self) -> Result<(), RecursorError> {
        let Some(next) = self.remaining_queries.checked_sub(1) else {
            return Err(RecursorError::BudgetExhausted("queries"));
        };
        self.remaining_queries = next;
        Ok(())
    }

    /// Consumes `count` cryptographic signature verifications from the shared budget.
    pub const fn consume_crypto_verifications(&mut self, count: u32) -> Result<(), RecursorError> {
        let Some(next) = self.remaining_crypto_verifications.checked_sub(count) else {
            return Err(RecursorError::BudgetExhausted("crypto_verifications"));
        };
        self.remaining_crypto_verifications = next;
        Ok(())
    }

    /// Consumes `count` NSEC3 hash computations from the shared budget.
    pub const fn consume_nsec3_hashes(&mut self, count: u32) -> Result<(), RecursorError> {
        let Some(next) = self.remaining_nsec3_hashes.checked_sub(count) else {
            return Err(RecursorError::BudgetExhausted("nsec3_hashes"));
        };
        self.remaining_nsec3_hashes = next;
        Ok(())
    }

    /// Consumes one `CNAME` hop from the shared budget.
    pub const fn consume_cname_hop(&mut self) -> Result<(), RecursorError> {
        let Some(next) = self.remaining_cname_hops.checked_sub(1) else {
            return Err(RecursorError::BudgetExhausted("cname_hops"));
        };
        self.remaining_cname_hops = next;
        Ok(())
    }

    /// Consumes one delegation hop from the shared budget.
    pub const fn consume_delegation_hop(&mut self) -> Result<(), RecursorError> {
        let Some(next) = self.remaining_delegation_hops.checked_sub(1) else {
            return Err(RecursorError::BudgetExhausted("delegation_hops"));
        };
        self.remaining_delegation_hops = next;
        Ok(())
    }

    /// Consumes one glueless nameserver sub-resolution dependency from the shared budget.
    pub const fn consume_ns_dependency(&mut self) -> Result<(), RecursorError> {
        let Some(next) = self.remaining_ns_dependencies.checked_sub(1) else {
            return Err(RecursorError::BudgetExhausted("ns_dependencies"));
        };
        self.remaining_ns_dependencies = next;
        Ok(())
    }
}
