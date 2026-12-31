//! Poison-safe atomic publication wrapper for immutable [`PolicySnapshot`] instances.

use std::sync::{Arc, RwLock};

use crate::error::PolicyError;
use crate::snapshot::PolicySnapshot;

/// Thread-safe handle storing the active immutable [`PolicySnapshot`].
///
/// Active readers holding a cloned `Arc<PolicySnapshot>` continue observing their snapshot
/// coherently while a newer generation is atomically swapped in.
#[derive(Debug, Clone)]
pub struct AtomicPolicy {
    inner: Arc<RwLock<Arc<PolicySnapshot>>>,
}

impl AtomicPolicy {
    /// Wraps `initial` as the active policy snapshot.
    #[must_use]
    pub fn new(initial: Arc<PolicySnapshot>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Returns a cloned handle to the currently active immutable [`PolicySnapshot`].
    #[must_use]
    pub fn load(&self) -> Arc<PolicySnapshot> {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Returns the generation identifier of the currently active snapshot.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.load().generation()
    }

    /// Atomically publishes `next` after checking strictly monotonic generation order.
    pub fn publish(&self, next: Arc<PolicySnapshot>) -> Result<u64, PolicyError> {
        let mut guard = self.inner.write().unwrap_or_else(|err| err.into_inner());
        if next.generation() <= guard.generation() {
            return Err(PolicyError::InvalidGeneration);
        }
        let next_gen = next.generation();
        *guard = next;
        Ok(next_gen)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dnsr_proto::{ExtendedDnsErrorCode, Name, RecordType};

    use super::*;
    use crate::types::{DomainMatch, PolicyAction, PolicyQuery, PolicyRule};

    #[test]
    fn atomic_reload_preserves_old_snapshot_and_rejects_non_monotonic_generation() {
        let initial = PolicySnapshot::empty(1);
        let store = AtomicPolicy::new(initial);
        let reader_v1 = store.load();
        assert_eq!(store.generation(), 1);

        let v2 = PolicySnapshot::compile(
            2,
            vec![PolicyRule {
                id: String::from("deny"),
                priority: 10,
                is_exception: false,
                domain: Some(DomainMatch::Exact(
                    Name::from_presentation("blocked.example.my.").unwrap(),
                )),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::NxDomain,
                ede: Some(ExtendedDnsErrorCode::FILTERED),
                tags: Vec::new(),
            }],
        );
        assert_eq!(store.publish(v2), Ok(2));
        assert_eq!(store.generation(), 2);

        let query = PolicyQuery {
            client_ip: "192.0.2.5".parse().unwrap(),
            qname: Name::from_presentation("blocked.example.my.").unwrap(),
            qtype: RecordType::A,
        };
        assert_eq!(reader_v1.evaluate(&query).action, PolicyAction::Allow);
        assert_eq!(store.load().evaluate(&query).action, PolicyAction::NxDomain);

        // Same or older generation rejected without modifying active policy.
        assert_eq!(
            store.publish(PolicySnapshot::empty(2)),
            Err(PolicyError::InvalidGeneration)
        );
        assert_eq!(
            store.publish(PolicySnapshot::empty(1)),
            Err(PolicyError::InvalidGeneration)
        );
        assert_eq!(store.generation(), 2);
    }
}
