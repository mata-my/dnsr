//! Explicit work and memory budget accounting for deterministic scenario tests.

use core::fmt;

/// Error returned when a simulated engine exceeds its configured work budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetExceeded {
    /// Name of the exceeded resource dimension.
    pub resource: &'static str,
    /// Configured maximum value.
    pub limit: u64,
    /// Attempted cumulative usage.
    pub attempted: u64,
}

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "resource budget exceeded for {}: attempted {} > limit {}",
            self.resource, self.attempted, self.limit
        )
    }
}

impl std::error::Error for BudgetExceeded {}

/// Explicit upper bounds for a single resolution or scenario execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudget {
    /// Maximum external upstream exchanges permitted.
    pub max_exchanges: u64,
    /// Maximum bytes allowed to be retained or allocated by the subject.
    pub max_bytes: u64,
    /// Maximum alias / delegation steps permitted.
    pub max_steps: u64,
}

impl ResourceBudget {
    /// Default conservative resolution budget.
    pub const DEFAULT: Self = Self {
        max_exchanges: 32,
        max_bytes: 1_048_576,
        max_steps: 16,
    };
}

impl Default for ResourceBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Mutable usage tracker verified against a [`ResourceBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceUsage {
    /// Exchanges performed so far.
    pub exchanges: u64,
    /// Bytes accounted so far.
    pub bytes: u64,
    /// State-machine steps performed so far.
    pub steps: u64,
}

impl ResourceUsage {
    /// Records one upstream exchange against `budget`.
    pub fn record_exchange(&mut self, budget: &ResourceBudget) -> Result<(), BudgetExceeded> {
        let next = self.exchanges.saturating_add(1);
        if next > budget.max_exchanges {
            return Err(BudgetExceeded {
                resource: "exchanges",
                limit: budget.max_exchanges,
                attempted: next,
            });
        }
        self.exchanges = next;
        Ok(())
    }

    /// Records `delta_bytes` against `budget`.
    pub fn record_bytes(
        &mut self,
        delta_bytes: u64,
        budget: &ResourceBudget,
    ) -> Result<(), BudgetExceeded> {
        let next = self.bytes.saturating_add(delta_bytes);
        if next > budget.max_bytes {
            return Err(BudgetExceeded {
                resource: "bytes",
                limit: budget.max_bytes,
                attempted: next,
            });
        }
        self.bytes = next;
        Ok(())
    }

    /// Records one state-machine step against `budget`.
    pub fn record_step(&mut self, budget: &ResourceBudget) -> Result<(), BudgetExceeded> {
        let next = self.steps.saturating_add(1);
        if next > budget.max_steps {
            return Err(BudgetExceeded {
                resource: "steps",
                limit: budget.max_steps,
                attempted: next,
            });
        }
        self.steps = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_budget_limits() {
        let budget = ResourceBudget {
            max_exchanges: 1,
            max_bytes: 100,
            max_steps: 2,
        };
        let mut usage = ResourceUsage::default();
        assert!(usage.record_exchange(&budget).is_ok());
        assert_eq!(
            usage.record_exchange(&budget),
            Err(BudgetExceeded {
                resource: "exchanges",
                limit: 1,
                attempted: 2,
            })
        );
        assert!(usage.record_bytes(100, &budget).is_ok());
        assert!(usage.record_bytes(1, &budget).is_err());
    }
}
