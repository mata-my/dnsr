//! Deterministic seeded PRNG for reproducible simulation scenarios (non-cryptographic).
//!
//! Uses SplitMix64 for repeatable test traffic, query IDs, and fault injection seeds.
//! Never use this generator for production transaction IDs, source ports, or cryptographic keys.

/// Reproducible SplitMix64 generator strictly for deterministic test scenarios.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Creates a new deterministic generator from `seed`.
    #[must_use]
    pub const fn from_seed(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next deterministic `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Generates a deterministic `u16` (for example, test DNS message IDs).
    pub fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    /// Generates a deterministic index in `0..upper_exclusive` (returns `0` when bound is `0`).
    pub fn next_usize_below(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        let bound = u64::try_from(upper_exclusive).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_seeds_produce_identical_sequences() {
        let mut a = DeterministicRng::from_seed(0xD500_0042_u64);
        let mut b = DeterministicRng::from_seed(0xD500_0042_u64);
        for _ in 0..32 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }
}
