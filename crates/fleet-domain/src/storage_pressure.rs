//! Pure storage-capacity admission and same-series usage comparison.
//!
//! Callers supply observations, time and identity. These rules reserve no disk space,
//! authorize no task, and never prevent existing execution/report/receipt work.

use std::fmt::{Display, Formatter};
use std::time::{Duration, SystemTime};

/// Invalid settings or measurements are rejected rather than replaced with zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoragePolicyError {
    InvalidThresholds,
    InvalidFreshness,
    InvalidCapacity,
}

impl Display for StoragePolicyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidThresholds => "storage thresholds require 0 < block < warn",
            Self::InvalidFreshness => "storage freshness must be positive",
            Self::InvalidCapacity => "storage capacity measurement is invalid",
        })
    }
}

impl std::error::Error for StoragePolicyError {}

/// Bootstrap-validated policy for new work only; it does not reserve storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePolicy {
    block_bytes: u64,
    warn_bytes: u64,
    max_age: Duration,
}

impl StoragePolicy {
    /// Rejects zero/unordered byte thresholds and a zero observation lifetime.
    pub const fn new(
        block_bytes: u64,
        warn_bytes: u64,
        max_age: Duration,
    ) -> Result<Self, StoragePolicyError> {
        if block_bytes == 0 || block_bytes >= warn_bytes {
            return Err(StoragePolicyError::InvalidThresholds);
        }
        if max_age.is_zero() {
            return Err(StoragePolicyError::InvalidFreshness);
        }
        Ok(Self {
            block_bytes,
            warn_bytes,
            max_age,
        })
    }

    pub fn block_bytes(self) -> u64 {
        self.block_bytes
    }
    pub fn warn_bytes(self) -> u64 {
        self.warn_bytes
    }
    pub fn max_age(self) -> Duration {
        self.max_age
    }

    /// Missing, future or expired observations cannot admit new work.
    pub fn assess(self, sample: Option<CapacitySample>, now: SystemTime) -> StorageDecision {
        let Some(sample) = sample else {
            return StorageDecision::Blocked(CapacityBlockReason::Unavailable);
        };
        let Ok(age) = now.duration_since(sample.observed_at) else {
            return StorageDecision::Blocked(CapacityBlockReason::InvalidTime);
        };
        if age > self.max_age {
            StorageDecision::Blocked(CapacityBlockReason::Stale)
        } else if sample.available_bytes <= self.block_bytes {
            StorageDecision::Blocked(CapacityBlockReason::LowSpace)
        } else if sample.available_bytes <= self.warn_bytes {
            StorageDecision::Warning
        } else {
            StorageDecision::Normal
        }
    }

    /// Every required filesystem must be observed; free bytes are never summed.
    pub fn assess_all(
        self,
        samples: impl IntoIterator<Item = Option<CapacitySample>>,
        now: SystemTime,
    ) -> StorageDecision {
        let mut seen = false;
        let mut decision = StorageDecision::Normal;
        for sample in samples {
            seen = true;
            match self.assess(sample, now) {
                StorageDecision::Blocked(reason) => return StorageDecision::Blocked(reason),
                StorageDecision::Warning => decision = StorageDecision::Warning,
                StorageDecision::Normal => {}
            }
        }
        if seen {
            decision
        } else {
            StorageDecision::Blocked(CapacityBlockReason::Unavailable)
        }
    }
}

/// Physical capacity available to the observing process, not logical journal quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacitySample {
    total_bytes: u64,
    available_bytes: u64,
    observed_at: SystemTime,
}

impl CapacitySample {
    /// Rejects zero total capacity or available bytes exceeding that capacity.
    pub fn new(
        total_bytes: u64,
        available_bytes: u64,
        observed_at: SystemTime,
    ) -> Result<Self, StoragePolicyError> {
        if total_bytes == 0 || available_bytes > total_bytes {
            return Err(StoragePolicyError::InvalidCapacity);
        }
        Ok(Self {
            total_bytes,
            available_bytes,
            observed_at,
        })
    }

    pub fn total_bytes(self) -> u64 {
        self.total_bytes
    }
    pub fn available_bytes(self) -> u64 {
        self.available_bytes
    }
    pub fn observed_at(self) -> SystemTime {
        self.observed_at
    }
}

/// A local admission decision, never task authorization or a write-success promise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageDecision {
    Normal,
    Warning,
    Blocked(CapacityBlockReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityBlockReason {
    LowSpace,
    Unavailable,
    Stale,
    InvalidTime,
}

/// Usage completeness is independent of physical capacity observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationCompleteness {
    Complete,
    Partial,
}

/// Process-local series identity. Adapters change it on scope, mount or file replacement.
/// These opaque identities are not filesystem paths and are not persistence keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageSeries {
    scope_generation: u64,
    volume: u64,
    object: u64,
    object_generation: u64,
}

impl StorageSeries {
    pub fn new(scope_generation: u64, volume: u64, object: u64, object_generation: u64) -> Self {
        Self {
            scope_generation,
            volume,
            object,
            object_generation,
        }
    }
}

/// One length, allocation or logical-usage series; adapters keep those units separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageUsageSample {
    series: StorageSeries,
    observed_at: SystemTime,
    used_bytes: u64,
    completeness: ObservationCompleteness,
}

impl StorageUsageSample {
    pub fn new(
        series: StorageSeries,
        observed_at: SystemTime,
        used_bytes: u64,
        completeness: ObservationCompleteness,
    ) -> Self {
        Self {
            series,
            observed_at,
            used_bytes,
            completeness,
        }
    }
}

/// A signed byte change and exact elapsed duration, without floating point rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageGrowth {
    Unknown(GrowthUnknownReason),
    Measured {
        delta_bytes: i128,
        elapsed: Duration,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrowthUnknownReason {
    FirstSample,
    SeriesChanged,
    Incomplete,
    InvalidTime,
}

impl StorageGrowth {
    /// Only complete samples of the same series at strictly increasing times compare.
    pub fn between(previous: Option<&StorageUsageSample>, current: &StorageUsageSample) -> Self {
        let Some(previous) = previous else {
            return Self::Unknown(GrowthUnknownReason::FirstSample);
        };
        if previous.series != current.series {
            return Self::Unknown(GrowthUnknownReason::SeriesChanged);
        }
        if previous.completeness != ObservationCompleteness::Complete
            || current.completeness != ObservationCompleteness::Complete
        {
            return Self::Unknown(GrowthUnknownReason::Incomplete);
        }
        let Ok(elapsed) = current.observed_at.duration_since(previous.observed_at) else {
            return Self::Unknown(GrowthUnknownReason::InvalidTime);
        };
        if elapsed.is_zero() {
            return Self::Unknown(GrowthUnknownReason::InvalidTime);
        }
        Self::Measured {
            delta_bytes: i128::from(current.used_bytes) - i128::from(previous.used_bytes),
            elapsed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
    }

    fn policy() -> StoragePolicy {
        StoragePolicy::new(100, 400, Duration::from_millis(1_000)).unwrap()
    }

    fn capacity(available: u64, ms: u64) -> CapacitySample {
        CapacitySample::new(1_000, available, at(ms)).unwrap()
    }

    fn usage(bytes: u64, ms: u64) -> StorageUsageSample {
        StorageUsageSample::new(
            StorageSeries::new(1, 2, 3, 4),
            at(ms),
            bytes,
            ObservationCompleteness::Complete,
        )
    }

    #[test]
    fn threshold_boundaries_block_then_warn_then_allow() {
        for (available, expected) in [
            (0, StorageDecision::Blocked(CapacityBlockReason::LowSpace)),
            (99, StorageDecision::Blocked(CapacityBlockReason::LowSpace)),
            (100, StorageDecision::Blocked(CapacityBlockReason::LowSpace)),
            (101, StorageDecision::Warning),
            (399, StorageDecision::Warning),
            (400, StorageDecision::Warning),
            (401, StorageDecision::Normal),
        ] {
            assert_eq!(
                policy().assess(Some(capacity(available, 10)), at(11)),
                expected
            );
        }
    }

    #[test]
    fn invalid_thresholds_and_zero_freshness_are_rejected() {
        for (hard, warning) in [(0, 1), (0, 0), (100, 100), (101, 100), (u64::MAX, u64::MAX)] {
            assert_eq!(
                StoragePolicy::new(hard, warning, Duration::from_secs(1)),
                Err(StoragePolicyError::InvalidThresholds)
            );
        }
        assert_eq!(
            StoragePolicy::new(1, 2, Duration::ZERO),
            Err(StoragePolicyError::InvalidFreshness)
        );
    }

    #[test]
    fn impossible_physical_capacity_is_not_a_zero_fallback() {
        for (total, available) in [(0, 0), (0, 1), (1, 2)] {
            assert_eq!(
                CapacitySample::new(total, available, at(1)),
                Err(StoragePolicyError::InvalidCapacity)
            );
        }
        assert_eq!(
            CapacitySample::new(1, 0, at(1)).unwrap().available_bytes(),
            0
        );
    }

    #[test]
    fn missing_capacity_blocks_new_work() {
        assert_eq!(
            policy().assess(None, at(1)),
            StorageDecision::Blocked(CapacityBlockReason::Unavailable)
        );
    }

    #[test]
    fn future_time_and_stale_observation_cannot_authorize_work() {
        assert_eq!(
            policy().assess(Some(capacity(900, 100)), at(99)),
            StorageDecision::Blocked(CapacityBlockReason::InvalidTime)
        );
        assert_eq!(
            policy().assess(Some(capacity(900, 100)), at(1_101)),
            StorageDecision::Blocked(CapacityBlockReason::Stale)
        );
    }

    #[test]
    fn exact_freshness_limit_is_allowed_but_one_nanosecond_later_is_stale() {
        let sample = capacity(900, 100);
        assert_eq!(
            policy().assess(Some(sample), at(1_100)),
            StorageDecision::Normal
        );
        assert_eq!(
            policy().assess(Some(sample), at(1_100) + Duration::from_nanos(1)),
            StorageDecision::Blocked(CapacityBlockReason::Stale)
        );
    }

    #[test]
    fn every_required_volume_must_be_available_and_above_the_hard_limit() {
        assert_eq!(
            policy().assess_all([Some(capacity(900, 1)), Some(capacity(100, 1))], at(2)),
            StorageDecision::Blocked(CapacityBlockReason::LowSpace)
        );
        assert_eq!(
            policy().assess_all([Some(capacity(900, 1)), None], at(2)),
            StorageDecision::Blocked(CapacityBlockReason::Unavailable)
        );
        assert_eq!(
            policy().assess_all([Some(capacity(900, 1)), Some(capacity(200, 1))], at(2)),
            StorageDecision::Warning
        );
        assert_eq!(
            policy().assess_all([Some(capacity(200, 1)), Some(capacity(900, 1))], at(2)),
            StorageDecision::Warning
        );
        assert_eq!(
            policy().assess_all([Some(capacity(100, 1)), Some(capacity(900, 1))], at(2)),
            StorageDecision::Blocked(CapacityBlockReason::LowSpace)
        );
        assert_eq!(
            policy().assess_all([Some(capacity(900, 1)), Some(capacity(900, 1))], at(2)),
            StorageDecision::Normal
        );
        assert_eq!(
            policy().assess_all([], at(2)),
            StorageDecision::Blocked(CapacityBlockReason::Unavailable)
        );
    }

    #[test]
    fn large_unsigned_capacities_are_compared_without_addition_or_narrowing() {
        let policy =
            StoragePolicy::new(u64::MAX - 2, u64::MAX - 1, Duration::from_secs(1)).unwrap();
        let sample = CapacitySample::new(u64::MAX, u64::MAX, at(1)).unwrap();
        assert_eq!(policy.assess(Some(sample), at(1)), StorageDecision::Normal);
        assert_eq!(sample.total_bytes(), u64::MAX);
        assert_eq!(sample.observed_at(), at(1));
        assert_eq!(policy.block_bytes(), u64::MAX - 2);
        assert_eq!(policy.warn_bytes(), u64::MAX - 1);
        assert_eq!(policy.max_age(), Duration::from_secs(1));
    }

    #[test]
    fn first_sample_has_unknown_growth() {
        assert_eq!(
            StorageGrowth::between(None, &usage(10, 1)),
            StorageGrowth::Unknown(GrowthUnknownReason::FirstSample)
        );
    }

    #[test]
    fn usage_increase_decrease_and_zero_are_exact_signed_deltas() {
        let previous = usage(10, 1);
        for (bytes, delta_bytes) in [(20, 10), (5, -5), (10, 0)] {
            assert_eq!(
                StorageGrowth::between(Some(&previous), &usage(bytes, 101)),
                StorageGrowth::Measured {
                    delta_bytes,
                    elapsed: Duration::from_millis(100)
                }
            );
        }
    }

    #[test]
    fn equal_or_reversed_sample_time_has_no_rate() {
        for ms in [99, 100] {
            assert_eq!(
                StorageGrowth::between(Some(&usage(5, 100)), &usage(10, ms)),
                StorageGrowth::Unknown(GrowthUnknownReason::InvalidTime)
            );
        }
    }

    #[test]
    fn restart_volume_file_or_generation_change_has_unknown_growth() {
        let old = usage(10, 1);
        for series in [
            StorageSeries::new(2, 2, 3, 4),
            StorageSeries::new(1, 3, 3, 4),
            StorageSeries::new(1, 2, 4, 4),
            StorageSeries::new(1, 2, 3, 5),
        ] {
            let new = StorageUsageSample::new(series, at(2), 20, ObservationCompleteness::Complete);
            assert_eq!(
                StorageGrowth::between(Some(&old), &new),
                StorageGrowth::Unknown(GrowthUnknownReason::SeriesChanged)
            );
        }
    }

    #[test]
    fn incomplete_usage_never_becomes_an_exact_growth_or_a_capacity_failure() {
        let partial = StorageUsageSample::new(
            StorageSeries::new(1, 2, 3, 4),
            at(2),
            20,
            ObservationCompleteness::Partial,
        );
        for (old, new) in [(usage(10, 1), partial), (partial, usage(30, 3))] {
            assert_eq!(
                StorageGrowth::between(Some(&old), &new),
                StorageGrowth::Unknown(GrowthUnknownReason::Incomplete)
            );
        }
        assert_eq!(
            policy().assess(Some(capacity(900, 2)), at(2)),
            StorageDecision::Normal
        );
    }

    #[test]
    fn full_u64_usage_delta_never_overflows_signed_64_or_loses_precision() {
        assert_eq!(
            StorageGrowth::between(Some(&usage(0, 1)), &usage(u64::MAX, 2)),
            StorageGrowth::Measured {
                delta_bytes: i128::from(u64::MAX),
                elapsed: Duration::from_millis(1)
            }
        );
        assert_eq!(
            StorageGrowth::between(Some(&usage(u64::MAX, 1)), &usage(0, 2)),
            StorageGrowth::Measured {
                delta_bytes: -i128::from(u64::MAX),
                elapsed: Duration::from_millis(1)
            }
        );
    }
}
