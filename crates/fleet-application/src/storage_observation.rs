//! Redacted physical-storage read port. Bootstrap binds paths in the adapter;
//! callers cannot select arbitrary filesystem targets through this contract.

use fleet_domain::storage_pressure::{
    CapacitySample, ObservationCompleteness, StorageDecision, StoragePolicy, StorageSeries,
};
use fleet_domain::storage_pressure::{
    GrowthUnknownReason, StorageGrowth, StoragePolicyError, StorageUsageSample,
};
use std::fmt::{Display, Formatter};
use std::time::{Duration, SystemTime};

pub const DEFAULT_STORAGE_BLOCK_BYTES: u64 = 268_435_456;
pub const DEFAULT_STORAGE_WARN_BYTES: u64 = 1_073_741_824;
pub const STORAGE_SAMPLE_INTERVAL: Duration = Duration::from_secs(15);
pub const STORAGE_DISPLAY_MAX_AGE: Duration = Duration::from_secs(45);
pub const STORAGE_CAPACITY_MAX_AGE: Duration = Duration::from_secs(1);
pub const STORAGE_CAPACITY_DEADLINE: Duration = Duration::from_millis(100);
pub const STORAGE_SAMPLE_DEADLINE: Duration = Duration::from_millis(250);
pub const STORAGE_METADATA_DEADLINE: Duration = Duration::from_millis(50);
pub const STORAGE_METADATA_MAX_ENTRIES: u32 = 1_024;
pub const STORAGE_METADATA_MAX_DEPTH: u32 = 4;

/// Immutable bootstrap policy. Display freshness is deliberately separate from
/// local new-work admission; neither grants task authority or reserves bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageProtectionSettings {
    admission: StoragePolicy,
    display: StoragePolicy,
}

impl StorageProtectionSettings {
    pub fn new(block_bytes: u64, warn_bytes: u64) -> Result<Self, StoragePolicyError> {
        Ok(Self {
            admission: StoragePolicy::new(block_bytes, warn_bytes, STORAGE_CAPACITY_MAX_AGE)?,
            display: StoragePolicy::new(block_bytes, warn_bytes, STORAGE_DISPLAY_MAX_AGE)?,
        })
    }
    pub fn admission_policy(self) -> StoragePolicy {
        self.admission
    }
    pub fn display_policy(self) -> StoragePolicy {
        self.display
    }
}

const fn default_policy(max_age: Duration) -> StoragePolicy {
    match StoragePolicy::new(
        DEFAULT_STORAGE_BLOCK_BYTES,
        DEFAULT_STORAGE_WARN_BYTES,
        max_age,
    ) {
        Ok(policy) => policy,
        Err(_) => panic!("compiled storage defaults are invalid"),
    }
}

impl Default for StorageProtectionSettings {
    fn default() -> Self {
        const DEFAULTS: StorageProtectionSettings = StorageProtectionSettings {
            admission: default_policy(STORAGE_CAPACITY_MAX_AGE),
            display: default_policy(STORAGE_DISPLAY_MAX_AGE),
        };
        DEFAULTS
    }
}

/// Fixed non-sensitive location names; paths and mount names stay in infrastructure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageLocation {
    ControllerDatabase,
    ControllerArtifacts,
    AgentJournal,
    AgentNonce,
}

impl StorageLocation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ControllerDatabase => "controller_database",
            Self::ControllerArtifacts => "controller_artifacts",
            Self::AgentJournal => "agent_journal",
            Self::AgentNonce => "agent_nonce",
        }
    }
}

/// Classified probe failures never carry paths, raw OS errors or data bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageObservationError {
    Unavailable,
    PermissionDenied,
    MissingPath,
    UnsafePath,
    Unsupported,
    InvalidCapacity,
    TimedOut,
    BudgetExceeded,
    ChangedDuringProbe,
}

impl Display for StorageObservationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "storage observation unavailable",
            Self::PermissionDenied => "storage observation permission denied",
            Self::MissingPath => "storage location missing",
            Self::UnsafePath => "storage location type is unsupported",
            Self::Unsupported => "storage observation unsupported",
            Self::InvalidCapacity => "storage capacity measurement invalid",
            Self::TimedOut => "storage observation deadline exceeded",
            Self::BudgetExceeded => "storage observation budget exceeded",
            Self::ChangedDuringProbe => "storage location changed during observation",
        })
    }
}
impl std::error::Error for StorageObservationError {}

/// Process-local volume identity, never an aggregate of available-byte readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageVolumeCapacity {
    pub volume_id: u64,
    pub capacity: CapacitySample,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageLocationCapacity {
    pub location: StorageLocation,
    pub volume: Result<u64, StorageObservationError>,
}

/// A bounded point-in-time observation. Usage/breakdown completeness is separate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageCapacityObservation {
    pub observed_at: SystemTime,
    pub elapsed: Duration,
    pub volumes: Vec<StorageVolumeCapacity>,
    pub locations: Vec<StorageLocationCapacity>,
}

impl StorageCapacityObservation {
    /// Every required location must resolve to a known volume. Cached UI data is
    /// not a substitute for calling the local port at a new-work boundary.
    pub fn assess(&self, policy: StoragePolicy, now: SystemTime) -> StorageDecision {
        policy.assess_all(
            self.locations.iter().map(|location| {
                location.volume.ok().and_then(|id| {
                    self.volumes
                        .iter()
                        .find(|volume| volume.volume_id == id)
                        .map(|v| v.capacity)
                })
            }),
            now,
        )
    }
}

/// Infrastructure must enforce the deadline and fixed target/volume bounds,
/// report partial failures explicitly and perform no canonical state writes.
pub trait StorageCapacityPort {
    fn observe_capacity(&self) -> StorageCapacityObservation;
}

/// Known-file roles and the managed artifact tree have separate physical usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageComponent {
    ControllerDatabase,
    ControllerWal,
    ControllerShm,
    Artifacts,
    AgentJournal,
    AgentRollbackJournal,
    AgentNonce,
}

impl StorageComponent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ControllerDatabase => "controller_database",
            Self::ControllerWal => "controller_wal",
            Self::ControllerShm => "controller_shm",
            Self::Artifacts => "artifacts",
            Self::AgentJournal => "agent_journal",
            Self::AgentRollbackJournal => "agent_rollback_journal",
            Self::AgentNonce => "agent_nonce",
        }
    }
}

/// Partial measurements expose no fabricated total. Missing optional files have
/// present=false and known zero bytes, with no series identity for growth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageUsageMeasurement {
    pub present: bool,
    pub logical_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub completeness: ObservationCompleteness,
    pub series: Option<StorageSeries>,
    pub entries_observed: u32,
    pub issue: Option<StorageObservationError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageComponentUsage {
    pub component: StorageComponent,
    pub measurement: Result<StorageUsageMeasurement, StorageObservationError>,
}

/// Physical usage from bounded metadata; journal accounting stays with its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageUsageObservation {
    pub observed_at: SystemTime,
    pub elapsed: Duration,
    pub components: Vec<StorageComponentUsage>,
}

/// Kept separate from the capacity-only port so admission cannot trigger a scan.
pub trait StorageUsagePort {
    fn observe_usage(&self) -> StorageUsageObservation;

    /// Controller-only sources have no Agent journal. Agent sources use their
    /// existing serial owner and return an explicit failure if it is not ready.
    fn observe_journal_usage(&self) -> Option<LogicalJournalObservation> {
        None
    }
}

/// Logical accounting and limits are distinct from file length/allocated blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalJournalObservation {
    pub observed_at: SystemTime,
    pub usage: Result<fleet_domain::delivery::JournalUsage, StorageObservationError>,
    pub limit: fleet_domain::delivery::JournalUsage,
    pub final_reserve: fleet_domain::delivery::JournalUsage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageUsageGrowth {
    pub component: StorageComponent,
    pub logical: Option<StorageGrowth>,
    pub allocated: Option<StorageGrowth>,
}

impl StorageUsageObservation {
    /// Uses component and object identity, never vector position or a process-global
    /// history. Missing current measurements have no numeric growth projection.
    pub fn growth_since(&self, previous: Option<&Self>) -> Vec<StorageUsageGrowth> {
        self.components
            .iter()
            .map(|component| StorageUsageGrowth {
                component: component.component,
                logical: component_growth(component, self.observed_at, previous, |usage| {
                    usage.logical_bytes
                }),
                allocated: component_growth(component, self.observed_at, previous, |usage| {
                    usage.allocated_bytes
                }),
            })
            .collect()
    }
}

fn usage_sample(
    component: &StorageComponentUsage,
    observed_at: SystemTime,
    bytes: fn(&StorageUsageMeasurement) -> Option<u64>,
) -> Option<StorageUsageSample> {
    let usage = component.measurement.as_ref().ok()?;
    if !usage.present || usage.completeness != ObservationCompleteness::Complete {
        return None;
    }
    Some(StorageUsageSample::new(
        usage.series?,
        observed_at,
        bytes(usage)?,
        usage.completeness,
    ))
}

fn component_growth(
    current: &StorageComponentUsage,
    observed_at: SystemTime,
    previous: Option<&StorageUsageObservation>,
    bytes: fn(&StorageUsageMeasurement) -> Option<u64>,
) -> Option<StorageGrowth> {
    let current_sample = usage_sample(current, observed_at, bytes)?;
    let previous_sample = previous.and_then(|observation| {
        observation
            .components
            .iter()
            .find(|component| component.component == current.component)
            .and_then(|component| usage_sample(component, observation.observed_at, bytes))
    });
    if previous.is_some() && previous_sample.is_none() {
        Some(StorageGrowth::Unknown(GrowthUnknownReason::Incomplete))
    } else {
        Some(StorageGrowth::between(
            previous_sample.as_ref(),
            &current_sample,
        ))
    }
}

/// Latest bounded process-local observation, not durable state or dispatch authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageObservationSnapshot {
    pub sequence: u64,
    pub capacity: StorageCapacityObservation,
    pub usage: StorageUsageObservation,
    pub growth: Vec<StorageUsageGrowth>,
    pub logical_journal: Option<LogicalJournalObservation>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_domain::storage_pressure::{CapacityBlockReason, StorageGrowth, StoragePolicyError};

    fn at(ms: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
    }

    #[test]
    fn immutable_defaults_match_the_locked_measurement_contract() {
        let settings = StorageProtectionSettings::default();
        assert_eq!(settings.admission_policy().block_bytes(), 268_435_456);
        assert_eq!(settings.admission_policy().warn_bytes(), 1_073_741_824);
        assert_eq!(
            settings.admission_policy().max_age(),
            Duration::from_secs(1)
        );
        assert_eq!(settings.display_policy().max_age(), Duration::from_secs(45));
        assert_eq!(STORAGE_SAMPLE_INTERVAL, Duration::from_secs(15));
        assert_eq!(STORAGE_CAPACITY_DEADLINE, Duration::from_millis(100));
        assert_eq!(STORAGE_SAMPLE_DEADLINE, Duration::from_millis(250));
    }

    #[test]
    fn invalid_bootstrap_thresholds_never_produce_settings() {
        for (hard, warning) in [(0, 1), (5, 5), (6, 5), (u64::MAX, u64::MAX)] {
            assert_eq!(
                StorageProtectionSettings::new(hard, warning),
                Err(StoragePolicyError::InvalidThresholds)
            );
        }
    }

    #[test]
    fn a_still_fresh_display_sample_is_not_admission_authority() {
        let settings = StorageProtectionSettings::new(100, 400).unwrap();
        let capacity = CapacitySample::new(1_000, 900, at(1)).unwrap();
        assert_eq!(
            settings.display_policy().assess(Some(capacity), at(2_001)),
            StorageDecision::Normal
        );
        assert_eq!(
            settings
                .admission_policy()
                .assess(Some(capacity), at(2_001)),
            StorageDecision::Blocked(CapacityBlockReason::Stale)
        );
    }

    fn observation(
        logical: u64,
        allocated: u64,
        ms: u64,
        series: Option<StorageSeries>,
    ) -> StorageUsageObservation {
        StorageUsageObservation {
            observed_at: at(ms),
            elapsed: Duration::ZERO,
            components: vec![StorageComponentUsage {
                component: StorageComponent::AgentNonce,
                measurement: Ok(StorageUsageMeasurement {
                    present: true,
                    logical_bytes: Some(logical),
                    allocated_bytes: Some(allocated),
                    completeness: ObservationCompleteness::Complete,
                    series,
                    entries_observed: 1,
                    issue: None,
                }),
            }],
        }
    }

    #[test]
    fn logical_length_and_physical_allocation_have_independent_exact_growth() {
        let series = Some(StorageSeries::new(1, 2, 3, 4));
        let old = observation(10, 4_096, 1, series);
        let current = observation(14, 8_192, 101, series);
        let growth = current.growth_since(Some(&old));
        assert_eq!(
            growth[0].logical,
            Some(StorageGrowth::Measured {
                delta_bytes: 4,
                elapsed: Duration::from_millis(100)
            })
        );
        assert_eq!(
            growth[0].allocated,
            Some(StorageGrowth::Measured {
                delta_bytes: 4_096,
                elapsed: Duration::from_millis(100)
            })
        );
    }

    #[test]
    fn unavailable_identity_or_partial_totals_have_no_fabricated_growth() {
        let old = observation(10, 10, 1, None);
        let mut current = observation(20, 20, 2, None);
        assert_eq!(current.growth_since(Some(&old))[0].logical, None);
        let usage = current.components[0].measurement.as_mut().unwrap();
        usage.series = Some(StorageSeries::new(1, 2, 3, 4));
        usage.completeness = ObservationCompleteness::Partial;
        usage.logical_bytes = None;
        assert_eq!(current.growth_since(Some(&old))[0].logical, None);
    }
}
