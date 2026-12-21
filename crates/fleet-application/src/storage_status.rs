//! Bounded storage diagnostics from a supplied cache snapshot. This read model
//! performs no I/O, grants no execution authority and exposes no device identity.

use crate::storage_observation::*;
use fleet_domain::storage_pressure::{
    CapacityBlockReason, CapacitySample, GrowthUnknownReason, ObservationCompleteness,
    StorageDecision, StorageGrowth,
};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageStatusScope {
    Controller,
    Agent,
}

impl StorageStatusScope {
    fn locations(self) -> &'static [StorageLocation] {
        match self {
            Self::Controller => &[
                StorageLocation::ControllerDatabase,
                StorageLocation::ControllerArtifacts,
            ],
            Self::Agent => &[StorageLocation::AgentJournal, StorageLocation::AgentNonce],
        }
    }
    fn components(self) -> &'static [StorageComponent] {
        match self {
            Self::Controller => &[
                StorageComponent::ControllerDatabase,
                StorageComponent::ControllerWal,
                StorageComponent::ControllerShm,
                StorageComponent::Artifacts,
            ],
            Self::Agent => &[
                StorageComponent::AgentJournal,
                StorageComponent::AgentRollbackJournal,
                StorageComponent::AgentNonce,
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageDiagnosticState {
    Normal,
    Warning,
    Blocked,
    Unknown,
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageDiagnosticReason {
    LowSpace,
    Unavailable,
    Stale,
    InvalidTime,
    InvalidObservation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageFreshness {
    Fresh,
    Stale,
    Unknown,
    InvalidTime,
}

/// An alias is local to this snapshot; it cannot identify a mount or a file.
#[derive(Debug, Clone)]
pub struct StorageVolumeStatus {
    pub id: u8,
    pub sample: CapacitySample,
    pub state: StorageDiagnosticState,
    pub reason: Option<StorageDiagnosticReason>,
}

#[derive(Debug, Clone)]
pub struct StorageLocationStatus {
    pub location: StorageLocation,
    pub volume: Option<u8>,
    pub issue: Option<StorageObservationError>,
}

#[derive(Debug, Clone)]
pub struct StorageComponentStatus {
    pub component: StorageComponent,
    pub present: Option<bool>,
    pub logical_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub completeness: ObservationCompleteness,
    pub entries_observed: Option<u32>,
    pub issue: Option<StorageObservationError>,
    pub logical_growth: StorageGrowth,
    pub allocated_growth: StorageGrowth,
}

/// Read-only diagnostics. Neither cached state nor its display lifetime may be
/// passed back as new-work admission evidence.
#[derive(Debug, Clone)]
pub struct StorageStatus {
    pub scope: StorageStatusScope,
    pub settings: Option<StorageProtectionSettings>,
    pub sequence: Option<u64>,
    pub capacity_at: Option<SystemTime>,
    pub usage_at: Option<SystemTime>,
    pub capacity_elapsed: Option<Duration>,
    pub usage_elapsed: Option<Duration>,
    pub usage_freshness: StorageFreshness,
    pub state: StorageDiagnosticState,
    pub reason: Option<StorageDiagnosticReason>,
    pub completeness: ObservationCompleteness,
    pub volumes: Vec<StorageVolumeStatus>,
    pub locations: Vec<StorageLocationStatus>,
    pub components: Vec<StorageComponentStatus>,
    pub logical_journal: Option<LogicalJournalObservation>,
}

fn decision(value: StorageDecision) -> (StorageDiagnosticState, Option<StorageDiagnosticReason>) {
    use StorageDiagnosticReason as Reason;
    use StorageDiagnosticState as State;
    match value {
        StorageDecision::Normal => (State::Normal, None),
        StorageDecision::Warning => (State::Warning, None),
        StorageDecision::Blocked(CapacityBlockReason::LowSpace) => {
            (State::Blocked, Some(Reason::LowSpace))
        }
        StorageDecision::Blocked(CapacityBlockReason::Unavailable) => {
            (State::Unknown, Some(Reason::Unavailable))
        }
        StorageDecision::Blocked(CapacityBlockReason::Stale) => (State::Stale, Some(Reason::Stale)),
        StorageDecision::Blocked(CapacityBlockReason::InvalidTime) => {
            (State::Unknown, Some(Reason::InvalidTime))
        }
    }
}

fn missing_component(component: StorageComponent) -> StorageComponentStatus {
    StorageComponentStatus {
        component,
        present: None,
        logical_bytes: None,
        allocated_bytes: None,
        completeness: ObservationCompleteness::Partial,
        entries_observed: None,
        issue: Some(StorageObservationError::Unavailable),
        logical_growth: StorageGrowth::Unknown(GrowthUnknownReason::Incomplete),
        allocated_growth: StorageGrowth::Unknown(GrowthUnknownReason::Incomplete),
    }
}

fn valid(snapshot: &StorageObservationSnapshot, scope: StorageStatusScope) -> bool {
    let capacity = &snapshot.capacity;
    if capacity.volumes.len() > 8
        || capacity.locations.len() != scope.locations().len()
        || snapshot.usage.components.len() > 16
        || snapshot.growth.len() > 16
    {
        return false;
    }
    capacity.volumes.iter().enumerate().all(|(i, item)| {
        !capacity.volumes[..i]
            .iter()
            .any(|v| v.volume_id == item.volume_id)
    }) && capacity.locations.iter().enumerate().all(|(i, item)| {
        scope.locations().contains(&item.location)
            && !capacity.locations[..i]
                .iter()
                .any(|v| v.location == item.location)
    }) && snapshot
        .usage
        .components
        .iter()
        .enumerate()
        .all(|(i, item)| {
            scope.components().contains(&item.component)
                && !snapshot.usage.components[..i]
                    .iter()
                    .any(|v| v.component == item.component)
        })
        && snapshot.growth.iter().enumerate().all(|(i, item)| {
            scope.components().contains(&item.component)
                && !snapshot.growth[..i]
                    .iter()
                    .any(|v| v.component == item.component)
        })
        && (scope == StorageStatusScope::Agent || snapshot.logical_journal.is_none())
}

pub struct ReadStorageStatus;
impl ReadStorageStatus {
    /// Uses only caller-supplied cache/settings/time. Malformed or oversized
    /// internal observations yield bounded unknown diagnostics, never a healthy
    /// default or a partial unbounded projection.
    pub fn execute(
        scope: StorageStatusScope,
        snapshot: Option<&StorageObservationSnapshot>,
        settings: Option<StorageProtectionSettings>,
        now: SystemTime,
    ) -> StorageStatus {
        let mut status = StorageStatus {
            scope,
            settings,
            sequence: None,
            capacity_at: None,
            usage_at: None,
            capacity_elapsed: None,
            usage_elapsed: None,
            usage_freshness: StorageFreshness::Unknown,
            state: StorageDiagnosticState::Unknown,
            reason: Some(StorageDiagnosticReason::Unavailable),
            completeness: ObservationCompleteness::Partial,
            volumes: vec![],
            locations: scope
                .locations()
                .iter()
                .map(|&location| StorageLocationStatus {
                    location,
                    volume: None,
                    issue: Some(StorageObservationError::Unavailable),
                })
                .collect(),
            components: scope
                .components()
                .iter()
                .copied()
                .map(missing_component)
                .collect(),
            logical_journal: None,
        };
        let (Some(snapshot), Some(settings)) = (snapshot, settings) else {
            return status;
        };
        if !valid(snapshot, scope) {
            status.reason = Some(StorageDiagnosticReason::InvalidObservation);
            return status;
        }
        let policy = settings.display_policy();
        (status.state, status.reason) = decision(snapshot.capacity.assess(policy, now));
        status.sequence = Some(snapshot.sequence);
        status.capacity_at = Some(snapshot.capacity.observed_at);
        status.usage_at = Some(snapshot.usage.observed_at);
        status.capacity_elapsed = Some(snapshot.capacity.elapsed);
        status.usage_elapsed = Some(snapshot.usage.elapsed);
        status.usage_freshness = match now.duration_since(snapshot.usage.observed_at) {
            Err(_) => StorageFreshness::InvalidTime,
            Ok(age) if age > policy.max_age() => StorageFreshness::Stale,
            Ok(_) => StorageFreshness::Fresh,
        };
        status.volumes = snapshot
            .capacity
            .volumes
            .iter()
            .enumerate()
            .map(|(i, value)| {
                let (state, reason) = decision(policy.assess(Some(value.capacity), now));
                StorageVolumeStatus {
                    id: (i + 1) as u8,
                    sample: value.capacity,
                    state,
                    reason,
                }
            })
            .collect();
        status.locations = scope
            .locations()
            .iter()
            .map(|&location| {
                let Some(observation) = snapshot
                    .capacity
                    .locations
                    .iter()
                    .find(|v| v.location == location)
                else {
                    return StorageLocationStatus {
                        location,
                        volume: None,
                        issue: Some(StorageObservationError::Unavailable),
                    };
                };
                match observation.volume {
                    Ok(id) => match snapshot
                        .capacity
                        .volumes
                        .iter()
                        .position(|v| v.volume_id == id)
                    {
                        Some(index) => StorageLocationStatus {
                            location,
                            volume: Some((index + 1) as u8),
                            issue: None,
                        },
                        None => StorageLocationStatus {
                            location,
                            volume: None,
                            issue: Some(StorageObservationError::Unavailable),
                        },
                    },
                    Err(issue) => StorageLocationStatus {
                        location,
                        volume: None,
                        issue: Some(issue),
                    },
                }
            })
            .collect();
        for item in &mut status.components {
            let Some(value) = snapshot
                .usage
                .components
                .iter()
                .find(|v| v.component == item.component)
            else {
                continue;
            };
            match &value.measurement {
                Err(issue) => item.issue = Some(*issue),
                Ok(usage) => {
                    item.present = Some(usage.present);
                    item.logical_bytes = (usage.completeness == ObservationCompleteness::Complete)
                        .then_some(usage.logical_bytes)
                        .flatten();
                    item.allocated_bytes = (usage.completeness
                        == ObservationCompleteness::Complete)
                        .then_some(usage.allocated_bytes)
                        .flatten();
                    item.completeness = usage.completeness;
                    item.entries_observed = Some(usage.entries_observed);
                    item.issue = usage.issue;
                    if usage.completeness == ObservationCompleteness::Complete
                        && let Some(growth) = snapshot
                            .growth
                            .iter()
                            .find(|v| v.component == item.component)
                    {
                        item.logical_growth = growth
                            .logical
                            .unwrap_or(StorageGrowth::Unknown(GrowthUnknownReason::Incomplete));
                        item.allocated_growth = growth
                            .allocated
                            .unwrap_or(StorageGrowth::Unknown(GrowthUnknownReason::Incomplete));
                    }
                }
            }
        }
        status.completeness = if status
            .components
            .iter()
            .all(|v| v.completeness == ObservationCompleteness::Complete && v.issue.is_none())
        {
            ObservationCompleteness::Complete
        } else {
            ObservationCompleteness::Partial
        };
        status.logical_journal = snapshot.logical_journal.clone();
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_domain::storage_pressure::{CapacitySample, ObservationCompleteness, StorageSeries};
    use std::time::{Duration, SystemTime};

    fn snapshot() -> StorageObservationSnapshot {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let capacity = CapacitySample::new(u64::MAX, u64::MAX - 1, now).unwrap();
        StorageObservationSnapshot {
            sequence: 1,
            capacity: StorageCapacityObservation {
                observed_at: now,
                elapsed: Duration::from_millis(1),
                volumes: vec![StorageVolumeCapacity {
                    volume_id: 987654321,
                    capacity,
                }],
                locations: vec![
                    StorageLocationCapacity {
                        location: StorageLocation::ControllerDatabase,
                        volume: Ok(987654321),
                    },
                    StorageLocationCapacity {
                        location: StorageLocation::ControllerArtifacts,
                        volume: Ok(987654321),
                    },
                ],
            },
            usage: StorageUsageObservation {
                observed_at: now,
                elapsed: Duration::from_millis(2),
                components: vec![StorageComponentUsage {
                    component: StorageComponent::Artifacts,
                    measurement: Ok(StorageUsageMeasurement {
                        present: true,
                        logical_bytes: Some(u64::MAX),
                        allocated_bytes: Some(4096),
                        completeness: ObservationCompleteness::Complete,
                        series: Some(StorageSeries::new(1, 2, 3, 4)),
                        entries_observed: 1,
                        issue: None,
                    }),
                }],
            },
            growth: vec![],
            logical_journal: None,
        }
    }

    #[test]
    fn missing_snapshot_is_unknown_with_fixed_components_and_never_fabricated_zero() {
        let status = ReadStorageStatus::execute(
            StorageStatusScope::Controller,
            None,
            None,
            SystemTime::now(),
        );
        assert_eq!(status.state, StorageDiagnosticState::Unknown);
        assert!(status.settings.is_none());
        assert!(status.capacity_at.is_none());
        assert!(status.volumes.is_empty());
        assert_eq!(status.components.len(), 4);
        assert!(
            status
                .components
                .iter()
                .all(|value| value.logical_bytes.is_none() && value.present.is_none())
        );
    }

    #[test]
    fn exact_large_values_opaque_volume_aliases_and_partial_usage_are_independent_of_capacity() {
        let snapshot = snapshot();
        let status = ReadStorageStatus::execute(
            StorageStatusScope::Controller,
            Some(&snapshot),
            Some(StorageProtectionSettings::default()),
            snapshot.capacity.observed_at,
        );
        assert_eq!(status.state, StorageDiagnosticState::Normal);
        assert_eq!(status.completeness, ObservationCompleteness::Partial);
        assert_eq!(status.components[3].logical_bytes, Some(u64::MAX));
        assert_eq!(status.volumes[0].id, 1);
        assert!(
            status
                .locations
                .iter()
                .all(|location| location.volume == Some(1))
        );
        assert_eq!(status.volumes[0].sample.available_bytes(), u64::MAX - 1);
        assert!(!format!("{status:?}").contains("987654321"));
    }

    #[test]
    fn stale_and_future_samples_keep_evidence_without_becoming_healthy() {
        let snapshot = snapshot();
        let at = snapshot.capacity.observed_at;
        let stale = ReadStorageStatus::execute(
            StorageStatusScope::Controller,
            Some(&snapshot),
            Some(StorageProtectionSettings::default()),
            at + Duration::from_secs(46),
        );
        assert_eq!(stale.state, StorageDiagnosticState::Stale);
        assert_eq!(stale.usage_freshness, StorageFreshness::Stale);
        assert_eq!(stale.components[3].logical_bytes, Some(u64::MAX));
        let future = ReadStorageStatus::execute(
            StorageStatusScope::Controller,
            Some(&snapshot),
            Some(StorageProtectionSettings::default()),
            at - Duration::from_millis(1),
        );
        assert_eq!(future.state, StorageDiagnosticState::Unknown);
        assert_eq!(future.reason, Some(StorageDiagnosticReason::InvalidTime));
    }

    #[test]
    fn duplicate_or_out_of_scope_or_oversized_observations_fail_closed() {
        for change in 0..5 {
            let mut snapshot = snapshot();
            match change {
                0 => snapshot.capacity.volumes.push(snapshot.capacity.volumes[0]),
                1 => snapshot
                    .capacity
                    .locations
                    .push(snapshot.capacity.locations[0]),
                2 => snapshot
                    .usage
                    .components
                    .push(snapshot.usage.components[0].clone()),
                3 => snapshot.usage.components[0].component = StorageComponent::AgentNonce,
                _ => {
                    snapshot.capacity.volumes = (0..9)
                        .map(|id| StorageVolumeCapacity {
                            volume_id: id,
                            ..snapshot.capacity.volumes[0]
                        })
                        .collect()
                }
            }
            let status = ReadStorageStatus::execute(
                StorageStatusScope::Controller,
                Some(&snapshot),
                Some(StorageProtectionSettings::default()),
                snapshot.capacity.observed_at,
            );
            assert_eq!(status.state, StorageDiagnosticState::Unknown);
            assert_eq!(
                status.reason,
                Some(StorageDiagnosticReason::InvalidObservation)
            );
            assert!(status.volumes.is_empty());
        }
    }

    #[test]
    fn pressure_boundaries_and_failed_location_match_the_domain_policy() {
        for (available, expected) in [
            (9, StorageDiagnosticState::Blocked),
            (10, StorageDiagnosticState::Blocked),
            (11, StorageDiagnosticState::Warning),
            (20, StorageDiagnosticState::Warning),
            (21, StorageDiagnosticState::Normal),
        ] {
            let mut snapshot = snapshot();
            let at = snapshot.capacity.observed_at;
            snapshot.capacity.volumes[0].capacity =
                CapacitySample::new(100, available, at).unwrap();
            let status = ReadStorageStatus::execute(
                StorageStatusScope::Controller,
                Some(&snapshot),
                Some(StorageProtectionSettings::new(10, 20).unwrap()),
                at,
            );
            assert_eq!(status.state, expected);
        }
        let mut snapshot = snapshot();
        snapshot.capacity.locations[0].volume = Err(StorageObservationError::PermissionDenied);
        let status = ReadStorageStatus::execute(
            StorageStatusScope::Controller,
            Some(&snapshot),
            Some(StorageProtectionSettings::default()),
            snapshot.capacity.observed_at,
        );
        assert_eq!(status.state, StorageDiagnosticState::Unknown);
        assert_eq!(
            status.locations[0].issue,
            Some(StorageObservationError::PermissionDenied)
        );
    }

    #[test]
    fn partial_totals_never_become_exact_numbers_or_measured_growth() {
        let mut snapshot = snapshot();
        snapshot.usage.components[0]
            .measurement
            .as_mut()
            .unwrap()
            .completeness = ObservationCompleteness::Partial;
        snapshot.growth.push(StorageUsageGrowth {
            component: StorageComponent::Artifacts,
            logical: Some(StorageGrowth::Measured {
                delta_bytes: 1,
                elapsed: Duration::from_secs(15),
            }),
            allocated: None,
        });
        let status = ReadStorageStatus::execute(
            StorageStatusScope::Controller,
            Some(&snapshot),
            Some(StorageProtectionSettings::default()),
            snapshot.capacity.observed_at,
        );
        assert_eq!(status.components[3].logical_bytes, None);
        assert_eq!(
            status.components[3].logical_growth,
            StorageGrowth::Unknown(GrowthUnknownReason::Incomplete)
        );
    }
}
