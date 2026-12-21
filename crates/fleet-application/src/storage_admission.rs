//! New-work commit checks retain a local capacity observation and recheck its age.
//! Observation I/O happens before store locks; this boundary grants no task authority.

use crate::storage_observation::{
    STORAGE_CAPACITY_DEADLINE, StorageCapacityObservation, StorageLocation,
    StorageProtectionSettings,
};
use fleet_domain::storage_pressure::{CapacityBlockReason, StorageDecision};
use std::fmt::{Display, Formatter};
use std::time::SystemTime;

/// Physical targets required at a local first-work boundary; root facts and
/// logical report quotas cannot satisfy either scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageAdmissionScope {
    Controller,
    Agent,
}

/// Redacted rejection for new work. It does not describe whether an existing
/// report was stored, a host effect happened, or a task was authorized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageAdmissionError {
    reason: CapacityBlockReason,
}

impl StorageAdmissionError {
    pub fn new(reason: CapacityBlockReason) -> Self {
        Self { reason }
    }
    pub fn reason(self) -> CapacityBlockReason {
        self.reason
    }
}
impl Display for StorageAdmissionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self.reason {
            CapacityBlockReason::LowSpace => "storage capacity is below the new-work threshold",
            CapacityBlockReason::Unavailable => "storage capacity is unavailable for new work",
            CapacityBlockReason::Stale => "storage capacity observation is too old for new work",
            CapacityBlockReason::InvalidTime => "storage capacity observation time is invalid",
        })
    }
}
impl std::error::Error for StorageAdmissionError {}

/// A new Job either fails its retained-capacity check or its persistence request.
/// Repository diagnostics stay in the adapter and are never rendered by this wrapper.
pub enum NewJobCommitError<E> {
    Storage(StorageAdmissionError),
    Repository(E),
}
impl<E> std::fmt::Debug for NewJobCommitError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(error) => formatter.debug_tuple("Storage").field(error).finish(),
            Self::Repository(_) => formatter.write_str("Repository([REDACTED])"),
        }
    }
}
impl<E> Display for NewJobCommitError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(error) => Display::fmt(error, formatter),
            Self::Repository(_) => formatter.write_str("new Job persistence unavailable"),
        }
    }
}
impl<E> std::error::Error for NewJobCommitError<E> {}

/// Rechecks an already collected local observation at a canonical write/start
/// boundary. Implementations must perform no filesystem/network/database I/O or
/// acquire a runtime/store lock. Existing reports, receipts and cancellation do
/// not use this new-work-only port.
pub trait NewWorkStorageCheck: Send + Sync {
    fn check_new_work(&self) -> Result<(), StorageAdmissionError>;
}

/// Immutable local sample with a caller-owned precise clock. Invoke again after
/// waiting/signing/transaction acquisition; a prior Ok is never a lasting permit.
pub struct ObservedStorageAdmission<'a> {
    scope: StorageAdmissionScope,
    observation: StorageCapacityObservation,
    settings: StorageProtectionSettings,
    now: &'a (dyn Fn() -> SystemTime + Sync),
}

impl<'a> ObservedStorageAdmission<'a> {
    pub fn new(
        scope: StorageAdmissionScope,
        observation: StorageCapacityObservation,
        settings: StorageProtectionSettings,
        now: &'a (dyn Fn() -> SystemTime + Sync),
    ) -> Self {
        Self {
            scope,
            observation,
            settings,
            now,
        }
    }
}

impl NewWorkStorageCheck for ObservedStorageAdmission<'_> {
    fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
        let required = match self.scope {
            StorageAdmissionScope::Controller => [
                StorageLocation::ControllerDatabase,
                StorageLocation::ControllerArtifacts,
            ],
            StorageAdmissionScope::Agent => {
                [StorageLocation::AgentJournal, StorageLocation::AgentNonce]
            }
        };
        let observation = &self.observation;
        if observation.elapsed > STORAGE_CAPACITY_DEADLINE
            || observation.locations.len() != required.len()
            || observation.volumes.len() > required.len()
            || required.iter().any(|required| {
                observation
                    .locations
                    .iter()
                    .filter(|entry| entry.location == *required)
                    .count()
                    != 1
            })
            || observation
                .volumes
                .iter()
                .enumerate()
                .any(|(index, volume)| {
                    volume.capacity.observed_at() != observation.observed_at
                        || observation.volumes[..index]
                            .iter()
                            .any(|prior| prior.volume_id == volume.volume_id)
                        || !observation
                            .locations
                            .iter()
                            .any(|entry| entry.volume == Ok(volume.volume_id))
                })
        {
            return Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable));
        }
        match self
            .observation
            .assess(self.settings.admission_policy(), (self.now)())
        {
            StorageDecision::Normal | StorageDecision::Warning => Ok(()),
            StorageDecision::Blocked(reason) => Err(StorageAdmissionError::new(reason)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_observation::{StorageLocationCapacity, StorageVolumeCapacity};
    use fleet_domain::storage_pressure::CapacitySample;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::{Duration, SystemTime};

    fn time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(10_000)
    }

    fn observation(scope: StorageAdmissionScope, available: u64) -> StorageCapacityObservation {
        let locations = match scope {
            StorageAdmissionScope::Controller => [
                StorageLocation::ControllerDatabase,
                StorageLocation::ControllerArtifacts,
            ],
            StorageAdmissionScope::Agent => {
                [StorageLocation::AgentJournal, StorageLocation::AgentNonce]
            }
        };
        StorageCapacityObservation {
            observed_at: time(),
            elapsed: Duration::from_millis(1),
            locations: locations
                .into_iter()
                .map(|location| StorageLocationCapacity {
                    location,
                    volume: Ok(1),
                })
                .collect(),
            volumes: vec![StorageVolumeCapacity {
                volume_id: 1,
                capacity: CapacitySample::new(u64::MAX, available, time()).unwrap(),
            }],
        }
    }

    fn settings() -> StorageProtectionSettings {
        StorageProtectionSettings::new(10, 20).unwrap()
    }

    #[test]
    fn new_job_commit_error_redacts_repository_diagnostics_and_keeps_storage_reason() {
        let error = NewJobCommitError::Repository("private repository payload and path");
        assert_eq!(format!("{error:?}"), "Repository([REDACTED])");
        assert_eq!(error.to_string(), "new Job persistence unavailable");
        let storage = StorageAdmissionError::new(CapacityBlockReason::LowSpace);
        let error = NewJobCommitError::<()>::Storage(storage);
        assert_eq!(error.to_string(), storage.to_string());
        assert!(
            matches!(error, NewJobCommitError::Storage(value) if value.reason()==CapacityBlockReason::LowSpace)
        );
    }

    #[test]
    fn commit_rechecks_the_same_observation_at_precise_current_time() {
        let now = AtomicI64::new(0);
        let clock = || {
            let delta = now.load(Ordering::Relaxed);
            if delta >= 0 {
                time() + Duration::from_nanos(delta as u64)
            } else {
                time() - Duration::from_nanos(delta.unsigned_abs())
            }
        };
        let guard = ObservedStorageAdmission::new(
            StorageAdmissionScope::Controller,
            observation(StorageAdmissionScope::Controller, 30),
            settings(),
            &clock,
        );
        assert_eq!(guard.check_new_work(), Ok(()));
        now.store(1_000_000_000, Ordering::Relaxed);
        assert_eq!(guard.check_new_work(), Ok(()));
        now.store(1_000_000_001, Ordering::Relaxed);
        assert_eq!(
            guard.check_new_work(),
            Err(StorageAdmissionError::new(CapacityBlockReason::Stale))
        );
        now.store(-1, Ordering::Relaxed);
        assert_eq!(
            guard.check_new_work(),
            Err(StorageAdmissionError::new(CapacityBlockReason::InvalidTime))
        );
    }

    #[test]
    fn warning_allows_new_work_and_low_space_rejects_without_summing_volumes() {
        for (available, allowed) in [
            (9, false),
            (10, false),
            (11, true),
            (20, true),
            (21, true),
            (u64::MAX, true),
        ] {
            let guard = ObservedStorageAdmission::new(
                StorageAdmissionScope::Agent,
                observation(StorageAdmissionScope::Agent, available),
                settings(),
                &time,
            );
            assert_eq!(guard.check_new_work().is_ok(), allowed);
        }
        let mut sample = observation(StorageAdmissionScope::Controller, 10);
        sample.volumes.push(StorageVolumeCapacity {
            volume_id: 2,
            capacity: CapacitySample::new(u64::MAX, u64::MAX, time()).unwrap(),
        });
        sample.locations[1].volume = Ok(2);
        let guard = ObservedStorageAdmission::new(
            StorageAdmissionScope::Controller,
            sample,
            settings(),
            &time,
        );
        assert_eq!(
            guard.check_new_work(),
            Err(StorageAdmissionError::new(CapacityBlockReason::LowSpace))
        );
    }

    #[test]
    fn required_scope_is_not_replaced_by_another_role_empty_or_duplicate_location() {
        let correct = observation(StorageAdmissionScope::Controller, 30);
        let mut empty = correct.clone();
        empty.locations.clear();
        let mut missing = correct.clone();
        missing.locations.pop();
        let mut duplicate = correct.clone();
        duplicate.locations[1] = duplicate.locations[0];
        let mut unrelated = correct.clone();
        unrelated.locations[1].location = StorageLocation::AgentNonce;
        for sample in [
            empty,
            missing,
            duplicate,
            unrelated,
            observation(StorageAdmissionScope::Agent, 30),
        ] {
            let guard = ObservedStorageAdmission::new(
                StorageAdmissionScope::Controller,
                sample,
                settings(),
                &time,
            );
            assert_eq!(
                guard.check_new_work(),
                Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable))
            );
        }
    }

    #[test]
    fn unknown_volume_duplicate_volume_and_expired_probe_fail_closed() {
        let original = observation(StorageAdmissionScope::Agent, 30);
        let mut unknown = original.clone();
        unknown.locations[1].volume =
            Err(crate::storage_observation::StorageObservationError::PermissionDenied);
        let mut missing = original.clone();
        missing.locations[1].volume = Ok(99);
        let mut duplicate = original.clone();
        duplicate.volumes.push(duplicate.volumes[0]);
        let mut late = original.clone();
        late.elapsed = STORAGE_CAPACITY_DEADLINE + Duration::from_nanos(1);
        let mut mismatched_time = original.clone();
        mismatched_time.observed_at -= Duration::from_secs(1);
        for sample in [unknown, missing, duplicate, late, mismatched_time] {
            let guard = ObservedStorageAdmission::new(
                StorageAdmissionScope::Agent,
                sample,
                settings(),
                &time,
            );
            assert_eq!(
                guard.check_new_work(),
                Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable))
            );
        }
        let mut exact = original;
        exact.elapsed = STORAGE_CAPACITY_DEADLINE;
        assert_eq!(
            ObservedStorageAdmission::new(StorageAdmissionScope::Agent, exact, settings(), &time)
                .check_new_work(),
            Ok(())
        );
    }
}
