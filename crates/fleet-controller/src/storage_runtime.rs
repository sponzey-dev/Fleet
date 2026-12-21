//! Bootstrap composition keeps the physical observer owner outside the async
//! server while handlers retain only immutable policy and bounded read handles.

use crate::ControllerError;
use fleet_application::storage_admission::{
    NewWorkStorageCheck, ObservedStorageAdmission, StorageAdmissionError, StorageAdmissionScope,
};
use fleet_application::storage_observation::STORAGE_CAPACITY_DEADLINE;
use fleet_application::storage_observation::StorageProtectionSettings;
use fleet_core::{ArtifactStoreBackend, ArtifactStoreSettings, DatabaseBackend, DatabaseSettings};
use fleet_domain::storage_pressure::CapacityBlockReason;
use fleet_store::storage_monitor::{StorageMonitor, StorageMonitorClient};
use fleet_store::storage_observation::{FilesystemStorageObserver, StoragePaths};
use std::sync::Arc;
use std::time::SystemTime;

pub(crate) enum ControllerStorageAdmission {
    Observed(ObservedStorageAdmission<'static>),
    Unavailable,
}

impl NewWorkStorageCheck for ControllerStorageAdmission {
    fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
        match self {
            Self::Observed(guard) => guard.check_new_work(),
            Self::Unavailable => Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable)),
        }
    }
}

pub(crate) fn rejection_response(error: StorageAdmissionError) -> String {
    let reason = match error.reason() {
        CapacityBlockReason::LowSpace => "low_space",
        CapacityBlockReason::Unavailable => "unavailable",
        CapacityBlockReason::Stale => "stale",
        CapacityBlockReason::InvalidTime => "invalid_time",
    };
    crate::no_store(crate::response(
        503,
        "application/json",
        &format!("{{\"error\":\"storage_pressure\",\"reason\":\"{reason}\"}}\n"),
    ))
}

/// Call only after auth preflight and before acquiring any store lock. Queue
/// admission is bounded by the monitor; the runtime owns the at-most-100ms wait.
pub(crate) async fn prepare_admission(
    context: Option<Arc<ControllerStorageContext>>,
) -> ControllerStorageAdmission {
    let Some(context) = context else {
        return ControllerStorageAdmission::Unavailable;
    };
    let Ok(ticket) = context.client.request_capacity() else {
        return ControllerStorageAdmission::Unavailable;
    };
    match tokio::task::spawn_blocking(move || ticket.wait(STORAGE_CAPACITY_DEADLINE)).await {
        Ok(Ok(observation)) => ControllerStorageAdmission::Observed(ObservedStorageAdmission::new(
            StorageAdmissionScope::Controller,
            observation,
            context.settings,
            &SystemTime::now,
        )),
        _ => ControllerStorageAdmission::Unavailable,
    }
}

#[derive(Clone)]
pub(crate) struct ControllerStorageContext {
    pub(crate) settings: StorageProtectionSettings,
    pub(crate) client: StorageMonitorClient,
}

pub(crate) struct ControllerStorageBootstrap {
    pub(crate) monitor: StorageMonitor,
    pub(crate) context: Arc<ControllerStorageContext>,
}

/// The current PostgreSQL runtime remains unsupported. It receives no fabricated
/// local-space context; existing startup rejection remains authoritative.
pub(crate) fn bootstrap(
    database: &DatabaseSettings,
    artifacts: &ArtifactStoreSettings,
    settings: StorageProtectionSettings,
) -> Result<Option<ControllerStorageBootstrap>, ControllerError> {
    let DatabaseBackend::Sqlite { path } = database.backend() else {
        return Ok(None);
    };
    let ArtifactStoreBackend::Local { root } = artifacts.backend();
    let monitor = StorageMonitor::spawn(FilesystemStorageObserver::new(StoragePaths::controller(
        path.clone(),
        root.clone(),
    )))
    .map_err(|_| {
        ControllerError::Io(std::io::Error::other(
            "controller storage observer bootstrap unavailable",
        ))
    })?;
    let context = Arc::new(ControllerStorageContext {
        settings,
        client: monitor.client(),
    });
    Ok(Some(ControllerStorageBootstrap { monitor, context }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_application::storage_observation::{
        StorageObservationError, StorageProtectionSettings,
    };
    use fleet_store::storage_monitor::StorageMonitorError;
    use std::time::{Duration, Instant};

    #[test]
    fn new_work_probe_scope_excludes_ordinary_approval_cancellation_and_reports() {
        for path in [
            "/api/jobs/command",
            "/api/jobs/runbook",
            "/api/jobs/drift-check",
            "/api/jobs/catalog-runbook",
            "/api/remediations/item/approve",
        ] {
            for suffix in ["", "?fixture=true"] {
                assert!(
                    crate::requires_new_job_storage_probe(&format!(
                        "POST {path}{suffix} HTTP/1.1\r\n\r\n"
                    )),
                    "{path}{suffix}"
                );
                assert!(
                    !crate::requires_new_job_storage_probe(&format!(
                        "GET {path}{suffix} HTTP/1.1\r\n\r\n"
                    )),
                    "{path}{suffix}"
                );
            }
        }
        for path in [
            "/api/approvals/item/approve",
            "/api/approvals/expire",
            "/api/jobs/item/cancel",
            "/api/remediations/item/approval-request",
            "/api/remediations/item/result",
            "/api/remediations/item/running",
            "/api/agents/item/metrics",
            "/api/agents/item/reports",
            "/api/jobs/command-extra",
        ] {
            assert!(
                !crate::requires_new_job_storage_probe(&format!(
                    "POST {path} HTTP/1.1\r\n\r\nPOST /api/jobs/command HTTP/1.1"
                )),
                "{path}"
            );
        }
        assert!(!crate::requires_new_job_storage_probe(""));
    }

    fn snapshot(
        context: &ControllerStorageContext,
    ) -> std::sync::Arc<fleet_application::storage_observation::StorageObservationSnapshot> {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(value) = context.client.latest().unwrap() {
                return value;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("controller storage snapshot missing");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fresh_admission_never_uses_cached_healthy_capacity_for_a_missing_or_stopped_target() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("metadata-only.sqlite");
        let artifacts = root.path().join("objects");
        std::fs::write(&database, b"fixture metadata").unwrap();
        std::fs::create_dir(&artifacts).unwrap();
        let owner = bootstrap(
            &DatabaseSettings::sqlite(database.clone()).unwrap(),
            &ArtifactStoreSettings::local(artifacts).unwrap(),
            StorageProtectionSettings::new(1, 2).unwrap(),
        )
        .unwrap()
        .unwrap();
        let cached = snapshot(&owner.context);
        assert!(
            cached
                .capacity
                .locations
                .iter()
                .all(|location| location.volume.is_ok())
        );
        assert!(
            prepare_admission(Some(owner.context.clone()))
                .await
                .check_new_work()
                .is_ok()
        );
        // This is a new test-owned metadata fixture, never an open SQLite database.
        std::fs::remove_file(&database).unwrap();
        assert_eq!(
            prepare_admission(Some(owner.context.clone()))
                .await
                .check_new_work(),
            Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable))
        );
        std::fs::write(database, b"fixture metadata").unwrap();
        assert!(
            prepare_admission(Some(owner.context.clone()))
                .await
                .check_new_work()
                .is_ok()
        );
        let context = owner.context.clone();
        owner.monitor.shutdown().unwrap();
        assert_eq!(
            prepare_admission(Some(context)).await.check_new_work(),
            Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable))
        );
        assert_eq!(
            prepare_admission(None).await.check_new_work(),
            Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable))
        );
    }

    #[test]
    fn bootstrap_uses_the_resolved_database_and_artifact_paths_and_joins_its_owner() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("explicit.sqlite");
        let artifacts = root.path().join("explicit-objects");
        std::fs::write(&database, b"metadata only").unwrap();
        std::fs::create_dir(&artifacts).unwrap();
        let settings = StorageProtectionSettings::new(1, 2).unwrap();
        let owner = bootstrap(
            &fleet_core::DatabaseSettings::sqlite(database).unwrap(),
            &fleet_core::ArtifactStoreSettings::local(artifacts).unwrap(),
            settings,
        )
        .unwrap()
        .unwrap();
        assert_eq!(owner.context.settings, settings);
        let value = snapshot(&owner.context);
        assert_eq!(value.capacity.locations.len(), 2);
        assert!(
            value
                .capacity
                .locations
                .iter()
                .all(|entry| entry.volume.is_ok())
        );
        assert_eq!(
            value.usage.components[0]
                .measurement
                .as_ref()
                .unwrap()
                .logical_bytes,
            Some(13)
        );
        assert!(value.logical_journal.is_none());
        let client = owner.context.client.clone();
        owner.monitor.shutdown().unwrap();
        assert!(matches!(client.latest(), Err(StorageMonitorError::Stopped)));
    }

    #[cfg(unix)]
    #[test]
    fn missing_or_unsafe_locations_are_reported_without_creating_or_repairing_data() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("missing.sqlite");
        let artifacts = root.path().join("linked-objects");
        std::os::unix::fs::symlink(root.path(), &artifacts).unwrap();
        let owner = bootstrap(
            &fleet_core::DatabaseSettings::sqlite(database.clone()).unwrap(),
            &fleet_core::ArtifactStoreSettings::local(artifacts.clone()).unwrap(),
            Default::default(),
        )
        .unwrap()
        .unwrap();
        let value = snapshot(&owner.context);
        assert_eq!(
            value.capacity.locations[0].volume,
            Err(StorageObservationError::MissingPath)
        );
        assert_eq!(
            value.capacity.locations[1].volume,
            Err(StorageObservationError::UnsafePath)
        );
        owner.monitor.shutdown().unwrap();
        assert!(!database.exists());
        assert!(
            std::fs::symlink_metadata(artifacts)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
