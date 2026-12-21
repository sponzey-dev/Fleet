//! Agent bootstrap composition for the owned physical monitor and existing journal
//! read owner. It never opens a second journal connection or reads configuration.

use crate::{
    AGENT_JOURNAL_FINAL_RESERVE_BYTES, AGENT_JOURNAL_FINAL_RESERVE_REPORTS,
    AGENT_JOURNAL_MAX_BYTES, AGENT_JOURNAL_MAX_REPORTS, CliError,
};
use fleet_agent::journal_worker::{JournalClient, JournalWorkerError};
use fleet_application::storage_admission::{
    NewWorkStorageCheck, ObservedStorageAdmission, StorageAdmissionError, StorageAdmissionScope,
};
use fleet_application::storage_observation::{
    LogicalJournalObservation, STORAGE_CAPACITY_DEADLINE, StorageCapacityObservation,
    StorageCapacityPort, StorageObservationError, StorageProtectionSettings,
    StorageUsageObservation, StorageUsagePort,
};
use fleet_domain::delivery::JournalUsage;
use fleet_domain::storage_pressure::CapacityBlockReason;
use fleet_store::storage_monitor::{StorageMonitor, StorageMonitorClient};
use fleet_store::storage_observation::{FilesystemStorageObserver, StoragePaths};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub(crate) struct AgentStorageRuntime {
    settings: StorageProtectionSettings,
    client: StorageMonitorClient,
    monitor: Option<StorageMonitor>,
}

impl AgentStorageRuntime {
    pub(crate) fn new(
        journal: PathBuf,
        nonce: PathBuf,
        settings: StorageProtectionSettings,
        journal_client: Arc<Mutex<Option<JournalClient>>>,
    ) -> Result<Self, CliError> {
        let source = AgentStorageSource {
            physical: FilesystemStorageObserver::new(StoragePaths::agent(journal, nonce)),
            journal_client,
        };
        Self::from_observer(source, settings)
    }

    /// Composition seam for an immutable observer. Production bootstrap selects
    /// the resolved filesystem/journal source; tests inject bounded observations.
    pub(crate) fn from_observer<S>(
        source: S,
        settings: StorageProtectionSettings,
    ) -> Result<Self, CliError>
    where
        S: StorageCapacityPort + StorageUsagePort + Send + 'static,
    {
        let monitor = StorageMonitor::spawn(source).map_err(|_| {
            CliError::Io(std::io::Error::other(
                "agent storage observer bootstrap unavailable",
            ))
        })?;
        let client = monitor.client();
        Ok(Self {
            settings,
            client,
            monitor: Some(monitor),
        })
    }

    pub(crate) fn settings(&self) -> StorageProtectionSettings {
        self.settings
    }
    pub(crate) fn client(&self) -> StorageMonitorClient {
        self.client.clone()
    }

    /// Called on the execution adapter before acquiring a journal/store lock.
    /// This capacity-only wait includes queueing and never starts a usage scan.
    /// The returned immutable evidence must be rechecked after durable waits.
    pub(crate) fn prepare_admission(&self) -> Arc<dyn NewWorkStorageCheck> {
        let observation = self
            .client
            .request_capacity()
            .ok()
            .and_then(|ticket| ticket.wait(STORAGE_CAPACITY_DEADLINE).ok());
        match observation {
            Some(observation) => Arc::new(ObservedStorageAdmission::new(
                StorageAdmissionScope::Agent,
                observation,
                self.settings,
                &SystemTime::now,
            )),
            None => Arc::new(UnavailableStorage),
        }
    }
}

struct UnavailableStorage;
impl NewWorkStorageCheck for UnavailableStorage {
    fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
        Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable))
    }
}

impl Drop for AgentStorageRuntime {
    fn drop(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            match monitor.shutdown() {
                Ok(()) => tracing::info!("agent_storage_observer_stopped"),
                Err(_) => tracing::error!("agent_storage_observer_shutdown_failed"),
            }
        }
    }
}

struct AgentStorageSource {
    physical: FilesystemStorageObserver,
    journal_client: Arc<Mutex<Option<JournalClient>>>,
}

impl StorageCapacityPort for AgentStorageSource {
    fn observe_capacity(&self) -> StorageCapacityObservation {
        self.physical.observe_capacity()
    }
}

impl StorageUsagePort for AgentStorageSource {
    fn observe_usage(&self) -> StorageUsageObservation {
        self.physical.observe_usage()
    }

    fn observe_journal_usage(&self) -> Option<LogicalJournalObservation> {
        let observed_at = SystemTime::now();
        let client = self
            .journal_client
            .lock()
            .ok()
            .and_then(|client| client.clone());
        let usage = client
            .ok_or(StorageObservationError::Unavailable)
            .and_then(|client| {
                // Completed replay replies retain their queue permits until the
                // session consumes them. They do not mean repository I/O is busy.
                // The existing bounded submit remains authoritative for permits;
                // skip only known unfinished work, without holding its gate here.
                let observation = client.observation().map_err(journal_error)?;
                if observation.submitted != observation.completed {
                    return Err(StorageObservationError::Unavailable);
                }
                client
                    .logical_usage()
                    .map_err(journal_error)?
                    .wait(STORAGE_CAPACITY_DEADLINE)
                    .map_err(journal_error)
            });
        Some(LogicalJournalObservation {
            observed_at,
            usage,
            limit: JournalUsage {
                reports: AGENT_JOURNAL_MAX_REPORTS,
                bytes: AGENT_JOURNAL_MAX_BYTES,
            },
            final_reserve: JournalUsage {
                reports: AGENT_JOURNAL_FINAL_RESERVE_REPORTS,
                bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES,
            },
        })
    }
}

fn journal_error(error: JournalWorkerError) -> StorageObservationError {
    match error {
        JournalWorkerError::TimedOut => StorageObservationError::TimedOut,
        _ => StorageObservationError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_agent::journal_worker::{JournalWorker, JournalWorkerLimits};
    use fleet_application::delivery::JournalReport;
    use fleet_application::storage_observation::{StorageComponent, StorageObservationSnapshot};
    use fleet_domain::delivery::{JournalCapacity, ReportClass, ReportKey};
    use fleet_store::agent_journal::SqliteAgentJournal;
    use fleet_store::storage_monitor::StorageMonitorError;
    use std::time::{Duration, Instant};

    fn snapshot(client: &StorageMonitorClient, after: u64) -> Arc<StorageObservationSnapshot> {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(value) = client.latest().unwrap()
                && value.sequence > after
            {
                return value;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("agent storage snapshot missing");
    }

    fn journal(path: &std::path::Path) -> JournalWorker {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The caller just created this disposable fixture directory.
            std::fs::set_permissions(
                path.parent().unwrap(),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        let repository = SqliteAgentJournal::open(path, "controller", "agent").unwrap();
        let capacity = JournalCapacity::new(
            JournalUsage {
                reports: AGENT_JOURNAL_MAX_REPORTS,
                bytes: AGENT_JOURNAL_MAX_BYTES,
            },
            JournalUsage {
                reports: AGENT_JOURNAL_FINAL_RESERVE_REPORTS,
                bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES,
            },
        )
        .unwrap();
        JournalWorker::spawn(
            repository,
            capacity,
            JournalWorkerLimits::new(
                16,
                AGENT_JOURNAL_MAX_BYTES,
                crate::AGENT_JOURNAL_WORKER_REQUEST_BYTES,
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn unbound_journal_is_unavailable_and_owner_drop_revokes_cloned_clients() {
        let root = tempfile::tempdir().unwrap();
        let settings = StorageProtectionSettings::new(1, 2).unwrap();
        let runtime = AgentStorageRuntime::new(
            root.path().join("journal"),
            root.path().join("nonce"),
            settings,
            Arc::new(Mutex::new(None)),
        )
        .unwrap();
        let client = runtime.client();
        let value = snapshot(&client, 0);
        assert_eq!(runtime.settings(), settings);
        assert!(
            value
                .capacity
                .locations
                .iter()
                .all(|location| location.volume.is_ok())
        );
        assert_eq!(
            value.logical_journal.as_ref().unwrap().usage,
            Err(StorageObservationError::Unavailable)
        );
        drop(runtime);
        assert!(matches!(client.latest(), Err(StorageMonitorError::Stopped)));
        assert!(!root.path().join("journal").exists() && !root.path().join("nonce").exists());
    }

    #[test]
    fn physical_file_usage_and_logical_report_accounting_share_no_second_connection() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal.sqlite3");
        let worker = journal(&path);
        let journal_client = worker.client();
        let runtime = AgentStorageRuntime::new(
            path.clone(),
            root.path().join("nonce"),
            Default::default(),
            Arc::new(Mutex::new(Some(journal_client.clone()))),
        )
        .unwrap();
        let client = runtime.client();
        let first = snapshot(&client, 0);
        assert_eq!(
            first.logical_journal.as_ref().unwrap().usage,
            Ok(JournalUsage {
                reports: 0,
                bytes: 0
            })
        );
        let physical = first
            .usage
            .components
            .iter()
            .find(|c| c.component == StorageComponent::AgentJournal)
            .unwrap()
            .measurement
            .as_ref()
            .unwrap();
        assert!(physical.logical_bytes.unwrap() > 0);
        let output = JournalReport::new(
            ReportKey::new("controller", "agent", "job", "task", "output").unwrap(),
            ReportClass::Output,
            b"fixture body".to_vec(),
        )
        .unwrap();
        journal_client
            .append(&output)
            .unwrap()
            .wait(Duration::from_secs(1))
            .unwrap();
        client.refresh().unwrap();
        let second = snapshot(&client, first.sequence);
        assert_eq!(
            second.logical_journal.as_ref().unwrap().usage,
            Ok(JournalUsage {
                reports: 1,
                bytes: output.accounted_bytes()
            })
        );
        drop(runtime);
        assert_eq!(
            journal_client
                .pending(16, 2_048)
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
                .len(),
            1
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn completed_unconsumed_replay_scan_does_not_starve_logical_usage() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal.sqlite3");
        let worker = journal(&path);
        let journal_client = worker.client();
        let retained = journal_client.pending(16, 2_048).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while journal_client.observation().unwrap().completed != 1 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(
            journal_client.observation().unwrap().outstanding_requests,
            1
        );
        let runtime = AgentStorageRuntime::new(
            path,
            root.path().join("nonce"),
            Default::default(),
            Arc::new(Mutex::new(Some(journal_client.clone()))),
        )
        .unwrap();
        let value = snapshot(&runtime.client(), 0);
        assert_eq!(
            value.logical_journal.as_ref().unwrap().usage,
            Ok(JournalUsage {
                reports: 0,
                bytes: 0
            })
        );
        drop(retained);
        drop(runtime);
        worker.shutdown().unwrap();
    }

    #[test]
    fn unfinished_journal_work_is_not_given_an_extra_observation_request() {
        use fleet_domain::delivery::{
            ExecutionPhase, ExecutionRecord, ExecutionSnapshot, ReportDigest,
        };
        use std::sync::mpsc;
        struct HeldCheck {
            entered: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl NewWorkStorageCheck for HeldCheck {
            fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
                self.entered.send(()).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                Err(StorageAdmissionError::new(CapacityBlockReason::Unavailable))
            }
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("journal.sqlite3");
        let worker = journal(&path);
        let client = worker.client();
        let record = ExecutionRecord::restore(ExecutionSnapshot {
            final_report_key: ReportKey::new("controller", "agent", "job", "held", "final")
                .unwrap(),
            nonce_digest: ReportDigest([1; 32]),
            envelope_digest: ReportDigest([2; 32]),
            phase: ExecutionPhase::Admitted,
            admitted_at_ms: 100,
            final_max_bytes: 1000,
            stdout_chunks: 0,
            stderr_chunks: 0,
        })
        .unwrap();
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let retained = client
            .admit_new(
                &record,
                JournalUsage {
                    reports: 0,
                    bytes: 0,
                },
                Arc::new(HeldCheck {
                    entered,
                    release: Mutex::new(release_rx),
                }),
            )
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let submitted = client.observation().unwrap().submitted;
        let runtime = AgentStorageRuntime::new(
            path,
            root.path().join("nonce"),
            Default::default(),
            Arc::new(Mutex::new(Some(client.clone()))),
        )
        .unwrap();
        let value = snapshot(&runtime.client(), 0);
        release.send(()).unwrap();
        assert_eq!(
            value.logical_journal.as_ref().unwrap().usage,
            Err(StorageObservationError::Unavailable)
        );
        assert_eq!(client.observation().unwrap().submitted, submitted);
        assert!(retained.wait(Duration::from_secs(2)).is_err());
        drop(runtime);
        worker.shutdown().unwrap();
    }
}
