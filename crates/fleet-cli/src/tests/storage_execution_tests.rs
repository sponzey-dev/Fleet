//! Actual persistent execution adapters with owned journal/host-effect fixtures.

use super::*;
#[cfg(unix)]
use fleet_agent::journal_worker::{JournalWorker, JournalWorkerLimits};
#[cfg(unix)]
use fleet_application::delivery::{
    AgentExecutionRepository, AgentReportRepository, AppendReportOutcome, ExecutionAdmission,
    JournalError, JournalReport, PendingReport,
};
#[cfg(unix)]
use fleet_application::storage_admission::NewWorkStorageCheck;
use fleet_application::storage_observation::StorageProtectionSettings;
use fleet_application::storage_observation::{
    StorageCapacityObservation, StorageCapacityPort, StorageLocation, StorageLocationCapacity,
    StorageObservationError, StorageUsageObservation, StorageUsagePort, StorageVolumeCapacity,
};
#[cfg(unix)]
use fleet_domain::delivery::{ExecutionRecord, ReportDigest, ReportKey};
#[cfg(unix)]
use fleet_domain::delivery::{JournalCapacity, JournalUsage};
use fleet_domain::storage_pressure::CapacitySample;
#[cfg(unix)]
use fleet_store::agent_journal::SqliteAgentJournal;
use std::sync::atomic::{AtomicU64, AtomicUsize};

#[cfg(unix)]
#[derive(Default)]
enum WriteBehavior {
    #[default]
    Normal,
    DelayStart,
    DelayAck,
    DelayStarted,
    FailRejection(Arc<AtomicUsize>),
    FailLookup,
}

#[cfg(unix)]
struct ControlledJournal {
    inner: SqliteAgentJournal,
    behavior: WriteBehavior,
}

#[cfg(unix)]
impl AgentExecutionRepository for ControlledJournal {
    fn find_execution(&self, key: &ReportKey) -> Result<Option<ExecutionRecord>, JournalError> {
        if matches!(self.behavior, WriteBehavior::FailLookup) {
            return Err(JournalError::Unavailable);
        }
        self.inner.find_execution(key)
    }
    fn admit_new_execution(
        &mut self,
        record: &ExecutionRecord,
        capacity: JournalCapacity,
        floor: JournalUsage,
        storage: &dyn NewWorkStorageCheck,
    ) -> Result<ExecutionAdmission, JournalError> {
        self.inner
            .admit_new_execution(record, capacity, floor, storage)
    }
    fn start_new_execution(
        &mut self,
        key: &ReportKey,
        storage: &dyn NewWorkStorageCheck,
    ) -> Result<(), JournalError> {
        if matches!(self.behavior, WriteBehavior::DelayStart) {
            thread::sleep(Duration::from_millis(1100));
        }
        self.inner.start_new_execution(key, storage)
    }
    fn admit_execution(
        &mut self,
        record: &ExecutionRecord,
        capacity: JournalCapacity,
    ) -> Result<ExecutionAdmission, JournalError> {
        self.inner.admit_execution(record, capacity)
    }
    fn admit_execution_with_report_floor(
        &mut self,
        record: &ExecutionRecord,
        capacity: JournalCapacity,
        floor: JournalUsage,
    ) -> Result<ExecutionAdmission, JournalError> {
        self.inner
            .admit_execution_with_report_floor(record, capacity, floor)
    }
    fn start_execution(&mut self, key: &ReportKey) -> Result<(), JournalError> {
        self.inner.start_execution(key)
    }
    fn interrupted_execution(&self) -> Result<Option<ExecutionRecord>, JournalError> {
        self.inner.interrupted_execution()
    }
}

#[cfg(unix)]
impl AgentReportRepository for ControlledJournal {
    fn logical_usage(&self) -> Result<JournalUsage, JournalError> {
        self.inner.logical_usage()
    }
    fn append(
        &mut self,
        report: &JournalReport,
        capacity: JournalCapacity,
    ) -> Result<AppendReportOutcome, JournalError> {
        if (report.key.parts()[4] == "task-ack" && matches!(self.behavior, WriteBehavior::DelayAck))
            || (report.key.parts()[4] == "task-started"
                && matches!(self.behavior, WriteBehavior::DelayStarted))
        {
            thread::sleep(Duration::from_millis(1100));
        }
        if report.key.parts()[4] == "task-rejected"
            && let WriteBehavior::FailRejection(calls) = &self.behavior
        {
            calls.fetch_add(1, Ordering::SeqCst);
            return Err(JournalError::Unavailable);
        }
        self.inner.append(report, capacity)
    }
    fn pending(&self, count: u32, bytes: u64) -> Result<Vec<PendingReport>, JournalError> {
        self.inner.pending(count, bytes)
    }
    fn acknowledge(&mut self, key: &ReportKey, digest: ReportDigest) -> Result<bool, JournalError> {
        self.inner.acknowledge(key, digest)
    }
}

pub(super) struct CapacityState {
    pub(super) available: AtomicU64,
    pub(super) unavailable: AtomicBool,
    age_ns: AtomicU64,
    calls: AtomicUsize,
}
struct CapacitySource(Arc<CapacityState>);
impl StorageCapacityPort for CapacitySource {
    fn observe_capacity(&self) -> StorageCapacityObservation {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let now = SystemTime::now() - Duration::from_nanos(self.0.age_ns.load(Ordering::SeqCst));
        let unavailable = self.0.unavailable.load(Ordering::SeqCst);
        StorageCapacityObservation {
            observed_at: now,
            elapsed: Duration::ZERO,
            volumes: if unavailable {
                vec![]
            } else {
                vec![StorageVolumeCapacity {
                    volume_id: 1,
                    capacity: CapacitySample::new(
                        2_000_000,
                        self.0.available.load(Ordering::SeqCst),
                        now,
                    )
                    .unwrap(),
                }]
            },
            locations: [StorageLocation::AgentJournal, StorageLocation::AgentNonce]
                .into_iter()
                .map(|location| StorageLocationCapacity {
                    location,
                    volume: if unavailable {
                        Err(StorageObservationError::Unavailable)
                    } else {
                        Ok(1)
                    },
                })
                .collect(),
        }
    }
}
impl StorageUsagePort for CapacitySource {
    fn observe_usage(&self) -> StorageUsageObservation {
        StorageUsageObservation {
            observed_at: SystemTime::now(),
            elapsed: Duration::ZERO,
            components: vec![],
        }
    }
}

pub(super) fn storage_fixture(
    available: u64,
) -> (Arc<agent_storage::AgentStorageRuntime>, Arc<CapacityState>) {
    let source = Arc::new(CapacityState {
        available: AtomicU64::new(available),
        unavailable: AtomicBool::new(false),
        age_ns: AtomicU64::new(0),
        calls: AtomicUsize::new(0),
    });
    let runtime = agent_storage::AgentStorageRuntime::from_observer(
        CapacitySource(source.clone()),
        StorageProtectionSettings::new(10, 20).unwrap(),
    )
    .unwrap();
    (Arc::new(runtime), source)
}

#[cfg(unix)]
fn with_execution_fixture<T>(
    storage: Option<Arc<agent_storage::AgentStorageRuntime>>,
    behavior: WriteBehavior,
    run: impl FnOnce(&AgentTaskExecutionSession<'_>, &fleet_domain::TaskEnvelope, &Path) -> T,
) -> T {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let namespace = "d".repeat(64);
    let mut config = test_agent_config();
    config.delivery_journal_path = root.path().join("journal.sqlite3");
    config.replay_store_path = root.path().join("nonces");
    let worker = JournalWorker::spawn(
        ControlledJournal {
            inner: SqliteAgentJournal::open(
                &config.delivery_journal_path,
                &namespace,
                &config.agent_id,
            )
            .unwrap(),
            behavior,
        },
        JournalCapacity::new(
            JournalUsage {
                reports: AGENT_JOURNAL_MAX_REPORTS,
                bytes: AGENT_JOURNAL_MAX_BYTES,
            },
            JournalUsage {
                reports: AGENT_JOURNAL_FINAL_RESERVE_REPORTS,
                bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES,
            },
        )
        .unwrap(),
        JournalWorkerLimits::new(
            AGENT_JOURNAL_WORKER_REQUESTS,
            AGENT_JOURNAL_MAX_BYTES,
            AGENT_JOURNAL_WORKER_REQUEST_BYTES,
        )
        .unwrap(),
    )
    .unwrap();
    let client = worker.client();
    let binding = Arc::new(Mutex::new(Some(client.clone())));
    let storage = storage.unwrap_or_else(|| {
        Arc::new(
            agent_storage::AgentStorageRuntime::new(
                config.delivery_journal_path.clone(),
                config.replay_store_path.clone(),
                StorageProtectionSettings::new(u64::MAX - 1, u64::MAX).unwrap(),
                binding,
            )
            .unwrap(),
        )
    });
    let state = AgentTaskSessionState {
        storage,
        journal_client: Arc::new(Mutex::new(Some(client.clone()))),
        delivery_identity: Arc::new(Mutex::new(Some(ControllerDeliveryIdentity {
            namespace: namespace.clone(),
            store_epoch: "e".repeat(64),
        }))),
        ..test_task_session_state()
    };
    let session = AgentTaskExecutionSession {
        config: &config,
        controller_public_key: "already-verified-fixture",
        task_state: &state,
        journal_client: &client,
        controller_namespace: &namespace,
    };
    let mut envelope = test_task_envelope(&config.agent_id);
    envelope.expires_at =
        fleet_domain::TaskExpiry::new(SystemTime::now() + Duration::from_secs(60));
    let result = run(&session, &envelope, root.path());
    drop(state);
    worker.shutdown().unwrap();
    result
}

#[cfg(unix)]
fn reports(
    session: &AgentTaskExecutionSession<'_>,
) -> Vec<fleet_application::delivery::PendingReport> {
    session
        .journal_client
        .pending(16, AGENT_JOURNAL_WORKER_REQUEST_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap()
}

#[cfg(unix)]
fn run_counter(
    session: &AgentTaskExecutionSession<'_>,
    envelope: &fleet_domain::TaskEnvelope,
    marker: &Path,
) -> Result<(), CliError> {
    run_signed_command_task_queue(
        session,
        envelope,
        fleet_protocol::CommandTaskWire {
            program: "sh".into(),
            args: vec![
                "-c".into(),
                "printf x >> \"$1\"".into(),
                "fleet-storage-fixture".into(),
                marker.to_str().unwrap().into(),
            ],
            timeout_ms: 1000,
            max_output_bytes: 4096,
        },
    )
}

#[test]
#[cfg(unix)]
fn command_storage_pressure_blocks_actual_host_marker_before_first_execution() {
    with_execution_fixture(None, WriteBehavior::Normal, |session, envelope, root| {
        let marker = root.join("must-not-exist");
        run_counter(session, envelope, &marker).unwrap();
        assert!(
            !marker.exists(),
            "low storage must block the actual first host effect"
        );
        let reports = reports(session);
        assert_eq!(reports.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(reports[0].report.body()).unwrap();
        assert_eq!(body["event"], "task_rejected");
        assert_eq!(body["reason_code"], "local_policy");
        assert!(
            body["reason"]
                .as_str()
                .unwrap()
                .contains("storage capacity")
        );
        assert!(
            session
                .journal_client
                .interrupted()
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap()
                .is_none()
        );
    });
}

#[test]
#[cfg(unix)]
fn command_storage_modes_keep_first_host_and_exact_existing_result_boundaries() {
    for mode in [
        "normal",
        "warning",
        "low",
        "unavailable",
        "stale",
        "expired",
    ] {
        let (storage, source) = storage_fixture(match mode {
            "warning" => 20,
            "low" => 10,
            _ => 1000,
        });
        source
            .unavailable
            .store(mode == "unavailable", Ordering::SeqCst);
        source.age_ns.store(
            if mode == "stale" { 2_000_000_000 } else { 0 },
            Ordering::SeqCst,
        );
        with_execution_fixture(
            Some(storage),
            WriteBehavior::Normal,
            |session, original, root| {
                let mut envelope = original.clone();
                if mode == "expired" {
                    envelope.expires_at = fleet_domain::TaskExpiry::new(UNIX_EPOCH);
                }
                let marker = root.join("counter");
                run_counter(session, &envelope, &marker).unwrap();
                let before = reports(session);
                if matches!(mode, "normal" | "warning") {
                    assert_eq!(fs::read(&marker).unwrap(), b"x", "{mode}");
                    assert!(before.iter().any(
                        |r| r.report.class == fleet_domain::delivery::ReportClass::FinalResult
                    ));
                    source.available.store(0, Ordering::SeqCst);
                    run_counter(session, &envelope, &marker).unwrap();
                    assert_eq!(fs::read(&marker).unwrap(), b"x");
                    assert_eq!(
                        reports(session),
                        before,
                        "duplicate must preserve exact IDs/digests/bytes even under pressure"
                    );
                } else {
                    assert!(!marker.exists(), "{mode}");
                    if mode == "expired" {
                        let final_report = before
                            .iter()
                            .find(|r| {
                                r.report.class == fleet_domain::delivery::ReportClass::FinalResult
                            })
                            .unwrap();
                        let body: serde_json::Value =
                            serde_json::from_slice(final_report.report.body()).unwrap();
                        assert_eq!(body["status"], "failed");
                        assert_eq!(body["reason"], "task_expired_before_execution");
                    } else {
                        assert_eq!(before.len(), 1);
                        let body: serde_json::Value =
                            serde_json::from_slice(before[0].report.body()).unwrap();
                        assert_eq!(body["event"], "task_rejected");
                        assert_eq!(body["reason_code"], "local_policy");
                    }
                }
            },
        );
    }
}

#[test]
#[cfg(unix)]
fn command_storage_guard_rechecks_after_start_and_report_waits_without_host_effect() {
    for behavior in [WriteBehavior::DelayStart, WriteBehavior::DelayAck] {
        let (storage, _) = storage_fixture(1000);
        with_execution_fixture(Some(storage), behavior, |session, envelope, root| {
            let marker = root.join("late-must-not-exist");
            run_counter(session, envelope, &marker).unwrap();
            assert!(!marker.exists());
            let saved = reports(session);
            let result = saved
                .iter()
                .find(|r| r.report.class == fleet_domain::delivery::ReportClass::FinalResult)
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(result.report.body()).unwrap();
            assert_eq!(body["status"], "failed");
            assert_eq!(
                body["reason"],
                "storage capacity observation is too old for new work"
            );
            assert!(
                session
                    .journal_client
                    .interrupted()
                    .unwrap()
                    .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                    .unwrap()
                    .is_none()
            );
        });
    }
}

#[test]
#[cfg(unix)]
fn command_storage_refusal_report_write_failure_returns_error_without_fake_success() {
    let (storage, _) = storage_fixture(10);
    let calls = Arc::new(AtomicUsize::new(0));
    with_execution_fixture(
        Some(storage),
        WriteBehavior::FailRejection(calls.clone()),
        |session, envelope, root| {
            let marker = root.join("must-not-exist");
            let error = run_counter(session, envelope, &marker).unwrap_err();
            assert!(error.to_string().contains("journal storage unavailable"));
            assert!(!marker.exists());
            assert!(reports(session).is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        },
    );
}

#[test]
#[cfg(unix)]
fn command_started_before_pressure_keeps_running_and_commits_result() {
    for unavailable in [false, true] {
        for cancel in [false, true] {
            let (storage, source) = storage_fixture(1000);
            with_execution_fixture(
                Some(storage),
                WriteBehavior::Normal,
                |session, envelope, root| {
                    let marker = root.join("running-marker");
                    let release = root.join("continue-running");
                    session
                        .task_state
                        .runtime
                        .start_task(envelope.task_id.as_str())
                        .unwrap();
                    thread::scope(|scope| {
                        let marker_for_observer = marker.clone();
                        let runtime = session.task_state.storage.clone();
                        let release = &release;
                        let observer = scope.spawn(move || {
                            let deadline = Instant::now() + Duration::from_secs(2);
                            // Shell redirection creates the file before printf writes its bytes.
                            loop {
                                match fs::read(&marker_for_observer) {
                                    Ok(bytes) if bytes == b"start" => break,
                                    Ok(bytes) => assert!(b"start".starts_with(&bytes)),
                                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(error) => panic!("reading start marker: {error}"),
                                }
                                assert!(Instant::now() < deadline, "start marker not written");
                                thread::sleep(Duration::from_millis(2));
                            }
                            source.available.store(0, Ordering::SeqCst);
                            source.unavailable.store(unavailable, Ordering::SeqCst);
                            assert!(runtime.prepare_admission().check_new_work().is_err());
                            if cancel {
                                assert!(
                                    session
                                        .task_state
                                        .runtime
                                        .request_cancel(envelope.task_id.as_str())
                                        .unwrap()
                                );
                            } else {
                                fs::write(release, b"continue").unwrap();
                            }
                        });
                        run_signed_command_task_queue(session, envelope, fleet_protocol::CommandTaskWire {
                        program: "sh".into(),
                        args: vec!["-c".into(), "printf start > \"$1\"; while [ ! -e \"$2\" ]; do sleep 0.01; done; printf done >> \"$1\"; printf pressure-output".into(), "fleet-storage-fixture".into(), marker.to_str().unwrap().into(), release.to_str().unwrap().into()],
                        timeout_ms: 3000, max_output_bytes: 4096,
                    }).unwrap();
                        observer.join().unwrap();
                    });
                    session
                        .task_state
                        .runtime
                        .finish_task(envelope.task_id.as_str());
                    assert_eq!(
                        fs::read(marker).unwrap(),
                        if cancel {
                            b"start".as_slice()
                        } else {
                            b"startdone".as_slice()
                        }
                    );
                    let saved = reports(session);
                    let mut finals = saved.iter().filter(|r| {
                        r.report.class == fleet_domain::delivery::ReportClass::FinalResult
                    });
                    let result = finals.next().expect("missing final report");
                    assert!(finals.next().is_none(), "duplicate final report");
                    let body: serde_json::Value =
                        serde_json::from_slice(result.report.body()).unwrap();
                    assert_eq!(
                        body["status"],
                        if cancel { "canceled" } else { "succeeded" }
                    );
                    if !cancel {
                        let output = saved
                            .iter()
                            .find(|r| r.report.class == fleet_domain::delivery::ReportClass::Output)
                            .unwrap();
                        let output: serde_json::Value =
                            serde_json::from_slice(output.report.body()).unwrap();
                        assert_eq!(output["data"], "pressure-output");
                    }
                },
            );
        }
    }
}

#[cfg(unix)]
struct CountingDriftProbe(AtomicUsize);
#[cfg(unix)]
impl CountingDriftProbe {
    fn observation(&self) -> fleet_runner::CheckObservation {
        self.0.fetch_add(1, Ordering::SeqCst);
        fleet_runner::CheckObservation::Match {
            expected: "running".into(),
            actual: "running".into(),
        }
    }
}
#[cfg(unix)]
impl fleet_runner::DriftProbe for CountingDriftProbe {
    fn service_running(&self, _: &str) -> fleet_runner::CheckObservation {
        self.observation()
    }
    fn package_present(&self, _: &str) -> fleet_runner::CheckObservation {
        self.observation()
    }
    fn file_sha256(&self, _: &str, _: &str) -> fleet_runner::CheckObservation {
        self.observation()
    }
}

#[cfg(unix)]
fn drift_fixture() -> fleet_protocol::DriftCheckTaskWire {
    fleet_protocol::DriftCheckTaskWire { policy_document: "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Policy\nmetadata:\n  name: storage-probe\nspec:\n  selector:\n    matchLabels:\n      role: web\n  checks:\n    - id: service\n      service:\n        name: nginx\n        state: running\n".into() }
}

#[test]
#[cfg(unix)]
fn drift_probe_seam_preserves_existing_evidence_and_no_new_execution_recovery_record() {
    let (storage, _) = storage_fixture(1000);
    with_execution_fixture(
        Some(storage),
        WriteBehavior::Normal,
        |session, envelope, _| {
            let probe = CountingDriftProbe(AtomicUsize::new(0));
            run_signed_drift_check_task_queue_with_probe(
                session,
                envelope,
                drift_fixture(),
                &probe,
            )
            .unwrap();
            assert_eq!(probe.0.load(Ordering::SeqCst), 1);
            let saved = reports(session);
            assert!(
                saved
                    .iter()
                    .any(|r| r.report.class == fleet_domain::delivery::ReportClass::DriftEvidence)
            );
            assert!(
                saved
                    .iter()
                    .any(|r| r.report.class == fleet_domain::delivery::ReportClass::FinalResult)
            );
            assert!(
                session
                    .journal_client
                    .interrupted()
                    .unwrap()
                    .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                    .unwrap()
                    .is_none()
            );
        },
    );
}

#[test]
#[cfg(unix)]
fn runbook_storage_pressure_blocks_actual_template_file_before_first_effect() {
    let (storage, _) = storage_fixture(10);
    with_execution_fixture(
        Some(storage),
        WriteBehavior::Normal,
        |session, envelope, root| {
            let target = root.join("template-must-not-exist");
            let document = format!(
                "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: storage-template\nselector: role=web\nsteps:\n  - id: config\n    file.template:\n      dest: {}\n      content: stored-value\n",
                serde_json::to_string(target.to_str().unwrap()).unwrap()
            );
            run_signed_runbook_task_queue(
                session,
                envelope,
                fleet_protocol::RunbookExecutionTaskWire {
                    runbook_document: document,
                    timeout_ms: 5000,
                    confirmed_high_risk: true,
                },
            )
            .unwrap();
            assert!(
                !target.exists(),
                "low storage must prevent actual template publication"
            );
            let saved = reports(session);
            assert_eq!(saved.len(), 1);
            let body: serde_json::Value = serde_json::from_slice(saved[0].report.body()).unwrap();
            assert_eq!(body["event"], "task_rejected");
            assert_eq!(body["reason_code"], "local_policy");
        },
    );
}

#[test]
#[cfg(unix)]
fn drift_storage_pressure_blocks_first_probe_and_preserves_existing_recovery_boundary() {
    let (storage, _) = storage_fixture(10);
    with_execution_fixture(
        Some(storage),
        WriteBehavior::Normal,
        |session, envelope, _| {
            let probe = CountingDriftProbe(AtomicUsize::new(0));
            run_signed_drift_check_task_queue_with_probe(
                session,
                envelope,
                drift_fixture(),
                &probe,
            )
            .unwrap();
            assert_eq!(
                probe.0.load(Ordering::SeqCst),
                0,
                "new Drift host probe must be blocked"
            );
            let saved = reports(session);
            assert_eq!(saved.len(), 1);
            let body: serde_json::Value = serde_json::from_slice(saved[0].report.body()).unwrap();
            assert_eq!(body["event"], "task_rejected");
            assert_eq!(body["reason_code"], "local_policy");
            assert!(
                session
                    .journal_client
                    .interrupted()
                    .unwrap()
                    .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                    .unwrap()
                    .is_none()
            );
        },
    );
}

#[test]
#[cfg(unix)]
fn drift_storage_guard_rechecks_after_started_report_wait_without_new_recovery_record() {
    let (storage, _) = storage_fixture(1000);
    with_execution_fixture(
        Some(storage),
        WriteBehavior::DelayStarted,
        |session, envelope, _| {
            let probe = CountingDriftProbe(AtomicUsize::new(0));
            run_signed_drift_check_task_queue_with_probe(
                session,
                envelope,
                drift_fixture(),
                &probe,
            )
            .unwrap();
            assert_eq!(probe.0.load(Ordering::SeqCst), 0);
            let saved = reports(session);
            assert!(
                !saved
                    .iter()
                    .any(|r| r.report.class == fleet_domain::delivery::ReportClass::DriftEvidence)
            );
            let final_report = saved
                .iter()
                .find(|r| r.report.class == fleet_domain::delivery::ReportClass::FinalResult)
                .unwrap();
            let body: serde_json::Value =
                serde_json::from_slice(final_report.report.body()).unwrap();
            assert_eq!(body["status"], "failed");
            assert_eq!(
                body["reason"],
                "storage capacity observation is too old for new work"
            );
            assert!(
                session
                    .journal_client
                    .interrupted()
                    .unwrap()
                    .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                    .unwrap()
                    .is_none()
            );
        },
    );
}

#[test]
#[cfg(unix)]
fn runbook_storage_guard_precedes_secret_preparation_and_refreshes_before_first_effect() {
    const SYNTHETIC_SECRET: &str = "storage-fixture-private-material";
    for mode in [
        "initial-low",
        "after-preparation-low",
        "long-preparation-healthy",
    ] {
        let (storage, source) = storage_fixture(if mode == "initial-low" { 10 } else { 1000 });
        with_execution_fixture(
            Some(storage),
            WriteBehavior::Normal,
            |session, envelope, root| {
                let marker = root.join("secret-effect-counter");
                let document = format!(
                    "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: storage-secret\nselector: role=web\nsteps:\n  - id: private\n    file.template:\n      dest: {}\n      content: token={{{{ token }}}}\n      secretRefs: token=secret://fixture/token\n",
                    serde_json::to_string(marker.to_str().unwrap()).unwrap()
                );
                let task = fleet_protocol::RunbookExecutionTaskWire {
                    runbook_document: document,
                    timeout_ms: 5000,
                    confirmed_high_risk: true,
                };
                let preparation = AtomicUsize::new(0);
                let effects = AtomicUsize::new(0);
                let execute = |task: fleet_protocol::RunbookExecutionTaskWire| {
                    run_signed_runbook_task_queue_with_preparer(
                        session,
                        envelope,
                        task,
                        |runbook, manager| {
                            preparation.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(
                                session
                                    .journal_client
                                    .interrupted()
                                    .unwrap()
                                    .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                                    .unwrap()
                                    .unwrap()
                                    .snapshot()
                                    .phase,
                                fleet_domain::delivery::ExecutionPhase::StartIntent
                            );
                            if mode == "after-preparation-low" {
                                source.available.store(0, Ordering::SeqCst);
                            }
                            if mode == "long-preparation-healthy" {
                                thread::sleep(Duration::from_millis(1100));
                            }
                            fleet_runner::build_runbook_execution_plan_with_resolved_secrets(
                                runbook,
                                manager,
                                |_| Ok(SYNTHETIC_SECRET),
                            )
                        },
                        |_, _| {
                            effects.fetch_add(1, Ordering::SeqCst);
                            fs::write(&marker, b"effect").unwrap();
                            Ok(fleet_runner::RunbookExecutionReport {
                                runbook_name: "storage-secret".into(),
                                outcomes: vec![],
                            })
                        },
                    )
                };
                execute(task.clone()).unwrap();
                assert_eq!(
                    preparation.load(Ordering::SeqCst),
                    usize::from(mode != "initial-low")
                );
                assert_eq!(
                    effects.load(Ordering::SeqCst),
                    usize::from(mode == "long-preparation-healthy")
                );
                assert_eq!(marker.exists(), mode == "long-preparation-healthy");
                let saved = reports(session);
                assert!(
                    saved
                        .iter()
                        .all(|r| !String::from_utf8_lossy(r.report.body())
                            .contains(SYNTHETIC_SECRET))
                );
                if mode == "long-preparation-healthy" {
                    source.available.store(0, Ordering::SeqCst);
                    execute(task).unwrap();
                    assert_eq!(preparation.load(Ordering::SeqCst), 1);
                    assert_eq!(effects.load(Ordering::SeqCst), 1);
                    assert_eq!(reports(session), saved);
                }
            },
        );
    }
}

#[cfg(unix)]
fn assignment_frame(
    envelope: &fleet_domain::TaskEnvelope,
    task: fleet_protocol::TaskWire,
) -> fleet_protocol::WireMessage {
    fleet_protocol::WireMessage::new(
        "duplicate-fixture",
        "duplicate-fixture",
        Some(envelope.target_agent_id.as_str().into()),
        1,
        fleet_protocol::WirePayload::TaskAssignment {
            envelope: fleet_protocol::SignedTaskEnvelopeWire {
                job_id: envelope.job_id.as_str().into(),
                task_id: envelope.task_id.as_str().into(),
                target_agent_id: envelope.target_agent_id.as_str().into(),
                issued_at_ms: system_time_to_millis(envelope.issued_at),
                expires_at_ms: system_time_to_millis(envelope.expires_at.as_system_time()),
                nonce: envelope.nonce.as_str().into(),
                payload_hash: envelope.payload_hash.clone(),
                signature: envelope.signature.as_ref().unwrap().as_str().into(),
            },
            task,
        },
    )
}

#[cfg(unix)]
fn wait_for_owned_task(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready() {
        assert!(Instant::now() < deadline, "owned task made no progress");
        thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(unix)]
struct ReleaseRunningFixture<'a> {
    release: PathBuf,
    state: &'a AgentTaskSessionState,
}
#[cfg(unix)]
impl Drop for ReleaseRunningFixture<'_> {
    fn drop(&mut self) {
        let _ = fs::write(&self.release, b"continue");
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.state.busy.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        if !thread::panicking() {
            assert!(
                !self.state.busy.load(Ordering::SeqCst),
                "fixture worker did not end after release"
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn duplicate_signed_live_delivery_does_not_append_a_rejection_to_its_original_owner() {
    let (storage, _) = storage_fixture(1000);
    with_execution_fixture(Some(storage), WriteBehavior::Normal, |session, _, root| {
        let keys = fleet_core::generate_agent_key_pair().unwrap();
        let mut config = session.config.clone();
        config.controller_fingerprint = keys.fingerprint;
        *session.task_state.replay_guard.lock().unwrap() =
            agent_nonce_replay_guard(&config).unwrap();
        let marker = root.join("live-counter");
        let release = root.join("release-live");
        let task = fleet_protocol::TaskWire::Command(fleet_protocol::CommandTaskWire {
            program: "sh".into(),
            args: vec![
                "-c".into(),
                "printf x >> \"$1\"; while [ ! -e \"$2\" ]; do sleep 0.01; done".into(),
                "fleet-duplicate-fixture".into(),
                marker.to_str().unwrap().into(),
                release.to_str().unwrap().into(),
            ],
            timeout_ms: 3000,
            max_output_bytes: 4096,
        });
        let envelope = super::secret_execution_tests::signed_full_task_envelope(
            &config.agent_id,
            "live-duplicate-nonce",
            &keys.private_key_hex,
            &task,
        );
        let frame = assignment_frame(&envelope, task);
        let outbound = test_outbound_queue(64);
        let cleanup = ReleaseRunningFixture {
            release,
            state: session.task_state,
        };
        handle_agent_session_message(
            frame.clone(),
            &config,
            &keys.public_key_hex,
            "live-duplicate",
            &outbound,
            session.task_state,
        )
        .unwrap();
        wait_for_owned_task(|| marker.exists());
        let before = reports(session);
        let nonce_before = fs::read(&config.replay_store_path).unwrap();
        assert!(session.task_state.busy.load(Ordering::SeqCst));
        handle_agent_session_message(
            frame.clone(),
            &config,
            &keys.public_key_hex,
            "live-duplicate",
            &outbound,
            session.task_state,
        )
        .unwrap();
        assert_eq!(
            reports(session),
            before,
            "an exact live redelivery must not terminalize its original owner"
        );
        assert_eq!(fs::read(&config.replay_store_path).unwrap(), nonce_before);
        let receiver = TestOutboundReceiver(outbound.clone());
        assert!(receiver.try_recv().is_err());
        let mut new_transport = frame.clone();
        new_transport.message_id.0 = "new-transport-id".into();
        new_transport.correlation_id.0 = "new-transport-correlation".into();
        new_transport.timestamp_ms += 10;
        handle_agent_session_message(
            new_transport,
            &config,
            &keys.public_key_hex,
            "live-duplicate",
            &outbound,
            session.task_state,
        )
        .unwrap();
        assert_eq!(reports(session), before);
        assert!(receiver.try_recv().is_err());
        for mutation in 0..7 {
            let mut conflict = frame.clone();
            let fleet_protocol::WirePayload::TaskAssignment { envelope, task } =
                &mut conflict.payload
            else {
                unreachable!()
            };
            match mutation {
                0 => envelope.target_agent_id = "other-agent".into(),
                1 => envelope.nonce.push_str("-changed"),
                2 => envelope.signature.push('x'),
                3 => envelope.issued_at_ms += 1,
                4 => envelope.expires_at_ms += 1,
                5 => envelope.payload_hash.push('x'),
                _ => {
                    let fleet_protocol::TaskWire::Command(command) = task else {
                        unreachable!()
                    };
                    command.args.push("conflicting-input".into());
                }
            }
            handle_agent_session_message(
                conflict,
                &config,
                &keys.public_key_hex,
                "live-conflict",
                &outbound,
                session.task_state,
            )
            .unwrap();
            assert_eq!(
                reports(session),
                before,
                "collision must preserve original owner reports"
            );
            assert!(
                matches!(receiver.try_recv().unwrap().payload, fleet_protocol::WirePayload::SecurityEvent { action, .. } if action == "task_delivery_conflict")
            );
            assert_eq!(fs::read(&config.replay_store_path).unwrap(), nonce_before);
        }
        drop(cleanup);
        assert_eq!(fs::read(marker).unwrap(), b"x");
        assert_eq!(
            reports(session)
                .iter()
                .filter(|r| r.report.class == fleet_domain::delivery::ReportClass::FinalResult)
                .count(),
            1
        );
    });
}

#[test]
#[cfg(unix)]
fn duplicate_signed_completed_delivery_reuses_recorded_result_before_nonce_rejection() {
    let (storage, source) = storage_fixture(1000);
    with_execution_fixture(Some(storage), WriteBehavior::Normal, |session, _, root| {
        let keys = fleet_core::generate_agent_key_pair().unwrap();
        let mut config = session.config.clone();
        config.controller_fingerprint = keys.fingerprint;
        *session.task_state.replay_guard.lock().unwrap() =
            agent_nonce_replay_guard(&config).unwrap();
        let marker = root.join("completed-counter");
        let task = fleet_protocol::TaskWire::Command(fleet_protocol::CommandTaskWire {
            program: "sh".into(),
            args: vec![
                "-c".into(),
                "printf x >> \"$1\"".into(),
                "fleet-duplicate-fixture".into(),
                marker.to_str().unwrap().into(),
            ],
            timeout_ms: 1000,
            max_output_bytes: 4096,
        });
        let envelope = super::secret_execution_tests::signed_full_task_envelope(
            &config.agent_id,
            "completed-duplicate-nonce",
            &keys.private_key_hex,
            &task,
        );
        let frame = assignment_frame(&envelope, task);
        let fleet_protocol::WirePayload::TaskAssignment { envelope, task } = frame.payload else {
            unreachable!()
        };
        let actual = AgentTaskExecutionSession {
            config: &config,
            controller_public_key: &keys.public_key_hex,
            task_state: session.task_state,
            journal_client: session.journal_client,
            controller_namespace: session.controller_namespace,
        };
        handle_task_assignment_with_queue(&actual, envelope.clone(), task.clone()).unwrap();
        assert_eq!(fs::read(&marker).unwrap(), b"x");
        let before = reports(&actual);
        let nonce_before = fs::read(&config.replay_store_path).unwrap();
        source.available.store(0, Ordering::SeqCst);
        actual
            .task_state
            .controller_storage_guard_supported
            .store(false, Ordering::SeqCst);
        handle_task_assignment_with_queue(&actual, envelope.clone(), task.clone()).unwrap();
        assert_eq!(
            reports(&actual),
            before,
            "recorded result must win over a new replay rejection"
        );
        assert_eq!(fs::read(&config.replay_store_path).unwrap(), nonce_before);
        assert_eq!(fs::read(&marker).unwrap(), b"x");
        for mutation in 0..7 {
            let mut changed = envelope.clone();
            let mut input = task.clone();
            match mutation {
                0 => changed.target_agent_id = "other-agent".into(),
                1 => changed.nonce.push_str("-changed"),
                2 => changed.signature.push('x'),
                3 => changed.issued_at_ms += 1,
                4 => changed.expires_at_ms += 1,
                5 => changed.payload_hash.push('x'),
                _ => {
                    let fleet_protocol::TaskWire::Command(command) = &mut input else {
                        unreachable!()
                    };
                    command.args.push("conflicting-input".into());
                }
            }
            let error = handle_task_assignment_with_queue(&actual, changed, input).unwrap_err();
            assert!(matches!(&error, CliError::TaskDeliveryConflict));
            assert!(
                error
                    .to_string()
                    .contains("conflicts with a recorded execution")
            );
            assert_eq!(reports(&actual), before);
            assert_eq!(fs::read(&config.replay_store_path).unwrap(), nonce_before);
            assert_eq!(fs::read(&marker).unwrap(), b"x");
        }
        let receiver_state = AgentTaskSessionState {
            storage: actual.task_state.storage.clone(),
            journal_client: actual.task_state.journal_client.clone(),
            delivery_identity: actual.task_state.delivery_identity.clone(),
            replay_guard: Arc::new(Mutex::new(agent_nonce_replay_guard(&config).unwrap())),
            ..test_task_session_state()
        };
        let mut conflicting_task = task.clone();
        let fleet_protocol::TaskWire::Command(command) = &mut conflicting_task else {
            unreachable!()
        };
        command.args.push("recorded-input-conflict".into());
        let outbound = test_outbound_queue(16);
        handle_agent_session_message(
            fleet_protocol::WireMessage::new(
                "recorded-conflict",
                "recorded-conflict",
                Some(config.agent_id.clone()),
                1,
                fleet_protocol::WirePayload::TaskAssignment {
                    envelope: envelope.clone(),
                    task: conflicting_task,
                },
            ),
            &config,
            &keys.public_key_hex,
            "recorded-conflict",
            &outbound,
            &receiver_state,
        )
        .unwrap();
        wait_for_owned_task(|| !receiver_state.busy.load(Ordering::SeqCst));
        assert!(
            matches!(TestOutboundReceiver(outbound).try_recv().unwrap().payload,
            fleet_protocol::WirePayload::SecurityEvent { action, .. } if action == "task_delivery_conflict")
        );
        assert_eq!(reports(&actual), before);
        assert_eq!(fs::read(&config.replay_store_path).unwrap(), nonce_before);
        // Low-level exact key/digest cleanup models an already-verified stored
        // receipt. Existing receipt-verifier tests cover authorization separately.
        for report in &before {
            actual
                .journal_client
                .acknowledge(&report.report.key, report.digest)
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap();
        }
        assert!(reports(&actual).is_empty());
        let restarted_state = AgentTaskSessionState {
            storage: actual.task_state.storage.clone(),
            replay_guard: Arc::new(Mutex::new(agent_nonce_replay_guard(&config).unwrap())),
            ..test_task_session_state()
        };
        let restarted = AgentTaskExecutionSession {
            config: &config,
            controller_public_key: &keys.public_key_hex,
            task_state: &restarted_state,
            journal_client: actual.journal_client,
            controller_namespace: actual.controller_namespace,
        };
        handle_task_assignment_with_queue(&restarted, envelope, task).unwrap();
        assert_eq!(fs::read(marker).unwrap(), b"x");
        assert_eq!(fs::read(&config.replay_store_path).unwrap(), nonce_before);
        let after_cleanup = reports(&restarted);
        assert_eq!(after_cleanup.len(), 1);
        let body: serde_json::Value =
            serde_json::from_slice(after_cleanup[0].report.body()).unwrap();
        assert_eq!(body["event"], "task_rejected");
        assert_eq!(body["reason_code"], "replay");
    });
}

#[test]
#[cfg(unix)]
fn unsupported_controller_storage_profile_rejects_new_signed_execution_without_host_effect() {
    let (storage, _) = storage_fixture(1000);
    with_execution_fixture(Some(storage), WriteBehavior::Normal, |session, _, root| {
        let keys = fleet_core::generate_agent_key_pair().unwrap();
        let mut config = session.config.clone();
        config.controller_fingerprint = keys.fingerprint;
        let marker = root.join("unsupported-peer-must-not-run");
        let task = fleet_protocol::TaskWire::Command(fleet_protocol::CommandTaskWire {
            program: "sh".into(),
            args: vec![
                "-c".into(),
                "printf x >> \"$1\"".into(),
                "peer-fixture".into(),
                marker.to_str().unwrap().into(),
            ],
            timeout_ms: 1000,
            max_output_bytes: 4096,
        });
        let envelope = super::secret_execution_tests::signed_full_task_envelope(
            &config.agent_id,
            "unsupported-peer-nonce",
            &keys.private_key_hex,
            &task,
        );
        let fleet_protocol::WirePayload::TaskAssignment { envelope, task } =
            assignment_frame(&envelope, task).payload
        else {
            unreachable!()
        };
        session
            .task_state
            .controller_storage_guard_supported
            .store(false, Ordering::SeqCst);
        let actual = AgentTaskExecutionSession {
            config: &config,
            controller_public_key: &keys.public_key_hex,
            task_state: session.task_state,
            journal_client: session.journal_client,
            controller_namespace: session.controller_namespace,
        };
        handle_task_assignment_with_queue(&actual, envelope, task).unwrap();
        assert!(
            !marker.exists(),
            "unsupported Controller must never start a new host effect"
        );
        let pending = reports(&actual);
        assert_eq!(pending.len(), 1);
        assert!(String::from_utf8_lossy(pending[0].report.body()).contains("local_policy"));
    });
}

#[test]
fn persistent_runtime_metrics_declare_storage_guard_while_legacy_helper_does_not() {
    let config = test_agent_config();
    let queue = test_outbound_queue(8);
    let (storage, _) = storage_fixture(1000);
    let options = AgentHeartbeatOptions {
        once: true,
        heartbeat_interval: Duration::from_secs(30),
        facts_interval: Duration::from_secs(300),
        metrics_interval: Duration::from_secs(30),
        log_upload: AgentLogUploadOptions {
            enabled: false,
            interval: Duration::from_secs(30),
        },
        max_reconnect_attempts: 0,
    };
    enqueue_initial_agent_session_messages(&queue, &config, "peer-profile", options, &storage)
        .unwrap();
    let receiver = TestOutboundReceiver(queue);
    let mut found = false;
    while let Ok(message) = receiver.try_recv() {
        if let fleet_protocol::WirePayload::MetricsSnapshot { body, .. } = message.payload {
            let decoded = fleet_protocol::storage::decode_metrics(&body)
                .expect("actual persistent producer must satisfy paired diagnostic shape");
            assert_eq!(decoded.scope, "agent");
            let metrics: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                metrics["fleet_storage"]["profile"],
                fleet_protocol::FLEET_STORAGE_PROFILE
            );
            assert_eq!(metrics["fleet_storage"]["scope"], "agent");
            assert_eq!(metrics["fleet_storage"]["policy"]["block_bytes"], "10");
            assert_eq!(
                metrics["fleet_storage"]["components"]
                    .as_array()
                    .unwrap()
                    .len(),
                3
            );
            found = true;
        }
    }
    assert!(found);
    let fleet_protocol::WirePayload::MetricsSnapshot { body, .. } =
        agent_metrics_snapshot_message(&config, "legacy")
            .unwrap()
            .payload
    else {
        unreachable!()
    };
    assert!(
        serde_json::from_str::<serde_json::Value>(&body)
            .unwrap()
            .get("fleet_storage")
            .is_none()
    );
}

#[test]
fn controller_profile_is_reset_when_a_connection_attempt_fails() {
    let mut config = test_agent_config();
    config.url = "http://127.0.0.1:0".to_owned();
    let state = test_task_session_state();
    let supported = state.controller_storage_guard_supported.clone();
    assert!(supported.load(Ordering::SeqCst));
    let mut runtime = AgentSessionRuntime {
        task_state: state,
        connection: fleet_agent::AgentSessionSupervisor::new(0),
        outbound_queue: test_outbound_queue(8),
        journal_worker: None,
        journal_namespace: None,
    };
    let options = AgentHeartbeatOptions {
        once: true,
        heartbeat_interval: Duration::from_secs(30),
        facts_interval: Duration::from_secs(300),
        metrics_interval: Duration::from_secs(30),
        log_upload: AgentLogUploadOptions {
            enabled: false,
            interval: Duration::from_secs(30),
        },
        max_reconnect_attempts: 0,
    };
    assert!(run_agent_session_once(&config, options, &mut runtime).is_err());
    assert!(!supported.load(Ordering::SeqCst));
}

#[test]
#[cfg(unix)]
fn existing_execution_lookup_failure_does_not_fall_back_to_new_execution() {
    let (storage, _) = storage_fixture(1000);
    with_execution_fixture(
        Some(storage),
        WriteBehavior::FailLookup,
        |session, _, root| {
            let keys = fleet_core::generate_agent_key_pair().unwrap();
            let mut config = session.config.clone();
            config.controller_fingerprint = keys.fingerprint;
            let marker = root.join("lookup-failure-must-not-exist");
            let task = fleet_protocol::TaskWire::Command(fleet_protocol::CommandTaskWire {
                program: "touch".into(),
                args: vec![marker.to_str().unwrap().into()],
                timeout_ms: 1000,
                max_output_bytes: 4096,
            });
            let envelope = super::secret_execution_tests::signed_full_task_envelope(
                &config.agent_id,
                "lookup-failure-nonce",
                &keys.private_key_hex,
                &task,
            );
            let frame = assignment_frame(&envelope, task);
            let fleet_protocol::WirePayload::TaskAssignment { envelope, task } = frame.payload
            else {
                unreachable!()
            };
            let actual = AgentTaskExecutionSession {
                config: &config,
                controller_public_key: &keys.public_key_hex,
                task_state: session.task_state,
                journal_client: session.journal_client,
                controller_namespace: session.controller_namespace,
            };
            let error = handle_task_assignment_with_queue(&actual, envelope, task).unwrap_err();
            assert!(error.to_string().contains("journal storage unavailable"));
            assert!(!marker.exists());
            assert!(reports(&actual).is_empty());
        },
    );
}

#[test]
#[cfg(unix)]
fn ended_runtime_owner_keeps_exact_delivery_identity_through_busy_flag_handoff() {
    let (storage, _) = storage_fixture(1000);
    with_execution_fixture(Some(storage), WriteBehavior::Normal, |session, _, _| {
        let task = fleet_protocol::TaskWire::Command(fleet_protocol::CommandTaskWire {
            program: "unused".into(),
            args: vec![],
            timeout_ms: 1000,
            max_output_bytes: 4096,
        });
        let keys = fleet_core::generate_agent_key_pair().unwrap();
        let envelope = super::secret_execution_tests::signed_full_task_envelope(
            &session.config.agent_id,
            "handoff-nonce",
            &keys.private_key_hex,
            &task,
        );
        let frame = assignment_frame(&envelope, task);
        let fleet_protocol::WirePayload::TaskAssignment { envelope, task } = &frame.payload else {
            unreachable!()
        };
        session
            .task_state
            .runtime
            .start_owned_task(
                &envelope.task_id,
                Some(agent_task_delivery_digest(envelope, task).unwrap()),
            )
            .unwrap();
        session.task_state.busy.store(true, Ordering::SeqCst);
        session.task_state.runtime.finish_task(&envelope.task_id);
        assert!(
            !session
                .task_state
                .runtime
                .request_cancel(&envelope.task_id)
                .unwrap()
        );
        let outbound = test_outbound_queue(16);
        handle_agent_session_message(
            frame,
            session.config,
            &keys.public_key_hex,
            "handoff",
            &outbound,
            session.task_state,
        )
        .unwrap();
        assert!(reports(session).is_empty());
        assert!(TestOutboundReceiver(outbound).try_recv().is_err());
        session.task_state.busy.store(false, Ordering::SeqCst);
    });
}
