// Ordinary artifact Runbook admission and exact report boundaries under the existing test owner.
use super::*;
use fleet_agent::journal_worker::{JournalClient, JournalWorker, JournalWorkerLimits};
use fleet_domain::delivery::{JournalCapacity, JournalUsage};
use fleet_store::agent_journal::SqliteAgentJournal;
use std::os::unix::fs::DirBuilderExt;

struct Fixture {
    root: PathBuf,
    namespace: String,
    config: LocalAgentConfig,
    envelope: fleet_domain::TaskEnvelope,
    worker: Option<JournalWorker>,
    client: JournalClient,
    outbound: AgentOutboundQueue,
    task_state: AgentTaskSessionState,
    capacity: JournalCapacity,
}
impl Fixture {
    fn new(request_limit: u64) -> Self {
        Self::with_capacity(request_limit, AGENT_JOURNAL_MAX_BYTES)
    }
    fn with_capacity(request_limit: u64, maximum_bytes: u64) -> Self {
        let path = unique_test_dir(&format!(
            "artifact-execution-{}",
            prefixed_ulid("fixture").unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let root = path.canonicalize().unwrap();
        let namespace = "c".repeat(64);
        let config = test_agent_config();
        let envelope = test_task_envelope(&config.agent_id);
        let capacity = JournalCapacity::new(
            JournalUsage {
                reports: AGENT_JOURNAL_MAX_REPORTS,
                bytes: maximum_bytes,
            },
            JournalUsage {
                reports: AGENT_JOURNAL_FINAL_RESERVE_REPORTS,
                bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES,
            },
        )
        .unwrap();
        let limits = JournalWorkerLimits::new(
            AGENT_JOURNAL_WORKER_REQUESTS,
            AGENT_JOURNAL_MAX_BYTES,
            request_limit,
        )
        .unwrap();
        let worker = JournalWorker::spawn(
            SqliteAgentJournal::open(&root.join("journal.sqlite3"), &namespace, &config.agent_id)
                .unwrap(),
            capacity,
            limits,
        )
        .unwrap();
        let client = worker.client();
        Self {
            root,
            namespace,
            config,
            envelope,
            worker: Some(worker),
            client,
            outbound: test_outbound_queue(32),
            task_state: test_task_session_state(),
            capacity,
        }
    }
    fn reopen(&mut self) {
        self.worker.take().unwrap().shutdown().unwrap();
        let worker = JournalWorker::spawn(
            SqliteAgentJournal::open(
                &self.root.join("journal.sqlite3"),
                &self.namespace,
                &self.config.agent_id,
            )
            .unwrap(),
            self.capacity,
            JournalWorkerLimits::new(
                AGENT_JOURNAL_WORKER_REQUESTS,
                AGENT_JOURNAL_MAX_BYTES,
                AGENT_JOURNAL_WORKER_REQUEST_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        self.client = worker.client();
        self.worker = Some(worker);
    }
    fn session(&self) -> AgentTaskExecutionSession<'_> {
        AgentTaskExecutionSession {
            config: &self.config,
            controller_public_key: "unused-in-this-test",
            task_state: &self.task_state,
            journal_client: &self.client,
            controller_namespace: &self.namespace,
        }
    }
    fn task_with_contents(&self, contents: &[&str]) -> fleet_protocol::RunbookExecutionTaskWire {
        let mut document = "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: ordinary-template\nselector: role=web\nsteps:\n".to_owned();
        for (index, content) in contents.iter().enumerate() {
            document.push_str(&format!("  - id: config{index}\n    file.template:\n      dest: {}/config{index}.conf\n      content: {content}\n", self.root.display()));
        }
        fleet_protocol::RunbookExecutionTaskWire {
            runbook_document: document,
            timeout_ms: 5000,
            confirmed_high_risk: true,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.worker.take().unwrap().shutdown().unwrap();
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn ordinary_artifact_preflight_rejects_total_encoded_size_before_executor() {
    for contents in [
        vec!["x".repeat(1_100_000)],
        vec!["x".repeat(550_000), "x".repeat(550_000)],
    ] {
        let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
        let slices: Vec<_> = contents.iter().map(String::as_str).collect();
        let task = fixture.task_with_contents(&slices);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let marker = fixture.root.join("effect-marker");
        let result = run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            task,
            |_, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                fs::write(&marker, b"effect").unwrap();
                Ok(fleet_runner::RunbookExecutionReport {
                    runbook_name: "ordinary-template".to_owned(),
                    outcomes: Vec::new(),
                })
            },
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "whole Runbook encoded final must fit before executor"
        );
        assert!(!marker.exists());
        assert!(
            result.is_err(),
            "preflight must reject oversized encoded artifact report"
        );
        fixture.reopen();
        assert!(
            fixture
                .client
                .pending(16, AGENT_REPORT_BATCH_BYTES)
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn ordinary_artifact_executor_observes_durable_start_intent() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let phase = Mutex::new(None);
    run_signed_runbook_task_queue_with_executor(
        &fixture.session(),
        &fixture.envelope,
        fixture.task_with_contents(&["value"]),
        |plan, options| {
            *phase.lock().unwrap() = fixture
                .client
                .interrupted()
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap()
                .map(|r| r.snapshot().phase);
            fleet_runner::execute_runbook_execution_plan(plan, options)
        },
    )
    .unwrap();
    assert_eq!(
        *phase.lock().unwrap(),
        Some(fleet_domain::delivery::ExecutionPhase::StartIntent),
        "ordinary artifact host effects require durable start"
    );
}

#[test]
fn ordinary_artifact_duplicate_admission_never_reexecutes() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    for _ in 0..2 {
        run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            fixture.task_with_contents(&["value"]),
            |plan, options| {
                calls.fetch_add(1, Ordering::SeqCst);
                fleet_runner::execute_runbook_execution_plan(plan, options)
            },
        )
        .unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn ordinary_artifact_worker_or_final_reserve_rejection_has_no_host_effect() {
    let reference = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let execution_bytes =
        agent_task_execution_record(&reference.namespace, &reference.config, &reference.envelope)
            .unwrap()
            .accounted_bytes();
    drop(reference);
    for mut fixture in [
        Fixture::new(execution_bytes - 1),
        Fixture::with_capacity(
            AGENT_JOURNAL_WORKER_REQUEST_BYTES,
            AGENT_JOURNAL_FINAL_RESERVE_BYTES + 1,
        ),
    ] {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result = run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            fixture.task_with_contents(&["value"]),
            |plan, options| {
                calls.fetch_add(1, Ordering::SeqCst);
                fleet_runner::execute_runbook_execution_plan(plan, options)
            },
        );
        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!fixture.root.join("config0.conf").exists());
        fixture.reopen();
        assert!(
            fixture
                .client
                .pending(16, AGENT_REPORT_BATCH_BYTES)
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn ordinary_artifact_output_and_final_replay_exactly_without_host_file() {
    use fleet_domain::delivery::ReportClass;
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    run_signed_runbook_task_queue_with_executor(
        &fixture.session(),
        &fixture.envelope,
        fixture.task_with_contents(&["value"]),
        fleet_runner::execute_runbook_execution_plan,
    )
    .unwrap();
    assert_eq!(
        fs::read(fixture.root.join("config0.conf")).unwrap(),
        b"value"
    );
    let pending = fixture
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let final_entry = pending
        .iter()
        .find(|p| p.report.class == ReportClass::FinalResult)
        .expect("artifact final must commit before transport")
        .clone();
    let parsed: fleet_protocol::delivery_v2::V2FinalResultReportBody =
        serde_json::from_slice(final_entry.report.body()).unwrap();
    assert_eq!(parsed.artifacts.len(), 1);
    assert_eq!(
        parsed.artifacts[0].content_bytes.as_deref(),
        Some(b"value".as_slice())
    );
    assert_eq!(
        parsed.artifacts[0].checksum_sha256,
        Sha256::digest(b"value")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    assert_eq!(parsed.artifacts[0].size_bytes, 5);
    assert!(parsed.artifacts[0].artifact_id.starts_with("artifact-"));
    assert_eq!(parsed.output.stdout_chunks, 1);
    assert_eq!(
        pending
            .iter()
            .filter(|p| p.report.class == ReportClass::Output)
            .count(),
        1
    );
    assert!(
        fixture
            .client
            .interrupted()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .is_none()
    );
    fs::remove_file(fixture.root.join("config0.conf")).unwrap();
    fixture.reopen();
    let reopened = fixture
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert_eq!(pending, reopened);
    let final_replay = reopened
        .iter()
        .find(|p| p.report.class == ReportClass::FinalResult)
        .unwrap();
    assert_eq!(final_replay.report.body(), final_entry.report.body());
    assert_eq!(final_replay.digest, final_entry.digest);
    assert!(
        TestOutboundReceiver(fixture.outbound.clone())
            .try_recv()
            .is_err(),
        "artifact report must not bypass journal through ephemeral queue"
    );
}

#[test]
fn ordinary_artifact_journals_final_with_zero_outbound_capacity() {
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    fixture.outbound = test_outbound_queue(0);
    run_signed_runbook_task_queue_with_executor(
        &fixture.session(),
        &fixture.envelope,
        fixture.task_with_contents(&["value"]),
        fleet_runner::execute_runbook_execution_plan,
    )
    .unwrap();
    fixture.reopen();
    let pending = fixture
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert_eq!(pending.len(), 4);
    assert_eq!(
        pending
            .iter()
            .filter(|p| p.report.class == fleet_domain::delivery::ReportClass::FinalResult)
            .count(),
        1
    );
    assert_eq!(
        pending
            .iter()
            .filter(|p| p.report.class == fleet_domain::delivery::ReportClass::Output)
            .count(),
        1
    );
    assert!(
        fixture
            .client
            .interrupted()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .is_none()
    );
}

#[test]
fn ordinary_artifact_receipt_cleans_only_exact_final_and_preserves_output() {
    use fleet_domain::delivery::ReportClass;
    use fleet_protocol::receipt::{
        ReportDispositionWire, ReportReceiptStatementWire, SignedReportReceiptWire,
    };
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    fixture.config.controller_fingerprint = keys.fingerprint.clone();
    run_signed_runbook_task_queue_with_executor(
        &fixture.session(),
        &fixture.envelope,
        fixture.task_with_contents(&["value"]),
        fleet_runner::execute_runbook_execution_plan,
    )
    .unwrap();
    fixture.reopen();
    let pending = fixture
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let entry = pending
        .iter()
        .find(|p| p.report.class == ReportClass::FinalResult)
        .unwrap()
        .clone();
    let key = entry.report.key.clone();
    let before = agent_journal_report_wire_message(&entry, &fixture.config, "before").unwrap();
    let after = agent_journal_report_wire_message(&entry, &fixture.config, "after").unwrap();
    let (
        fleet_protocol::WirePayload::TaskReport(before),
        fleet_protocol::WirePayload::TaskReport(after),
    ) = (before.payload, after.payload)
    else {
        panic!("v2 reports")
    };
    assert_eq!(before, after);
    assert_eq!(after.body_bytes().unwrap(), entry.report.body());
    let mut delivery = AgentJournalReportDelivery::new(
        fixture.client.clone(),
        ControllerDeliveryIdentity {
            namespace: fixture.namespace.clone(),
            store_epoch: "b".repeat(64),
        },
    );
    for report in &pending {
        delivery.pending.insert(
            report.report.key.clone(),
            AgentPendingJournalReport {
                report: report.clone(),
                attempts: 1,
                retry_at: Instant::now(),
            },
        );
    }
    let [controller, agent, job, task, report] = key.parts();
    let statement = ReportReceiptStatementWire {
        controller_namespace: controller.to_owned(),
        store_epoch: "b".repeat(64),
        agent_id: agent.to_owned(),
        job_id: job.to_owned(),
        task_id: task.to_owned(),
        report_id: report.to_owned(),
        digest_hex: entry
            .digest
            .0
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        signed_at_ms: epoch_millis() as u64,
        disposition: ReportDispositionWire::Stored,
        signing_key_fingerprint: keys.fingerprint.clone(),
    };
    for variant in 0..5 {
        let mut changed = statement.clone();
        match variant {
            0 => changed.store_epoch = "c".repeat(64),
            1 => changed.digest_hex = "0".repeat(64),
            2 => changed.job_id = "foreign-job".to_owned(),
            3 => changed.signing_key_fingerprint = "0".repeat(64),
            _ => {}
        }
        let mut receipt = SignedReportReceiptWire {
            signature_hex: fleet_core::sign_challenge(
                &keys.private_key_hex,
                &changed.signing_preimage().unwrap(),
            )
            .unwrap(),
            statement: changed,
        };
        if variant == 4 {
            receipt.signature_hex = "0".repeat(128);
        }
        let message = fleet_protocol::WireMessage::new(
            "receipt-invalid",
            "receipt-session",
            Some(fixture.config.agent_id.clone()),
            epoch_millis() as u64,
            fleet_protocol::WirePayload::ReportReceipt(receipt.clone()),
        );
        let _rejected_or_ignored = delivery.handle_receipt(
            &message,
            &receipt,
            &fixture.config,
            &keys.public_key_hex,
            "receipt-session",
            &fixture.task_state,
        );
        delivery.poll_acknowledgements().unwrap();
        assert_eq!(
            fixture
                .client
                .pending(16, AGENT_REPORT_BATCH_BYTES)
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap(),
            pending
        );
    }
    let receipt = SignedReportReceiptWire {
        signature_hex: fleet_core::sign_challenge(
            &keys.private_key_hex,
            &statement.signing_preimage().unwrap(),
        )
        .unwrap(),
        statement,
    };
    let message = fleet_protocol::WireMessage::new(
        "receipt-valid",
        "receipt-session",
        Some(fixture.config.agent_id.clone()),
        epoch_millis() as u64,
        fleet_protocol::WirePayload::ReportReceipt(receipt.clone()),
    );
    delivery
        .handle_receipt(
            &message,
            &receipt,
            &fixture.config,
            &keys.public_key_hex,
            "receipt-session",
            &fixture.task_state,
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while delivery.pending.contains_key(&key) && Instant::now() < deadline {
        delivery.poll_acknowledgements().unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!delivery.pending.contains_key(&key));
    fixture.reopen();
    let remaining = fixture
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let expected: Vec<_> = pending
        .into_iter()
        .filter(|p| p.report.key != key)
        .collect();
    assert_eq!(remaining, expected);
    assert_eq!(
        remaining
            .iter()
            .filter(|p| p.report.class == ReportClass::Output)
            .count(),
        1
    );
}

fn artifact_crash_task(root: &Path) -> fleet_protocol::RunbookExecutionTaskWire {
    fleet_protocol::RunbookExecutionTaskWire {
        runbook_document: format!(
            "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: artifact-crash\nselector: role=web\nsteps:\n  - id: config\n    file.template:\n      dest: {}/destination\n      content: committed-value\n",
            root.display()
        ),
        timeout_ms: 5000,
        confirmed_high_risk: true,
    }
}
fn crash_checkpoint(root: &Path) {
    fs::write(root.join("checkpoint-ready"), b"ready").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    panic!("owned artifact checkpoint child was not terminated");
}
fn crash_worker(root: &Path, config: &LocalAgentConfig) -> JournalWorker {
    JournalWorker::spawn(
        SqliteAgentJournal::open(
            &root.join("journal.sqlite3"),
            &"c".repeat(64),
            &config.agent_id,
        )
        .unwrap(),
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
    .unwrap()
}

#[test]
#[ignore = "owned artifact crash checkpoint helper; explicit child bootstrap only"]
fn owned_artifact_report_crash_child() {
    use std::os::unix::fs::OpenOptionsExt;
    let root = PathBuf::from(
        std::env::var_os("FLEET_TEST_ARTIFACT_CRASH_ROOT").expect("owned test root required"),
    );
    let phase = std::env::var("FLEET_TEST_ARTIFACT_CRASH_PHASE").expect("checkpoint required");
    assert!(matches!(phase.as_str(), "before-final" | "committed"));
    assert_eq!(
        fs::read(root.join("fixture-owner")).unwrap(),
        b"owned-artifact-report-crash"
    );
    let config = test_agent_config();
    let namespace = "c".repeat(64);
    let envelope = test_task_envelope(&config.agent_id);
    let worker = crash_worker(&root, &config);
    let client = worker.client();
    let outbound = test_outbound_queue(0);
    let task_state = test_task_session_state();
    let session = AgentTaskExecutionSession {
        config: &config,
        controller_public_key: "unused-in-this-test",
        task_state: &task_state,
        journal_client: &client,
        controller_namespace: &namespace,
    };
    run_signed_runbook_task_queue_with_executor(
        &session,
        &envelope,
        artifact_crash_task(&root),
        |plan, options| {
            let mut marker = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join("execution-marker"))
                .unwrap();
            marker.write_all(b"1").unwrap();
            marker.sync_all().unwrap();
            let report = fleet_runner::execute_runbook_execution_plan(plan, options)?;
            assert_eq!(
                fs::read(root.join("destination")).unwrap(),
                b"committed-value"
            );
            if phase == "before-final" {
                crash_checkpoint(&root);
            }
            Ok(report)
        },
    )
    .unwrap();
    let pending = client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let final_report = pending
        .iter()
        .find(|p| p.report.class == fleet_domain::delivery::ReportClass::FinalResult)
        .unwrap();
    let mut expected = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("expected-final.json"))
        .unwrap();
    expected.write_all(final_report.report.body()).unwrap();
    expected.sync_all().unwrap();
    assert!(TestOutboundReceiver(outbound.clone()).try_recv().is_err());
    crash_checkpoint(&root);
}

#[test]
fn ordinary_artifact_process_death_before_or_after_final_commit_never_reexecutes() {
    use fleet_domain::delivery::ReportClass;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    struct ChildOwner(std::process::Child);
    impl Drop for ChildOwner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for phase in ["before-final", "committed"] {
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = directory.path().canonicalize().unwrap();
        fs::write(root.join("fixture-owner"), b"owned-artifact-report-crash").unwrap();
        let mut child = ChildOwner(
            ProcessCommand::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::artifact_execution_tests::owned_artifact_report_crash_child",
                    "--ignored",
                ])
                .env("FLEET_TEST_ARTIFACT_CRASH_ROOT", &root)
                .env("FLEET_TEST_ARTIFACT_CRASH_PHASE", phase)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !root.join("checkpoint-ready").exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "owned child exited before checkpoint"
            );
            assert!(
                Instant::now() < deadline,
                "owned child checkpoint deadline exceeded"
            );
            thread::sleep(Duration::from_millis(5));
        }
        child.0.kill().unwrap();
        let status = child.0.wait().unwrap();
        assert_eq!(status.signal(), Some(9));
        assert_eq!(fs::read(root.join("execution-marker")).unwrap(), b"1");
        assert_eq!(
            fs::read(root.join("destination")).unwrap(),
            b"committed-value"
        );
        let expected = if phase == "committed" {
            let bytes = fs::read(root.join("expected-final.json")).unwrap();
            fs::remove_file(root.join("destination")).unwrap();
            Some(bytes)
        } else {
            None
        };
        let config = test_agent_config();
        let envelope = test_task_envelope(&config.agent_id);
        let namespace = "c".repeat(64);
        let worker = crash_worker(&root, &config);
        let client = worker.client();
        let before = client
            .pending(16, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        assert_eq!(
            before
                .iter()
                .filter(|p| p.report.class == ReportClass::FinalResult)
                .count(),
            usize::from(expected.is_some())
        );
        recover_interrupted_agent_execution(&client).unwrap();
        let pending = client
            .pending(16, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        let final_report = pending
            .iter()
            .find(|p| p.report.class == ReportClass::FinalResult)
            .unwrap();
        let body: fleet_protocol::delivery_v2::V2FinalResultReportBody =
            serde_json::from_slice(final_report.report.body()).unwrap();
        if let Some(expected) = expected {
            assert_eq!(final_report.report.body(), expected);
            assert_eq!(before, pending);
            assert_eq!(body.status, fleet_protocol::TaskResultStatus::Succeeded);
            assert_eq!(body.artifacts.len(), 1);
            assert_eq!(
                body.artifacts[0].content_bytes.as_deref(),
                Some(b"committed-value".as_slice())
            );
            assert_eq!(
                body.artifacts[0].checksum_sha256,
                format!("{:x}", Sha256::digest(b"committed-value"))
            );
            assert!(!root.join("destination").exists());
        } else {
            assert_eq!(body.status, fleet_protocol::TaskResultStatus::Failed);
            assert_eq!(body.reason, "execution_outcome_unknown");
            assert!(body.artifacts.is_empty());
            assert!(body.output.truncated);
            assert_eq!(
                fs::read(root.join("destination")).unwrap(),
                b"committed-value"
            );
        }
        let task_state = test_task_session_state();
        let session = AgentTaskExecutionSession {
            config: &config,
            controller_public_key: "unused-in-this-test",
            task_state: &task_state,
            journal_client: &client,
            controller_namespace: &namespace,
        };
        run_signed_runbook_task_queue_with_executor(
            &session,
            &envelope,
            artifact_crash_task(&root),
            |_, _| panic!("same envelope must never rerun after process death"),
        )
        .unwrap();
        let after = client
            .pending(16, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        assert_eq!(after, pending);
        for entry in &after {
            let message = agent_journal_report_wire_message(entry, &config, "new-session").unwrap();
            let fleet_protocol::WirePayload::TaskReport(report) = message.payload else {
                panic!("v2 replay")
            };
            assert_eq!(report.body_bytes().unwrap(), entry.report.body());
        }
        assert_eq!(fs::read(root.join("execution-marker")).unwrap(), b"1");
        worker.shutdown().unwrap();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JournalFault {
    Admission,
    ArtifactFinal,
}
struct FaultingJournal {
    inner: SqliteAgentJournal,
    fault: JournalFault,
}
impl fleet_application::delivery::AgentExecutionRepository for FaultingJournal {
    fn find_execution(
        &self,
        key: &fleet_domain::delivery::ReportKey,
    ) -> Result<
        Option<fleet_domain::delivery::ExecutionRecord>,
        fleet_application::delivery::JournalError,
    > {
        fleet_application::delivery::AgentExecutionRepository::find_execution(&self.inner, key)
    }
    fn admit_new_execution(
        &mut self,
        record: &fleet_domain::delivery::ExecutionRecord,
        capacity: JournalCapacity,
        minimum: JournalUsage,
        storage: &dyn fleet_application::storage_admission::NewWorkStorageCheck,
    ) -> Result<
        fleet_application::delivery::ExecutionAdmission,
        fleet_application::delivery::JournalError,
    > {
        if self.fault == JournalFault::Admission {
            return Err(fleet_application::delivery::JournalError::Unavailable);
        }
        fleet_application::delivery::AgentExecutionRepository::admit_new_execution(
            &mut self.inner,
            record,
            capacity,
            minimum,
            storage,
        )
    }

    fn start_new_execution(
        &mut self,
        key: &fleet_domain::delivery::ReportKey,
        storage: &dyn fleet_application::storage_admission::NewWorkStorageCheck,
    ) -> Result<(), fleet_application::delivery::JournalError> {
        fleet_application::delivery::AgentExecutionRepository::start_new_execution(
            &mut self.inner,
            key,
            storage,
        )
    }

    fn admit_execution(
        &mut self,
        record: &fleet_domain::delivery::ExecutionRecord,
        capacity: JournalCapacity,
    ) -> Result<
        fleet_application::delivery::ExecutionAdmission,
        fleet_application::delivery::JournalError,
    > {
        if self.fault == JournalFault::Admission {
            return Err(fleet_application::delivery::JournalError::Unavailable);
        }
        fleet_application::delivery::AgentExecutionRepository::admit_execution(
            &mut self.inner,
            record,
            capacity,
        )
    }
    fn admit_execution_with_report_floor(
        &mut self,
        record: &fleet_domain::delivery::ExecutionRecord,
        capacity: JournalCapacity,
        minimum: JournalUsage,
    ) -> Result<
        fleet_application::delivery::ExecutionAdmission,
        fleet_application::delivery::JournalError,
    > {
        if self.fault == JournalFault::Admission {
            return Err(fleet_application::delivery::JournalError::Unavailable);
        }
        fleet_application::delivery::AgentExecutionRepository::admit_execution_with_report_floor(
            &mut self.inner,
            record,
            capacity,
            minimum,
        )
    }
    fn start_execution(
        &mut self,
        key: &fleet_domain::delivery::ReportKey,
    ) -> Result<(), fleet_application::delivery::JournalError> {
        fleet_application::delivery::AgentExecutionRepository::start_execution(&mut self.inner, key)
    }
    fn interrupted_execution(
        &self,
    ) -> Result<
        Option<fleet_domain::delivery::ExecutionRecord>,
        fleet_application::delivery::JournalError,
    > {
        fleet_application::delivery::AgentExecutionRepository::interrupted_execution(&self.inner)
    }
}
impl fleet_application::delivery::AgentReportRepository for FaultingJournal {
    fn append(
        &mut self,
        report: &fleet_application::delivery::JournalReport,
        capacity: JournalCapacity,
    ) -> Result<
        fleet_application::delivery::AppendReportOutcome,
        fleet_application::delivery::JournalError,
    > {
        if self.fault == JournalFault::ArtifactFinal
            && report.class == fleet_domain::delivery::ReportClass::FinalResult
        {
            return Err(fleet_application::delivery::JournalError::Unavailable);
        }
        fleet_application::delivery::AgentReportRepository::append(
            &mut self.inner,
            report,
            capacity,
        )
    }
    fn pending(
        &self,
        count: u32,
        bytes: u64,
    ) -> Result<
        Vec<fleet_application::delivery::PendingReport>,
        fleet_application::delivery::JournalError,
    > {
        fleet_application::delivery::AgentReportRepository::pending(&self.inner, count, bytes)
    }
    fn acknowledge(
        &mut self,
        key: &fleet_domain::delivery::ReportKey,
        digest: fleet_domain::delivery::ReportDigest,
    ) -> Result<bool, fleet_application::delivery::JournalError> {
        fleet_application::delivery::AgentReportRepository::acknowledge(
            &mut self.inner,
            key,
            digest,
        )
    }
}

#[test]
fn ordinary_artifact_storage_port_failure_preserves_host_and_reports_unknown_without_rerun() {
    use fleet_domain::delivery::ReportClass;
    for fault in [JournalFault::Admission, JournalFault::ArtifactFinal] {
        let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
        fixture.worker.take().unwrap().shutdown().unwrap();
        let repository = FaultingJournal {
            inner: SqliteAgentJournal::open(
                &fixture.root.join("journal.sqlite3"),
                &fixture.namespace,
                &fixture.config.agent_id,
            )
            .unwrap(),
            fault,
        };
        let worker = JournalWorker::spawn(
            repository,
            fixture.capacity,
            JournalWorkerLimits::new(
                16,
                AGENT_JOURNAL_MAX_BYTES,
                AGENT_JOURNAL_WORKER_REQUEST_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        fixture.client = worker.client();
        fixture.worker = Some(worker);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result = run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            fixture.task_with_contents(&["value"]),
            |plan, options| {
                calls.fetch_add(1, Ordering::SeqCst);
                fleet_runner::execute_runbook_execution_plan(plan, options)
            },
        );
        assert!(result.is_err());
        let before = fixture
            .client
            .pending(16, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        assert!(
            before
                .iter()
                .all(|p| p.report.class != ReportClass::FinalResult)
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            usize::from(fault == JournalFault::ArtifactFinal)
        );
        if fault == JournalFault::Admission {
            assert!(!fixture.root.join("config0.conf").exists());
            assert!(before.is_empty());
        } else {
            assert_eq!(
                fs::read(fixture.root.join("config0.conf")).unwrap(),
                b"value"
            );
            let interrupted = fixture
                .client
                .interrupted()
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap()
                .unwrap();
            assert_eq!(interrupted.snapshot().stdout_chunks, 1);
            let prefix: Vec<_> = before
                .iter()
                .filter(|p| p.report.class == ReportClass::Output)
                .cloned()
                .collect();
            assert_eq!(prefix.len(), 1);
            fixture.reopen();
            recover_interrupted_agent_execution(&fixture.client).unwrap();
            let after = fixture
                .client
                .pending(16, AGENT_REPORT_BATCH_BYTES)
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap();
            assert_eq!(
                after
                    .iter()
                    .filter(|p| p.report.class == ReportClass::Output)
                    .cloned()
                    .collect::<Vec<_>>(),
                prefix
            );
            let result = after
                .iter()
                .find(|p| p.report.class == ReportClass::FinalResult)
                .unwrap();
            let body: fleet_protocol::delivery_v2::V2FinalResultReportBody =
                serde_json::from_slice(result.report.body()).unwrap();
            assert_eq!(body.status, fleet_protocol::TaskResultStatus::Failed);
            assert_eq!(body.reason, "execution_outcome_unknown");
            assert_eq!(body.output.stdout_chunks, 1);
            assert!(body.output.truncated);
            assert!(body.artifacts.is_empty());
            run_signed_runbook_task_queue_with_executor(
                &fixture.session(),
                &fixture.envelope,
                fixture.task_with_contents(&["value"]),
                |_, _| panic!("storage failure cannot authorize rerun"),
            )
            .unwrap();
            assert_eq!(
                fs::read(fixture.root.join("config0.conf")).unwrap(),
                b"value"
            );
        }
    }
}

#[test]
fn ordinary_artifact_count_quota_rejects_before_host_and_preserves_old_reports() {
    use fleet_application::delivery::JournalReport;
    use fleet_domain::delivery::{ReportClass, ReportKey};
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    fixture.worker.take().unwrap().shutdown().unwrap();
    fixture.capacity = JournalCapacity::new(
        JournalUsage {
            reports: 5,
            bytes: AGENT_JOURNAL_MAX_BYTES,
        },
        JournalUsage {
            reports: 4,
            bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES,
        },
    )
    .unwrap();
    let worker = JournalWorker::spawn(
        SqliteAgentJournal::open(
            &fixture.root.join("journal.sqlite3"),
            &fixture.namespace,
            &fixture.config.agent_id,
        )
        .unwrap(),
        fixture.capacity,
        JournalWorkerLimits::new(
            16,
            AGENT_JOURNAL_MAX_BYTES,
            AGENT_JOURNAL_WORKER_REQUEST_BYTES,
        )
        .unwrap(),
    )
    .unwrap();
    fixture.client = worker.client();
    fixture.worker = Some(worker);
    for id in ["retained-job-1", "retained-job-2"] {
        let report = JournalReport::new(
            ReportKey::new(
                &fixture.namespace,
                &fixture.config.agent_id,
                id,
                "retained-task",
                "final-result",
            )
            .unwrap(),
            ReportClass::FinalResult,
            serde_json::to_vec(&AgentTaskResultReport::new(
                -1,
                fleet_protocol::TaskResultStatus::Failed,
                "fixture",
            ))
            .unwrap(),
        )
        .unwrap();
        fixture
            .client
            .append(&report)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
    }
    let before = fixture
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert_eq!(before.len(), 2);
    assert!(
        run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            fixture.task_with_contents(&["value"]),
            |_, _| panic!("count quota must prevent all host effects")
        )
        .is_err()
    );
    assert!(!fixture.root.join("config0.conf").exists());
    fixture.reopen();
    assert_eq!(
        fixture
            .client
            .pending(16, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap(),
        before
    );
}

#[test]
fn ordinary_artifact_preflight_failure_keeps_consumed_nonce_across_guard_reopen() {
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    fixture.config.controller_fingerprint = keys.fingerprint.clone();
    fixture.config.replay_store_path = fixture.root.join("task_nonces.log");
    fixture.task_state.replay_guard = Arc::new(Mutex::new(
        agent_nonce_replay_guard(&fixture.config).unwrap(),
    ));
    let task = fleet_protocol::TaskWire::RunbookExecution(
        fixture.task_with_contents(&[&"x".repeat(1_100_000)]),
    );
    let envelope = super::secret_execution_tests::signed_full_task_envelope(
        &fixture.config.agent_id,
        "ordinary-preflight-nonce",
        &keys.private_key_hex,
        &task,
    );
    let wire = fleet_protocol::SignedTaskEnvelopeWire {
        job_id: envelope.job_id.as_str().into(),
        task_id: envelope.task_id.as_str().into(),
        target_agent_id: envelope.target_agent_id.as_str().into(),
        issued_at_ms: system_time_to_millis(envelope.issued_at),
        expires_at_ms: system_time_to_millis(envelope.expires_at.as_system_time()),
        nonce: envelope.nonce.as_str().into(),
        payload_hash: envelope.payload_hash.clone(),
        signature: envelope.signature.as_ref().unwrap().as_str().into(),
    };
    let mut session = fixture.session();
    session.controller_public_key = &keys.public_key_hex;
    assert!(handle_task_assignment_with_queue(&session, wire.clone(), task.clone()).is_err());
    assert!(!fixture.root.join("config0.conf").exists());
    let mut reopened = agent_nonce_replay_guard(&fixture.config).unwrap();
    assert_eq!(
        reopened.accept_once(envelope.nonce.as_str()),
        Err(fleet_runner::RunnerError::ReplayedNonce)
    );
    handle_task_assignment_with_queue(&session, wire, task).unwrap();
    let reports = fixture
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].report.key.parts()[4], "task-rejected");
    let body: serde_json::Value = serde_json::from_slice(reports[0].report.body()).unwrap();
    assert_eq!(
        body["reason_code"],
        serde_json::to_value(fleet_protocol::TaskRejectionReasonCode::Replay).unwrap()
    );
    assert!(
        fixture
            .client
            .interrupted()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .is_none()
    );
    assert!(!fixture.root.join("config0.conf").exists());
}

#[test]
fn ordinary_artifact_known_report_count_must_fit_before_any_host_effect() {
    use fleet_application::delivery::JournalReport;
    use fleet_domain::delivery::{ReportClass, ReportKey};
    for retained in [false, true] {
        let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
        fixture.worker.take().unwrap().shutdown().unwrap();
        fixture.capacity = JournalCapacity::new(
            JournalUsage {
                reports: 7,
                bytes: AGENT_JOURNAL_MAX_BYTES,
            },
            JournalUsage {
                reports: 4,
                bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES,
            },
        )
        .unwrap();
        let worker = JournalWorker::spawn(
            SqliteAgentJournal::open(
                &fixture.root.join("journal.sqlite3"),
                &fixture.namespace,
                &fixture.config.agent_id,
            )
            .unwrap(),
            fixture.capacity,
            JournalWorkerLimits::new(
                16,
                AGENT_JOURNAL_MAX_BYTES,
                AGENT_JOURNAL_WORKER_REQUEST_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        fixture.client = worker.client();
        fixture.worker = Some(worker);
        if retained {
            let report = JournalReport::new(
                ReportKey::new(
                    &fixture.namespace,
                    &fixture.config.agent_id,
                    "retained-job",
                    "retained-task",
                    "final-result",
                )
                .unwrap(),
                ReportClass::FinalResult,
                serde_json::to_vec(&AgentTaskResultReport::new(
                    -1,
                    fleet_protocol::TaskResultStatus::Failed,
                    "fixture",
                ))
                .unwrap(),
            )
            .unwrap();
            fixture
                .client
                .append(&report)
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap();
        }
        let before = fixture
            .client
            .pending(16, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result = run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            fixture.task_with_contents(&["value"]),
            |plan, options| {
                calls.fetch_add(1, Ordering::SeqCst);
                fleet_runner::execute_runbook_execution_plan(plan, options)
            },
        );
        if retained {
            assert!(result.is_err());
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "known summary headroom must be checked before host effects"
            );
            assert!(!fixture.root.join("config0.conf").exists());
            fixture.reopen();
            assert_eq!(
                fixture
                    .client
                    .pending(16, AGENT_REPORT_BATCH_BYTES)
                    .unwrap()
                    .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                    .unwrap(),
                before
            );
        } else {
            result.unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                fs::read(fixture.root.join("config0.conf")).unwrap(),
                b"value"
            );
        }
    }
}

#[test]
fn ordinary_artifact_known_summary_bytes_must_fit_before_any_host_effect() {
    use fleet_application::delivery::JournalReport;
    use fleet_domain::delivery::ReportClass;
    let baseline = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    run_signed_runbook_task_queue_with_executor(
        &baseline.session(),
        &baseline.envelope,
        baseline.task_with_contents(&["value"]),
        fleet_runner::execute_runbook_execution_plan,
    )
    .unwrap();
    let reports = baseline
        .client
        .pending(16, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let mut candidate = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let mut required =
        agent_task_execution_record(&candidate.namespace, &candidate.config, &candidate.envelope)
            .unwrap()
            .accounted_bytes();
    for entry in reports
        .iter()
        .filter(|p| p.report.class != ReportClass::FinalResult)
    {
        let mut body: serde_json::Value = serde_json::from_slice(entry.report.body()).unwrap();
        if entry.report.class == ReportClass::Output {
            body["data"] = body["data"]
                .as_str()
                .unwrap()
                .replace(
                    baseline.root.to_str().unwrap(),
                    candidate.root.to_str().unwrap(),
                )
                .into();
        }
        required += JournalReport::new(
            entry.report.key.clone(),
            entry.report.class,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap()
        .accounted_bytes();
    }
    candidate.worker.take().unwrap().shutdown().unwrap();
    candidate.capacity = JournalCapacity::new(
        JournalUsage {
            reports: AGENT_JOURNAL_MAX_REPORTS,
            bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES + required - 1,
        },
        JournalUsage {
            reports: 4,
            bytes: AGENT_JOURNAL_FINAL_RESERVE_BYTES,
        },
    )
    .unwrap();
    let worker = JournalWorker::spawn(
        SqliteAgentJournal::open(
            &candidate.root.join("journal.sqlite3"),
            &candidate.namespace,
            &candidate.config.agent_id,
        )
        .unwrap(),
        candidate.capacity,
        JournalWorkerLimits::new(
            16,
            AGENT_JOURNAL_MAX_BYTES,
            AGENT_JOURNAL_WORKER_REQUEST_BYTES,
        )
        .unwrap(),
    )
    .unwrap();
    candidate.client = worker.client();
    candidate.worker = Some(worker);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let result = run_signed_runbook_task_queue_with_executor(
        &candidate.session(),
        &candidate.envelope,
        candidate.task_with_contents(&["value"]),
        |plan, options| {
            calls.fetch_add(1, Ordering::SeqCst);
            fleet_runner::execute_runbook_execution_plan(plan, options)
        },
    );
    assert!(result.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "known encoded summary bytes must fit before effects"
    );
    assert!(!candidate.root.join("config0.conf").exists());
}
