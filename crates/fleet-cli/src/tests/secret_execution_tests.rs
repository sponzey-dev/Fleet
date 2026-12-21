// Durable secret Runbook boundaries under the existing test owner.
use super::*;
use fleet_agent::journal_worker::{JournalClient, JournalWorker, JournalWorkerLimits};
use fleet_domain::delivery::{ExecutionPhase, JournalCapacity, JournalUsage, ReportClass};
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
            "secret-execution-{}",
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
    fn task(&self) -> fleet_protocol::RunbookExecutionTaskWire {
        fleet_protocol::RunbookExecutionTaskWire {
                runbook_document: "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: private-template\nselector: role=web\nsteps:\n  - id: private\n    file.template:\n      dest: /private-test-only/secret.conf\n      content: token={{ token }}\n      secretRefs: token=secret://fixture/token\n".to_owned(),
                timeout_ms: 5000, confirmed_high_risk: true }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.worker.take().unwrap().shutdown().unwrap();
        fs::remove_dir_all(&self.root).unwrap();
    }
}
fn execute_fake(
    plan: &fleet_runner::RunbookExecutionPlan,
    options: fleet_runner::RunbookExecutionOptions,
) -> Result<fleet_runner::RunbookExecutionReport, fleet_runner::RunnerError> {
    fleet_runner::execute_runbook_execution_plan_with(
        plan,
        options,
        |_, _| panic!("no commands"),
        |spec| {
            Ok(fleet_runner::FileCopyResult {
                changed: true,
                before_checksum: None,
                after_checksum: "a".repeat(64),
                bytes_written: spec.content.len(),
                audit_metadata: "safe".to_owned(),
                atomic: true,
            })
        },
    )
}

#[test]
fn secret_execution_preparation_follows_durable_start_and_duplicate_does_nothing() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let mut preparations = 0;
    let mut phases = Vec::new();
    let mut started_before_preparation = false;
    for _ in 0..2 {
        run_signed_runbook_task_queue_with_preparer(
            &fixture.session(),
            &fixture.envelope,
            fixture.task(),
            |runbook, manager| {
                preparations += 1;
                started_before_preparation = fixture
                    .client
                    .pending(32, AGENT_REPORT_BATCH_BYTES)
                    .unwrap()
                    .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                    .unwrap()
                    .iter()
                    .any(|entry| entry.report.key.parts()[4] == "task-started");
                phases.push(
                    fixture
                        .client
                        .interrupted()
                        .unwrap()
                        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                        .unwrap()
                        .map(|r| r.snapshot().phase),
                );
                fleet_runner::build_runbook_execution_plan_with_secret_resolver(
                    runbook,
                    manager,
                    |_| Ok("sensitive-admission-fixture".to_owned()),
                )
            },
            execute_fake,
        )
        .unwrap();
    }
    assert_eq!(preparations, 1);
    assert_eq!(phases, vec![Some(ExecutionPhase::StartIntent)]);
    assert!(
        started_before_preparation,
        "provider latency must not delay durable lifecycle reporting"
    );
    let pending = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let final_report = pending
        .iter()
        .find(|r| r.report.class == ReportClass::FinalResult)
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(final_report.report.body()).unwrap();
    assert_eq!(body["artifacts"].as_array().unwrap().len(), 1);
    assert!(body["artifacts"][0].get("content_bytes").is_none());
    assert!(
        !String::from_utf8_lossy(final_report.report.body())
            .contains("sensitive-admission-fixture")
    );
}

#[test]
fn secret_execution_reservation_failure_prevents_preparation_and_host_effects() {
    let fixture = Fixture::new(1);
    let mut preparations = 0;
    let result = run_signed_runbook_task_queue_with_preparer(
        &fixture.session(),
        &fixture.envelope,
        fixture.task(),
        |_, _| {
            preparations += 1;
            Err(fleet_runner::PrimitiveError::TemplateRender(
                "not reached".to_owned(),
            ))
        },
        |_, _| panic!("no host effects"),
    );
    assert!(result.is_err());
    assert_eq!(preparations, 0);
}

#[test]
fn secret_execution_metadata_oversize_is_rejected_before_preparation() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let mut task = fixture.task();
    task.runbook_document = task.runbook_document.replace(
        "/private-test-only/secret.conf",
        &format!(
            "/{}",
            "d".repeat(fleet_domain::secret_preparation::SECRET_MAX_FINAL_BODY_BYTES)
        ),
    );
    let mut preparations = 0;
    let result = run_signed_runbook_task_queue_with_preparer(
        &fixture.session(),
        &fixture.envelope,
        task,
        |_, _| {
            preparations += 1;
            Err(fleet_runner::PrimitiveError::TemplateRender(
                "not reached".to_owned(),
            ))
        },
        |_, _| panic!("no host effects"),
    );
    assert!(result.is_err());
    assert_eq!(preparations, 0);
}

#[test]
fn secret_execution_partial_failure_journals_metadata_and_safe_reason_without_rerun() {
    for published_unknown in [false, true] {
        let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
        let mut task = fixture.task();
        if !published_unknown {
            task.runbook_document.push_str("  - id: later\n    file.copy:\n      dest: /private-test-only/later.conf\n      content: public\n");
        }
        let mut copies = 0;
        run_signed_runbook_task_queue_with_preparer(&fixture.session(), &fixture.envelope, task.clone(),
            |runbook, manager| fleet_runner::build_runbook_execution_plan_with_secret_resolver(runbook, manager,
                |_| Ok("partial-final-secret-fixture".to_owned())),
            |plan, options| fleet_runner::execute_runbook_execution_plan_with(plan, options,
                |_, _| panic!("no command"), |spec| {
                    copies += 1;
                    if published_unknown {
                        Err(fleet_runner::PrimitiveError::SensitiveFile(fleet_runner::sensitive_file::SensitiveFileError::PublishedDurabilityUnknown))
                    } else if copies == 1 {
                        Ok(fleet_runner::FileCopyResult { changed: true, before_checksum: None,
                            after_checksum: "a".repeat(64), bytes_written: spec.content.len(),
                            audit_metadata: "safe".to_owned(), atomic: true })
                    } else { Err(fleet_runner::PrimitiveError::Io("partial-final-secret-fixture".to_owned())) }
                })).unwrap();
        run_signed_runbook_task_queue_with_preparer(
            &fixture.session(),
            &fixture.envelope,
            task,
            |_, _| panic!("no requery"),
            |_, _| panic!("no rerun"),
        )
        .unwrap();
        assert_eq!(copies, if published_unknown { 1 } else { 2 });
        let pending = fixture
            .client
            .pending(32, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        let final_report = pending
            .iter()
            .find(|entry| entry.report.class == ReportClass::FinalResult)
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(final_report.report.body()).unwrap();
        assert_eq!(body["status"], "failed");
        assert_eq!(body["artifacts"].as_array().unwrap().len(), 1);
        assert!(body["artifacts"][0].get("content_bytes").is_none());
        assert_eq!(
            body["reason"],
            if published_unknown {
                "sensitive file published; durability unconfirmed"
            } else {
                "runbook primitive failed"
            }
        );
        assert!(pending.iter().all(|entry| {
            !String::from_utf8_lossy(entry.report.body()).contains("partial-final-secret-fixture")
        }));
    }
}

#[test]
fn secret_execution_invalid_artifact_step_id_is_rejected_before_preparation() {
    for (length, expected_preparations) in [(247, 1), (248, 0)] {
        let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
        let mut task = fixture.task();
        task.runbook_document = task
            .runbook_document
            .replace("id: private", &format!("id: {}", "s".repeat(length)));
        let mut preparations = 0;
        let result = run_signed_runbook_task_queue_with_preparer(
            &fixture.session(),
            &fixture.envelope,
            task,
            |_, _| {
                preparations += 1;
                Err(fleet_runner::PrimitiveError::TemplateRender(
                    "controlled failure".to_owned(),
                ))
            },
            |_, _| panic!("no host effects"),
        );
        assert_eq!(result.is_err(), expected_preparations == 0);
        assert_eq!(preparations, expected_preparations);
    }
}

#[test]
fn secret_execution_rejects_signed_runbook_document_substitution_before_admission() {
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    fixture.config.controller_fingerprint = keys.fingerprint.clone();
    let mut task = fixture.task();
    let envelope = signed_full_task_envelope(
        &fixture.config.agent_id,
        "nonce-secret-body-binding",
        &keys.private_key_hex,
        &fleet_protocol::TaskWire::RunbookExecution(task.clone()),
    );
    let wire = fleet_protocol::SignedTaskEnvelopeWire {
        job_id: envelope.job_id.as_str().to_owned(),
        task_id: envelope.task_id.as_str().to_owned(),
        target_agent_id: envelope.target_agent_id.as_str().to_owned(),
        issued_at_ms: system_time_to_millis(envelope.issued_at),
        expires_at_ms: system_time_to_millis(envelope.expires_at.as_system_time()),
        nonce: envelope.nonce.as_str().to_owned(),
        payload_hash: envelope.payload_hash.clone(),
        signature: envelope.signature.as_ref().unwrap().as_str().to_owned(),
    };
    task.runbook_document = task
        .runbook_document
        .replace("token={{ token }}", "substituted={{ token }}");
    let mut session = fixture.session();
    session.controller_public_key = &keys.public_key_hex;
    handle_task_assignment_with_queue(
        &session,
        wire,
        fleet_protocol::TaskWire::RunbookExecution(task),
    )
    .unwrap();
    let pending = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert!(
        pending
            .iter()
            .any(|entry| entry.report.key.parts()[4] == "task-rejected")
    );
    assert!(
        pending
            .iter()
            .all(|entry| entry.report.class == ReportClass::Lifecycle)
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
fn legacy_task_signature_is_rejected_even_with_valid_ed25519() {
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let task = fixture.task();
    let now = SystemTime::now();
    let envelope = signed_test_task_envelope(
        &fixture.config.agent_id,
        "legacy-nonce",
        &format!(
            "runbook:0:{}:{}",
            fixture.config.agent_id, task.runbook_document
        ),
        &keys.private_key_hex,
        now - Duration::from_secs(1),
        now + Duration::from_secs(60),
    );
    assert!(fleet_runner::ControllerSigningMaterialVerifier::verify(
        &ControllerSignatureVerifier,
        &keys.public_key_hex,
        &envelope.payload_hash,
        envelope.signature.as_ref().unwrap().as_str()
    ));
    assert!(!task_assignment_matches_signature(
        &envelope,
        &fleet_protocol::TaskWire::RunbookExecution(task)
    ));
}

#[test]
fn secret_execution_logical_final_reserve_shortage_prevents_preparation() {
    let fixture = Fixture::with_capacity(
        AGENT_JOURNAL_WORKER_REQUEST_BYTES,
        AGENT_JOURNAL_FINAL_RESERVE_BYTES + 1,
    );
    let result = run_signed_runbook_task_queue_with_preparer(
        &fixture.session(),
        &fixture.envelope,
        fixture.task(),
        |_, _| panic!("no provider before final reserve"),
        |_, _| panic!("no host effects"),
    );
    assert!(result.is_err());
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
fn secret_execution_metadata_bytes_ids_and_digest_survive_reopen() {
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    run_signed_runbook_task_queue_with_preparer(
        &fixture.session(),
        &fixture.envelope,
        fixture.task(),
        |runbook, manager| {
            fleet_runner::build_runbook_execution_plan_with_secret_resolver(
                runbook,
                manager,
                |_| Ok("sensitive-reopen-fixture".to_owned()),
            )
        },
        execute_fake,
    )
    .unwrap();
    let pending = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let expected = pending
        .iter()
        .find(|p| p.report.class == ReportClass::FinalResult)
        .unwrap()
        .clone();
    fixture.reopen();
    run_signed_runbook_task_queue_with_preparer(
        &fixture.session(),
        &fixture.envelope,
        fixture.task(),
        |_, _| panic!("reopen redelivery must not requery"),
        |_, _| panic!("no rerun"),
    )
    .unwrap();
    let pending = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert!(pending.iter().any(|actual| actual == &expected));
    assert_eq!(
        fixture
            .client
            .append(&expected.report)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap(),
        fleet_application::delivery::AppendReportOutcome::Duplicate
    );
    assert!(
        fixture
            .outbound
            .lock()
            .unwrap()
            .remove_pending_report()
            .is_none()
    );
    let wire =
        agent_journal_report_wire_message(&expected, &fixture.config, "secret-reconnect").unwrap();
    let encoded = fleet_protocol::encode_message(&wire).unwrap();
    assert!(!encoded.contains("sensitive-reopen-fixture"));

    use fleet_protocol::receipt::{
        ReportDispositionWire, ReportReceiptStatementWire, SignedReportReceiptWire,
    };
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    let mut config = fixture.config.clone();
    config.controller_fingerprint = keys.fingerprint.clone();
    let mut delivery = AgentJournalReportDelivery::new(
        fixture.client.clone(),
        ControllerDeliveryIdentity {
            namespace: fixture.namespace.clone(),
            store_epoch: "b".repeat(64),
        },
    );
    delivery.pending_scan = Some(
        fixture
            .client
            .pending(32, AGENT_REPORT_BATCH_BYTES)
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    while delivery.pending_scan.is_some() && Instant::now() < deadline {
        delivery.poll_pending_scan().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let [_, agent, job, task, report] = expected.report.key.parts();
    let statement = ReportReceiptStatementWire {
        controller_namespace: fixture.namespace.clone(),
        store_epoch: "b".repeat(64),
        agent_id: agent.to_owned(),
        job_id: job.to_owned(),
        task_id: task.to_owned(),
        report_id: report.to_owned(),
        digest_hex: expected
            .digest
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        signed_at_ms: epoch_millis() as u64,
        disposition: ReportDispositionWire::Stored,
        signing_key_fingerprint: keys.fingerprint.clone(),
    };
    let receipt = SignedReportReceiptWire {
        signature_hex: fleet_core::sign_challenge(
            &keys.private_key_hex,
            &statement.signing_preimage().unwrap(),
        )
        .unwrap(),
        statement,
    };
    let mut stale = receipt.clone();
    stale.statement.store_epoch = "c".repeat(64);
    stale.signature_hex = fleet_core::sign_challenge(
        &keys.private_key_hex,
        &stale.statement.signing_preimage().unwrap(),
    )
    .unwrap();
    let stale_message = fleet_protocol::WireMessage::new(
        "stale-metadata-receipt",
        "secret-reconnect",
        Some(config.agent_id.clone()),
        epoch_millis() as u64,
        fleet_protocol::WirePayload::ReportReceipt(stale.clone()),
    );
    let _ = delivery.handle_receipt(
        &stale_message,
        &stale,
        &config,
        &keys.public_key_hex,
        "secret-reconnect",
        &fixture.task_state,
    );
    assert!(
        fixture
            .client
            .pending(32, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .iter()
            .any(|p| p.report.key == expected.report.key)
    );
    let message = fleet_protocol::WireMessage::new(
        "metadata-receipt",
        "secret-reconnect",
        Some(config.agent_id.clone()),
        epoch_millis() as u64,
        fleet_protocol::WirePayload::ReportReceipt(receipt.clone()),
    );
    delivery
        .handle_receipt(
            &message,
            &receipt,
            &config,
            &keys.public_key_hex,
            "secret-reconnect",
            &fixture.task_state,
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while delivery.pending.contains_key(&expected.report.key) && Instant::now() < deadline {
        delivery.poll_acknowledgements().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!delivery.pending.contains_key(&expected.report.key));
    let remaining = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert!(
        !remaining
            .iter()
            .any(|entry| entry.report.key == expected.report.key)
    );
    assert!(
        remaining
            .iter()
            .any(|entry| entry.report.class == ReportClass::Output)
    );
}

pub(super) fn signed_full_task_envelope(
    agent_id: &str,
    nonce: &str,
    private_key: &str,
    task: &fleet_protocol::TaskWire,
) -> fleet_domain::TaskEnvelope {
    use fleet_domain::TaskSigningInput;
    let now = SystemTime::now();
    let mut envelope = signed_test_task_envelope(
        agent_id,
        nonce,
        "unused",
        private_key,
        now - Duration::from_secs(1),
        now + Duration::from_secs(60),
    );
    let input = match task {
        fleet_protocol::TaskWire::Command(task) => TaskSigningInput::Command {
            program: &task.program,
            args: &task.args,
            timeout: Duration::from_millis(task.timeout_ms),
            max_output_bytes: task.max_output_bytes,
        },
        fleet_protocol::TaskWire::DriftCheck(task) => TaskSigningInput::DriftCheck {
            policy_document: &task.policy_document,
        },
        fleet_protocol::TaskWire::RunbookExecution(task) => TaskSigningInput::RunbookExecution {
            runbook_document: &task.runbook_document,
            timeout: Duration::from_millis(task.timeout_ms),
            confirmed_high_risk: task.confirmed_high_risk,
        },
    };
    envelope.payload_hash = fleet_domain::task_signing_payload(&envelope, input).unwrap();
    envelope.signature = Some(
        fleet_domain::TaskSignature::new(
            fleet_core::sign_challenge(private_key, &envelope.payload_hash).unwrap(),
        )
        .unwrap(),
    );
    envelope
}

#[test]
fn full_task_signature_binds_context_and_all_execution_inputs() {
    use fleet_protocol::{CommandTaskWire, DriftCheckTaskWire, RunbookExecutionTaskWire, TaskWire};
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    let tasks = [
        TaskWire::Command(CommandTaskWire {
            program: "printf".into(),
            args: vec!["a\u{1f}b".into(), "한글:,+".into(), "".into()],
            timeout_ms: 1000,
            max_output_bytes: 4096,
        }),
        TaskWire::DriftCheck(DriftCheckTaskWire {
            policy_document: "approved-policy".into(),
        }),
        TaskWire::RunbookExecution(RunbookExecutionTaskWire {
            runbook_document: "approved-document".into(),
            timeout_ms: 2000,
            confirmed_high_risk: true,
        }),
    ];
    for task in &tasks {
        let envelope =
            signed_full_task_envelope("agent-a", "original-nonce", &keys.private_key_hex, task);
        assert!(task_assignment_matches_signature(&envelope, task));
        assert!(fleet_runner::ControllerSigningMaterialVerifier::verify(
            &ControllerSignatureVerifier,
            &keys.public_key_hex,
            &envelope.payload_hash,
            envelope.signature.as_ref().unwrap().as_str()
        ));
        let mut mutations = Vec::new();
        let mut changed = envelope.clone();
        changed.job_id = fleet_domain::JobId::new("substituted-job").unwrap();
        mutations.push(changed);
        let mut changed = envelope.clone();
        changed.task_id = fleet_domain::TaskId::new("substituted-task").unwrap();
        mutations.push(changed);
        let mut changed = envelope.clone();
        changed.target_agent_id = fleet_domain::AgentId::new("agent-b").unwrap();
        mutations.push(changed);
        let mut changed = envelope.clone();
        changed.issued_at += Duration::from_millis(1);
        mutations.push(changed);
        let mut changed = envelope.clone();
        changed.expires_at = fleet_domain::TaskExpiry::new(
            changed.expires_at.as_system_time() + Duration::from_millis(1),
        );
        mutations.push(changed);
        let mut changed = envelope.clone();
        changed.nonce = fleet_domain::TaskNonce::new("substituted-nonce").unwrap();
        mutations.push(changed);
        for changed in mutations {
            assert!(!task_assignment_matches_signature(&changed, task));
        }
        for other_kind in &tasks {
            if other_kind != task {
                assert!(!task_assignment_matches_signature(&envelope, other_kind));
            }
        }
        let mut changed_tasks = Vec::new();
        match task {
            TaskWire::Command(command) => {
                let mut changed = command.clone();
                changed.program.push_str("-other");
                changed_tasks.push(TaskWire::Command(changed));
                let mut changed = command.clone();
                changed.args[0] = "other".into();
                changed_tasks.push(TaskWire::Command(changed));
                let mut changed = command.clone();
                changed.args = vec!["a".into(), "b\u{1f}한글:,+".into(), "".into()];
                changed_tasks.push(TaskWire::Command(changed));
                let mut changed = command.clone();
                changed.timeout_ms += 1;
                changed_tasks.push(TaskWire::Command(changed));
                let mut changed = command.clone();
                changed.max_output_bytes += 1;
                changed_tasks.push(TaskWire::Command(changed));
            }
            TaskWire::DriftCheck(drift) => {
                let mut changed = drift.clone();
                changed.policy_document.push_str("-other");
                changed_tasks.push(TaskWire::DriftCheck(changed));
            }
            TaskWire::RunbookExecution(runbook) => {
                let mut changed = runbook.clone();
                changed.runbook_document.push_str("-other");
                changed_tasks.push(TaskWire::RunbookExecution(changed));
                let mut changed = runbook.clone();
                changed.timeout_ms += 1;
                changed_tasks.push(TaskWire::RunbookExecution(changed));
                let mut changed = runbook.clone();
                changed.confirmed_high_risk = false;
                changed_tasks.push(TaskWire::RunbookExecution(changed));
            }
        }
        for changed in changed_tasks {
            assert!(!task_assignment_matches_signature(&envelope, &changed));
        }
        let mut forged = envelope.clone();
        forged.payload_hash.push_str("forged");
        assert!(!fleet_runner::ControllerSigningMaterialVerifier::verify(
            &ControllerSignatureVerifier,
            &keys.public_key_hex,
            &forged.payload_hash,
            forged.signature.as_ref().unwrap().as_str()
        ));
    }
}

#[test]
fn full_task_nonce_mutation_is_rejected_before_durable_admission() {
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    fixture.config.controller_fingerprint = keys.fingerprint.clone();
    let task = fleet_protocol::TaskWire::RunbookExecution(fixture.task());
    let mut envelope = signed_full_task_envelope(
        &fixture.config.agent_id,
        "nonce-bound",
        &keys.private_key_hex,
        &task,
    );
    envelope.nonce = fleet_domain::TaskNonce::new("nonce-substituted").unwrap();
    let wire = fleet_protocol::SignedTaskEnvelopeWire {
        job_id: envelope.job_id.as_str().into(),
        task_id: envelope.task_id.as_str().into(),
        target_agent_id: envelope.target_agent_id.as_str().into(),
        issued_at_ms: system_time_to_millis(envelope.issued_at),
        expires_at_ms: system_time_to_millis(envelope.expires_at.as_system_time()),
        nonce: envelope.nonce.as_str().into(),
        payload_hash: envelope.payload_hash,
        signature: envelope.signature.unwrap().as_str().into(),
    };
    let mut session = fixture.session();
    session.controller_public_key = &keys.public_key_hex;
    handle_task_assignment_with_queue(&session, wire, task).unwrap();
    let reports = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].report.key.parts()[4], "task-rejected");
    let body: serde_json::Value = serde_json::from_slice(reports[0].report.body()).unwrap();
    assert_eq!(body["reason_code"], "invalid_signature");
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
fn agent_start_accepts_bootstrap_only_openbao_config_path() {
    let cli = Cli::try_parse_from([
        "fleet",
        "agent",
        "start",
        "--data-dir",
        "/unused/agent",
        "--openbao-config",
        "/unused/provider.json",
    ])
    .expect("provider is configured at process bootstrap");
    assert!(matches!(
        cli.command,
        Command::Agent(AgentCommand {
            command: AgentSubcommand::Start { .. }
        })
    ));
}

#[test]
#[ignore = "requires the owned HTTPS OpenBao fixture with explicitly renewed AppRole credentials"]
fn persistent_openbao_preparation_reaches_executor_without_persisting_values() {
    use std::os::unix::fs::MetadataExt;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/openbao-rehearsal")
        .canonicalize()
        .unwrap();
    let path = root.join("provider/provisioning.json");
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .unwrap();
    let metadata = file.metadata().unwrap();
    assert!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o7777 == 0o600
    );
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(16385).read_to_end(&mut bytes).unwrap();
    assert!(bytes.len() <= 16384);
    #[derive(serde::Deserialize)]
    struct Expected {
        expected_token: zeroize::Zeroizing<String>,
    }
    let expected: Expected = serde_json::from_slice(&bytes).unwrap();
    drop(bytes);
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    fixture.task_state.secret_provider = Some(Arc::new(
        fleet_agent::openbao_bootstrap::OpenBaoBootstrap::load(
            &root.join("provider/agent-a-config.json"),
        )
        .unwrap(),
    ));
    let destination = fixture.root.join("actual-private-value");
    let mut task = fixture.task();
    task.runbook_document = task.runbook_document.replace(
        "/private-test-only/secret.conf",
        destination.to_str().unwrap(),
    );
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    fixture.envelope = signed_full_task_envelope(
        &fixture.config.agent_id,
        "actual-provider-preparation",
        &keys.private_key_hex,
        &fleet_protocol::TaskWire::RunbookExecution(task.clone()),
    );
    let mut executions = 0;
    run_signed_runbook_task_queue_with_executor(
        &fixture.session(),
        &fixture.envelope,
        task.clone(),
        |plan, options| {
            executions += 1;
            let fleet_runner::RunbookExecutionAction::FileCopy(spec) = &plan.steps[0].action else {
                panic!("private file plan required")
            };
            let expected_file =
                zeroize::Zeroizing::new(format!("token={}", expected.expected_token.as_str()));
            assert!(spec.content.as_slice() == expected_file.as_bytes());
            assert!(spec.sensitive && !spec.include_artifact_content);
            execute_agent_runbook_plan(&fixture.session(), &fixture.envelope, plan, options)
        },
    )
    .unwrap();
    let actual_bytes = zeroize::Zeroizing::new(fs::read(&destination).unwrap());
    let expected_file =
        zeroize::Zeroizing::new(format!("token={}", expected.expected_token.as_str()));
    assert!(actual_bytes.as_slice() == expected_file.as_bytes());
    assert_eq!(fs::metadata(&destination).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(
        executions, 1,
        "an injected provider must prepare the accepted task"
    );
    run_signed_runbook_task_queue_with_executor(
        &fixture.session(),
        &fixture.envelope,
        task.clone(),
        |_, _| panic!("duplicate has no execution authority"),
    )
    .unwrap();
    let reports = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert!(
        reports
            .iter()
            .any(|r| r.report.class == ReportClass::FinalResult)
    );
    for r in reports {
        assert!(
            !r.report
                .body()
                .windows(expected.expected_token.len())
                .any(|w| w == expected.expected_token.as_bytes())
        );
        if r.report.class == ReportClass::FinalResult {
            let body: serde_json::Value = serde_json::from_slice(r.report.body()).unwrap();
            assert_eq!(body["status"], "succeeded");
            assert!(body["artifacts"][0].get("content_bytes").is_none());
        }
    }
}

fn offline_provider(fixture: &Fixture) -> Arc<fleet_agent::openbao_bootstrap::OpenBaoBootstrap> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    offline_provider_at_port(fixture, port)
}

fn offline_provider_at_port(
    fixture: &Fixture,
    port: u16,
) -> Arc<fleet_agent::openbao_bootstrap::OpenBaoBootstrap> {
    let credentials = fixture.root.join("provider-credential.json");
    write_secure_file(
        &credentials,
        r#"{"role_id":"synthetic-role","secret_id":"synthetic-secret-id"}"#,
    )
    .unwrap();
    let ca = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fleet-agent/tests/fixtures/openbao-ca.pem")
        .canonicalize()
        .unwrap();
    let config = serde_json::json!({"kind":"openbao_kv_v2","origin":format!("https://127.0.0.1:{port}"),"auth_mount":"approle","credential_file":credentials,"ca_cert_file":ca,
        "bindings":[{"reference":"secret://fixture/token","mount":"kv","path":"allowed/value","field":"token"}]});
    let path = fixture.root.join("provider-config.json");
    write_secure_file(&path, &config.to_string()).unwrap();
    Arc::new(fleet_agent::openbao_bootstrap::OpenBaoBootstrap::load(&path).unwrap())
}

#[test]
fn persistent_provider_previews_need_no_access_to_offline_provider() {
    for mode in ["dryRun", "checkMode"] {
        let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
        fixture.task_state.secret_provider = Some(offline_provider(&fixture));
        fs::remove_file(fixture.root.join("provider-config.json")).unwrap();
        fs::remove_file(fixture.root.join("provider-credential.json")).unwrap();
        let mut task = fixture.task();
        task.runbook_document = task
            .runbook_document
            .replace("kind: Runbook", &format!("kind: Runbook\n{mode}: true"));
        let keys = fleet_core::generate_agent_key_pair().unwrap();
        fixture.envelope = signed_full_task_envelope(
            &fixture.config.agent_id,
            mode,
            &keys.private_key_hex,
            &fleet_protocol::TaskWire::RunbookExecution(task.clone()),
        );
        let mut executed = 0;
        run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            task,
            |plan, options| {
                executed += 1;
                assert!(matches!(
                    plan.steps[0].action,
                    fleet_runner::RunbookExecutionAction::SecretTemplatePreview
                ));
                execute_fake(plan, options)
            },
        )
        .unwrap();
        assert_eq!(
            executed, 1,
            "symbolic preview works with an unreachable provider"
        );
    }
}

#[test]
fn provider_cancel_or_expiry_has_no_executor_and_truthful_terminal_status() {
    for canceled in [true, false] {
        let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
        fixture.task_state.secret_provider = Some(offline_provider(&fixture));
        let keys = fleet_core::generate_agent_key_pair().unwrap();
        fixture.envelope = signed_full_task_envelope(
            &fixture.config.agent_id,
            "provider-cancel-expiry",
            &keys.private_key_hex,
            &fleet_protocol::TaskWire::RunbookExecution(fixture.task()),
        );
        if canceled {
            fixture
                .task_state
                .runtime
                .start_task(fixture.envelope.task_id.as_str())
                .unwrap();
            assert!(
                fixture
                    .task_state
                    .runtime
                    .request_cancel(fixture.envelope.task_id.as_str())
                    .unwrap()
            );
        } else {
            fixture.envelope.expires_at =
                fleet_domain::TaskExpiry::new(SystemTime::now() - Duration::from_secs(1));
        }
        run_signed_runbook_task_queue_with_executor(
            &fixture.session(),
            &fixture.envelope,
            fixture.task(),
            |_, _| panic!("cancel/expiry forbids host effects"),
        )
        .unwrap();
        let reports = fixture
            .client
            .pending(32, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        let final_report = reports
            .iter()
            .find(|r| r.report.class == ReportClass::FinalResult)
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(final_report.report.body()).unwrap();
        assert_eq!(
            body["status"],
            if canceled { "canceled" } else { "timed_out" }
        );
        assert!(body["artifacts"].as_array().unwrap().is_empty());
    }
}

#[test]
fn secret_execution_does_not_journal_primitive_stdout_stderr() {
    const CANARY: &str = "synthetic-tainted-result-canary";
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    run_signed_runbook_task_queue_with_preparer(
        &fixture.session(),
        &fixture.envelope,
        fixture.task(),
        |runbook, manager| {
            fleet_runner::build_runbook_execution_plan_with_secret_resolver(
                runbook,
                manager,
                |_| Ok("synthetic-value".into()),
            )
        },
        |plan, _| {
            Ok(fleet_runner::RunbookExecutionReport {
                runbook_name: plan.runbook_name.clone(),
                outcomes: vec![fleet_runner::RunbookStepOutcome {
                    id: "private".into(),
                    status: fleet_runner::PrimitiveResultStatus::Success,
                    changed: Some(false),
                    message: "safe".into(),
                    diff: None,
                    started_at_ms: 0,
                    completed_at_ms: 1,
                    duration_ms: 1,
                    exit_code: Some(0),
                    stdout: CANARY.into(),
                    stderr: CANARY.into(),
                    audit_metadata: "safe".into(),
                    artifact: None,
                }],
            })
        },
    )
    .unwrap();
    let reports = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert!(
        !reports
            .iter()
            .any(|r| String::from_utf8_lossy(r.report.body()).contains(CANARY))
    );
}

#[test]
fn secret_apply_observes_cancel_after_preparation_before_private_file_effect() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let mut task = fixture.task();
    let destination = fixture.root.join("canceled-value");
    task.runbook_document = task.runbook_document.replace(
        "/private-test-only/secret.conf",
        destination.to_str().unwrap(),
    );
    let runbook = fleet_domain::parse_runbook_document(&task.runbook_document).unwrap();
    let plan = fleet_runner::build_runbook_execution_plan_with_secret_resolver(
        &runbook,
        fleet_runner::LinuxPackageManager::Apt,
        |_| Ok("synthetic-canary".into()),
    )
    .unwrap();
    fixture
        .task_state
        .runtime
        .start_task(fixture.envelope.task_id.as_str())
        .unwrap();
    assert!(
        fixture
            .task_state
            .runtime
            .request_cancel(fixture.envelope.task_id.as_str())
            .unwrap()
    );
    let report = execute_agent_runbook_plan(
        &fixture.session(),
        &fixture.envelope,
        &plan,
        fleet_runner::RunbookExecutionOptions {
            confirmed_high_risk: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        report.aggregate_status(),
        fleet_runner::PrimitiveResultStatus::Canceled
    );
    assert!(!destination.exists());
}

#[test]
fn provider_network_stall_keeps_heartbeat_queue_and_task_cancel_responsive() {
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    fixture.task_state.secret_provider = Some(offline_provider_at_port(
        &fixture,
        listener.local_addr().unwrap().port(),
    ));
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    fixture.config.controller_fingerprint = keys.fingerprint.clone();
    let task = fleet_protocol::TaskWire::RunbookExecution(fixture.task());
    fixture.envelope = signed_full_task_envelope(
        &fixture.config.agent_id,
        "stalled-provider",
        &keys.private_key_hex,
        &task,
    );
    *fixture.task_state.journal_client.lock().unwrap() = Some(fixture.client.clone());
    *fixture.task_state.delivery_identity.lock().unwrap() = Some(ControllerDeliveryIdentity {
        namespace: fixture.namespace.clone(),
        store_epoch: "d".repeat(64),
    });
    let envelope = fleet_protocol::SignedTaskEnvelopeWire {
        job_id: fixture.envelope.job_id.as_str().into(),
        task_id: fixture.envelope.task_id.as_str().into(),
        target_agent_id: fixture.config.agent_id.clone(),
        issued_at_ms: system_time_to_millis(fixture.envelope.issued_at),
        expires_at_ms: system_time_to_millis(fixture.envelope.expires_at.as_system_time()),
        nonce: fixture.envelope.nonce.as_str().into(),
        payload_hash: fixture.envelope.payload_hash.clone(),
        signature: fixture.envelope.signature.as_ref().unwrap().as_str().into(),
    };
    // The server owns a bounded TLS-handshake stall, never accepting credentials.
    let (reached_tx, reached_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    struct TaskExitGuard {
        busy: Arc<AtomicBool>,
        runtime: Arc<AgentTaskRuntimeState>,
    }
    impl Drop for TaskExitGuard {
        fn drop(&mut self) {
            self.runtime.cancel_requested.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(6);
            while self.busy.load(Ordering::SeqCst) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    let _task_exit = TaskExitGuard {
        busy: fixture.task_state.busy.clone(),
        runtime: fixture.task_state.runtime.clone(),
    };
    thread::scope(|scope| {
        scope.spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = reached_tx.send(());
                        let _ = release_rx.recv_timeout(Duration::from_secs(3));
                        drop(stream);
                        break;
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
        });
        let make_message = |payload| {
            fleet_protocol::WireMessage::new(
                "msg-provider-stall",
                "corr-provider-stall",
                Some(fixture.config.agent_id.clone()),
                epoch_millis() as u64,
                payload,
            )
        };
        handle_agent_session_message(
            make_message(fleet_protocol::WirePayload::TaskAssignment { envelope, task }),
            &fixture.config,
            &keys.public_key_hex,
            "corr-provider-stall",
            &fixture.outbound,
            &fixture.task_state,
        )
        .unwrap();
        reached_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        enqueue_wire_message(
            &fixture.outbound,
            agent_heartbeat_message(&fixture.config, "corr-heartbeat").unwrap(),
        )
        .unwrap();
        let heartbeat_while_busy = fixture.task_state.busy.load(Ordering::SeqCst);
        let heartbeat = TestOutboundReceiver(fixture.outbound.clone())
            .try_recv()
            .unwrap();
        handle_agent_session_message(
            make_message(fleet_protocol::WirePayload::TaskCancel {
                job_id: fixture.envelope.job_id.as_str().into(),
                task_id: fixture.envelope.task_id.as_str().into(),
                reason: "test cancel".into(),
            }),
            &fixture.config,
            &keys.public_key_hex,
            "corr-provider-stall",
            &fixture.outbound,
            &fixture.task_state,
        )
        .unwrap();
        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(6);
        while fixture.task_state.busy.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!fixture.task_state.busy.load(Ordering::SeqCst));
        assert!(heartbeat_while_busy);
        assert!(matches!(
            heartbeat.payload,
            fleet_protocol::WirePayload::Heartbeat { .. }
        ));
    });
    let reports = fixture
        .client
        .pending(32, AGENT_REPORT_BATCH_BYTES)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let result = reports
        .iter()
        .find(|r| r.report.class == ReportClass::FinalResult)
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(result.report.body()).unwrap();
    assert_eq!(body["status"], "canceled");
    assert!(body["artifacts"].as_array().unwrap().is_empty());
}

#[test]
fn private_file_parent_commit_precedes_staging_and_confirmed_copy_releases_it() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let spec = fleet_runner::FileCopySpec {
        sensitive: true,
        destination: fixture.root.join("registered-value"),
        content: b"synthetic-value".to_vec(),
        mode: Some(0o600),
        artifact_retention_class: None,
        include_artifact_content: false,
    };
    agent_secret_cleanup::copy_file_with(&fixture.client, &spec, |spec| {
        let pending = fixture
            .client
            .sensitive_parents()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        assert_eq!(
            pending.len(),
            1,
            "cleanup parent must commit before private staging"
        );
        assert_eq!(pending[0].as_str(), fixture.root.to_str().unwrap());
        Ok(fleet_runner::FileCopyResult {
            changed: true,
            before_checksum: None,
            after_checksum: "a".repeat(64),
            bytes_written: spec.content.len(),
            audit_metadata: "safe".into(),
            atomic: true,
        })
    })
    .unwrap();
    assert!(
        fixture
            .client
            .sensitive_parents()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn uncertain_private_cleanup_keeps_parent_across_journal_reopen() {
    let mut fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let spec = fleet_runner::FileCopySpec {
        sensitive: true,
        destination: fixture.root.join("uncertain-value"),
        content: b"synthetic-value".to_vec(),
        mode: Some(0o600),
        artifact_retention_class: None,
        include_artifact_content: false,
    };
    let result = agent_secret_cleanup::copy_file_with(&fixture.client, &spec, |_| {
        Err(fleet_runner::PrimitiveError::SensitiveFile(
            fleet_runner::sensitive_file::SensitiveFileError::CleanupUnconfirmed,
        ))
    });
    assert!(result.is_err());
    fixture.reopen();
    let pending = fixture
        .client
        .sensitive_parents()
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].as_str(), fixture.root.to_str().unwrap());
}

#[test]
fn new_journal_owner_confirms_registered_parent_but_live_reconnect_does_not() {
    use fleet_application::delivery::AgentExecutionRepository;
    use fleet_domain::secret_preparation::SensitiveFileCleanupParent;
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap();
    let journal_directory = directory.join("agent/delivery");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&journal_directory)
        .unwrap();
    let mut config = test_agent_config();
    config.delivery_journal_path = journal_directory.join("journal.sqlite3");
    let identity = ControllerDeliveryIdentity {
        namespace: "c".repeat(64),
        store_epoch: "d".repeat(64),
    };
    let parent = SensitiveFileCleanupParent::new(directory.to_str().unwrap()).unwrap();
    let mut store = SqliteAgentJournal::open(
        &config.delivery_journal_path,
        &identity.namespace,
        &config.agent_id,
    )
    .unwrap();
    store.register_sensitive_file_parent(&parent).unwrap();
    drop(store);
    let mut runtime = AgentSessionRuntime {
        task_state: test_task_session_state(),
        connection: fleet_agent::AgentSessionSupervisor::new(0),
        outbound_queue: test_outbound_queue(16),
        journal_worker: None,
        journal_namespace: None,
    };
    let client = ensure_agent_journal_worker(&mut runtime, &config, &identity).unwrap();
    assert!(
        client
            .sensitive_parents()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .is_empty(),
        "a new journal owner reconciles old cleanup metadata"
    );
    client
        .register_sensitive_parent(&parent)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let _same_client = ensure_agent_journal_worker(&mut runtime, &config, &identity).unwrap();
    assert_eq!(
        client
            .sensitive_parents()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap(),
        vec![parent]
    );
}

#[test]
fn cleanup_registry_capacity_refuses_private_staging_without_mutating_file() {
    use fleet_domain::secret_preparation::{
        SECRET_MAX_CLEANUP_PARENTS, SensitiveFileCleanupParent,
    };
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    for i in 0..SECRET_MAX_CLEANUP_PARENTS {
        fixture
            .client
            .register_sensitive_parent(
                &SensitiveFileCleanupParent::new(format!("/unused-parent-{i}")).unwrap(),
            )
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
    }
    let destination = fixture.root.join("unchanged");
    fs::write(&destination, b"original").unwrap();
    let spec = fleet_runner::FileCopySpec {
        sensitive: true,
        destination: destination.clone(),
        content: b"synthetic-new-value".to_vec(),
        mode: Some(0o600),
        artifact_retention_class: None,
        include_artifact_content: false,
    };
    let result = agent_secret_cleanup::copy_file_with(&fixture.client, &spec, |_| {
        panic!("no private staging without durable cleanup registration")
    });
    assert!(result.is_err());
    assert!(fs::read(destination).unwrap() == b"original");
}

struct CleanupFaultRepository {
    parents: Arc<Mutex<Vec<fleet_domain::secret_preparation::SensitiveFileCleanupParent>>>,
    on_register: Option<Box<dyn FnMut() + Send>>,
    release_fails: bool,
}
impl fleet_application::delivery::AgentReportRepository for CleanupFaultRepository {
    fn append(
        &mut self,
        _: &fleet_application::delivery::JournalReport,
        _: JournalCapacity,
    ) -> Result<
        fleet_application::delivery::AppendReportOutcome,
        fleet_application::delivery::JournalError,
    > {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }
    fn pending(
        &self,
        _: u32,
        _: u64,
    ) -> Result<
        Vec<fleet_application::delivery::PendingReport>,
        fleet_application::delivery::JournalError,
    > {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }
    fn acknowledge(
        &mut self,
        _: &fleet_domain::delivery::ReportKey,
        _: fleet_domain::delivery::ReportDigest,
    ) -> Result<bool, fleet_application::delivery::JournalError> {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }
}
impl fleet_application::delivery::AgentExecutionRepository for CleanupFaultRepository {
    fn find_execution(
        &self,
        _: &fleet_domain::delivery::ReportKey,
    ) -> Result<
        Option<fleet_domain::delivery::ExecutionRecord>,
        fleet_application::delivery::JournalError,
    > {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }
    fn admit_new_execution(
        &mut self,
        _: &fleet_domain::delivery::ExecutionRecord,
        _: JournalCapacity,
        _: fleet_domain::delivery::JournalUsage,
        _: &dyn fleet_application::storage_admission::NewWorkStorageCheck,
    ) -> Result<
        fleet_application::delivery::ExecutionAdmission,
        fleet_application::delivery::JournalError,
    > {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }

    fn start_new_execution(
        &mut self,
        _: &fleet_domain::delivery::ReportKey,
        _: &dyn fleet_application::storage_admission::NewWorkStorageCheck,
    ) -> Result<(), fleet_application::delivery::JournalError> {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }

    fn admit_execution(
        &mut self,
        _: &fleet_domain::delivery::ExecutionRecord,
        _: JournalCapacity,
    ) -> Result<
        fleet_application::delivery::ExecutionAdmission,
        fleet_application::delivery::JournalError,
    > {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }
    fn start_execution(
        &mut self,
        _: &fleet_domain::delivery::ReportKey,
    ) -> Result<(), fleet_application::delivery::JournalError> {
        Err(fleet_application::delivery::JournalError::UnsupportedVersion)
    }
    fn interrupted_execution(
        &self,
    ) -> Result<
        Option<fleet_domain::delivery::ExecutionRecord>,
        fleet_application::delivery::JournalError,
    > {
        Ok(None)
    }
    fn register_sensitive_file_parent(
        &mut self,
        parent: &fleet_domain::secret_preparation::SensitiveFileCleanupParent,
    ) -> Result<(), fleet_application::delivery::JournalError> {
        let mut parents = self.parents.lock().unwrap();
        if !parents.contains(parent) {
            parents.push(parent.clone());
        }
        drop(parents);
        if let Some(callback) = self.on_register.as_mut() {
            callback();
        }
        Ok(())
    }
    fn pending_sensitive_file_parents(
        &self,
    ) -> Result<
        Vec<fleet_domain::secret_preparation::SensitiveFileCleanupParent>,
        fleet_application::delivery::JournalError,
    > {
        Ok(self.parents.lock().unwrap().clone())
    }
    fn confirm_sensitive_file_cleanup(
        &mut self,
        parent: &fleet_domain::secret_preparation::SensitiveFileCleanupParent,
    ) -> Result<bool, fleet_application::delivery::JournalError> {
        if self.release_fails {
            return Err(fleet_application::delivery::JournalError::Unavailable);
        }
        let mut parents = self.parents.lock().unwrap();
        let before = parents.len();
        parents.retain(|p| p != parent);
        Ok(before != parents.len())
    }
}
fn fault_cleanup_worker(
    fixture: &Fixture,
    on_register: Option<Box<dyn FnMut() + Send>>,
    release_fails: bool,
) -> JournalWorker {
    JournalWorker::spawn(
        CleanupFaultRepository {
            parents: Arc::new(Mutex::new(vec![])),
            on_register,
            release_fails,
        },
        fixture.capacity,
        JournalWorkerLimits::new(
            4,
            AGENT_JOURNAL_MAX_BYTES,
            AGENT_JOURNAL_WORKER_REQUEST_BYTES,
        )
        .unwrap(),
    )
    .unwrap()
}
#[test]
fn cleanup_metadata_release_failure_preserves_observed_file_publication() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let worker = fault_cleanup_worker(&fixture, None, true);
    let client = worker.client();
    let spec = fleet_runner::FileCopySpec {
        sensitive: true,
        destination: fixture.root.join("published-value"),
        content: b"synthetic-value".to_vec(),
        mode: Some(0o600),
        artifact_retention_class: None,
        include_artifact_content: false,
    };
    let result = agent_secret_cleanup::copy_file(&client, &spec).unwrap();
    assert!(result.changed);
    assert!(fs::read(&spec.destination).unwrap() == spec.content);
    assert_eq!(
        client
            .sensitive_parents()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .len(),
        1
    );
    worker.shutdown().unwrap();
}
#[test]
fn cancel_during_cleanup_registration_prevents_private_staging() {
    let fixture = Fixture::new(AGENT_JOURNAL_WORKER_REQUEST_BYTES);
    let task_id = fixture.envelope.task_id.as_str().to_owned();
    fixture.task_state.runtime.start_task(&task_id).unwrap();
    let runtime = fixture.task_state.runtime.clone();
    let worker = fault_cleanup_worker(
        &fixture,
        Some(Box::new(move || {
            assert!(runtime.request_cancel(&task_id).unwrap());
        })),
        false,
    );
    let client = worker.client();
    let mut session = fixture.session();
    session.journal_client = &client;
    let mut task = fixture.task();
    let destination = fixture.root.join("cancel-after-register");
    task.runbook_document = task.runbook_document.replace(
        "/private-test-only/secret.conf",
        destination.to_str().unwrap(),
    );
    let runbook = fleet_domain::parse_runbook_document(&task.runbook_document).unwrap();
    let plan = fleet_runner::build_runbook_execution_plan_with_secret_resolver(
        &runbook,
        fleet_runner::LinuxPackageManager::Apt,
        |_| Ok("synthetic-value".into()),
    )
    .unwrap();
    let report = execute_agent_runbook_plan(
        &session,
        &fixture.envelope,
        &plan,
        fleet_runner::RunbookExecutionOptions {
            confirmed_high_risk: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        report.aggregate_status(),
        fleet_runner::PrimitiveResultStatus::Canceled
    );
    assert!(!destination.exists());
    worker.shutdown().unwrap();
}

#[test]
#[ignore = "owned provider process-death checkpoint helper; explicit test bootstrap only"]
fn owned_provider_preparation_crash_child() {
    use fleet_application::secret_preparation::*;
    use fleet_domain::secret_preparation::{
        SecretPreparationFailure, SecretPreparationObservation,
    };
    let root = PathBuf::from(
        std::env::var_os("FLEET_TEST_PROVIDER_CRASH_ROOT").expect("owned test root required"),
    );
    let phase = std::env::var("FLEET_TEST_PROVIDER_CRASH_PHASE").expect("checkpoint required");
    assert!(fs::read(root.join("fixture-owner")).unwrap() == b"owned-provider-crash");
    struct Clock(Instant);
    impl SecretPreparationControl for Clock {
        fn observe(&self) -> SecretPreparationObservation {
            SecretPreparationObservation {
                now_ms: self.0.elapsed().as_millis() as u64,
                cancelled: false,
            }
        }
    }
    struct InterruptedProvider {
        inner: fleet_agent::openbao::OpenBaoPreparation,
        phase: String,
        root: PathBuf,
    }
    impl InterruptedProvider {
        fn checkpoint(&self, phase: &str) {
            if self.phase != phase {
                return;
            }
            write_secure_file(&self.root.join("checkpoint-ready"), "ready").unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            panic!("owned checkpoint child was not terminated");
        }
    }
    impl SecretPreparationProvider for InterruptedProvider {
        fn validate_references(
            &self,
            refs: &[fleet_domain::SecretRef],
        ) -> Result<(), SecretPreparationFailure> {
            self.inner.validate_references(refs)
        }
        fn authenticate(
            &mut self,
            context: &SecretOperationContext<'_>,
        ) -> Result<(), SecretPreparationFailure> {
            self.inner.authenticate(context)?;
            self.checkpoint("auth");
            Ok(())
        }
        fn resolve(
            &mut self,
            reference: &fleet_domain::SecretRef,
            context: &SecretOperationContext<'_>,
        ) -> Result<ResolvedSecret, SecretPreparationFailure> {
            let value = self.inner.resolve(reference, context)?;
            self.checkpoint("resolve");
            Ok(value)
        }
        fn revoke(
            &mut self,
            context: &SecretOperationContext<'_>,
        ) -> Result<SecretRevokeOutcome, SecretPreparationFailure> {
            let result = self.inner.revoke(context)?;
            assert_eq!(result, SecretRevokeOutcome::Confirmed);
            self.checkpoint("revoke");
            Ok(result)
        }
    }
    let config = test_agent_config();
    let keys = fleet_core::generate_agent_key_pair().unwrap();
    let task = fleet_protocol::TaskWire::RunbookExecution(
        fleet_protocol::RunbookExecutionTaskWire {
            runbook_document: format!(
                "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: provider-crash\nselector: role=web\nsteps:\n  - id: secret\n    file.template:\n      dest: {}\n      content: token={{{{ token }}}}\n      secretRefs: token=secret://fixture/token\n",
                root.join("destination").display()
            ),
            timeout_ms: 60000,
            confirmed_high_risk: true,
        },
    );
    if let fleet_protocol::TaskWire::RunbookExecution(task) = &task {
        fleet_domain::parse_runbook_document(&task.runbook_document).unwrap();
    }
    let envelope = signed_full_task_envelope(
        &config.agent_id,
        "owned-provider-crash",
        &keys.private_key_hex,
        &task,
    );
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
    let worker = JournalWorker::spawn(
        SqliteAgentJournal::open(
            &root.join("journal.sqlite3"),
            &"c".repeat(64),
            &config.agent_id,
        )
        .unwrap(),
        capacity,
        JournalWorkerLimits::new(
            16,
            AGENT_JOURNAL_MAX_BYTES,
            AGENT_JOURNAL_WORKER_REQUEST_BYTES,
        )
        .unwrap(),
    )
    .unwrap();
    let client = worker.client();
    let record = agent_task_execution_record(&"c".repeat(64), &config, &envelope).unwrap();
    assert_eq!(
        client
            .admit(&record)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap(),
        fleet_application::delivery::ExecutionAdmission::New
    );
    client
        .start(&record.snapshot().final_report_key)
        .unwrap()
        .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
        .unwrap();
    let provider_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/openbao-rehearsal")
        .canonicalize()
        .unwrap();
    let bootstrap = Arc::new(
        fleet_agent::openbao_bootstrap::OpenBaoBootstrap::load(
            &provider_root.join("provider/agent-a-config.json"),
        )
        .unwrap(),
    );
    let mut provider = InterruptedProvider {
        inner: fleet_agent::openbao::OpenBaoPreparation::new(bootstrap),
        phase,
        root,
    };
    let _ = prepare_started_secret_task(
        SecretPreparationRequest {
            admission: fleet_application::delivery::ExecutionAdmission::New,
            mode: SecretPreparationMode::Execute,
            references: &[fleet_domain::SecretRef::parse("secret://fixture/token").unwrap()],
            task_remaining_ms: 60000,
        },
        &mut provider,
        &Clock(Instant::now()),
        |_| Ok(()),
    );
    panic!("checkpoint child unexpectedly returned");
}

#[test]
#[ignore = "requires the owned HTTPS OpenBao fixture with explicitly renewed credentials"]
fn provider_process_death_preserves_destination_and_recovers_unknown_without_rerun() {
    struct ChildOwner(std::process::Child);
    impl Drop for ChildOwner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let provision = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/openbao-rehearsal/provider/provisioning.json");
    let bytes = zeroize::Zeroizing::new(fs::read(provision).unwrap());
    #[derive(serde::Deserialize)]
    struct Expected {
        expected_token: zeroize::Zeroizing<String>,
    }
    let expected: Expected = serde_json::from_slice(&bytes).unwrap();
    drop(bytes);
    for phase in ["auth", "resolve", "revoke"] {
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = directory.path().canonicalize().unwrap();
        write_secure_file(&root.join("fixture-owner"), "owned-provider-crash").unwrap();
        fs::write(root.join("destination"), b"original").unwrap();
        fs::set_permissions(root.join("destination"), fs::Permissions::from_mode(0o640)).unwrap();
        let mut child = ChildOwner(
            ProcessCommand::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::secret_execution_tests::owned_provider_preparation_crash_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("FLEET_TEST_PROVIDER_CRASH_ROOT", &root)
                .env("FLEET_TEST_PROVIDER_CRASH_PHASE", phase)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(6);
        while !root.join("checkpoint-ready").exists() && Instant::now() < deadline {
            if child.0.try_wait().unwrap().is_some() {
                let mut diagnostics = zeroize::Zeroizing::new(Vec::new());
                child
                    .0
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_end(&mut diagnostics)
                    .unwrap();
                let text = String::from_utf8_lossy(&diagnostics);
                let line = text
                    .lines()
                    .find(|line| line.contains("panicked at"))
                    .and_then(|line| line.rsplit(':').nth(2))
                    .and_then(|line| line.parse::<u32>().ok());
                panic!("owned checkpoint child exited at source line {line:?}");
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(root.join("checkpoint-ready").exists());
        child.0.kill().unwrap();
        let status = child.0.wait().unwrap();
        assert!(!status.success());
        let config = test_agent_config();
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
        let worker = JournalWorker::spawn(
            SqliteAgentJournal::open(
                &root.join("journal.sqlite3"),
                &"c".repeat(64),
                &config.agent_id,
            )
            .unwrap(),
            capacity,
            JournalWorkerLimits::new(
                16,
                AGENT_JOURNAL_MAX_BYTES,
                AGENT_JOURNAL_WORKER_REQUEST_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        let client = worker.client();
        let record = client
            .interrupted()
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap()
            .unwrap();
        assert_eq!(record.snapshot().phase, ExecutionPhase::StartIntent);
        recover_interrupted_agent_execution(&client).unwrap();
        let mut admitted_snapshot = record.snapshot().clone();
        admitted_snapshot.phase = ExecutionPhase::Admitted;
        let original_admission =
            fleet_domain::delivery::ExecutionRecord::restore(admitted_snapshot).unwrap();
        assert_eq!(
            client
                .admit(&original_admission)
                .unwrap()
                .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
                .unwrap(),
            fleet_application::delivery::ExecutionAdmission::AlreadyRecorded
        );
        let reports = client
            .pending(32, AGENT_REPORT_BATCH_BYTES)
            .unwrap()
            .wait(AGENT_JOURNAL_COMMIT_TIMEOUT)
            .unwrap();
        let final_report = reports
            .iter()
            .find(|r| r.report.class == ReportClass::FinalResult)
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(final_report.report.body()).unwrap();
        assert_eq!(body["status"], "failed");
        assert_eq!(body["reason"], "execution_outcome_unknown");
        assert!(fs::read(root.join("destination")).unwrap() == b"original");
        assert_eq!(
            fs::metadata(root.join("destination"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o640
        );
        worker.shutdown().unwrap();
        let journal = zeroize::Zeroizing::new(fs::read(root.join("journal.sqlite3")).unwrap());
        assert!(
            !journal
                .windows(expected.expected_token.len())
                .any(|window| window == expected.expected_token.as_bytes())
        );
    }
}
