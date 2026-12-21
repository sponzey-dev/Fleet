//! Remediation final reports and guarded verification use the same durable boundary.

use super::scheduled_drift_storage_tests::{observer, wait_for};
use super::*;
use fleet_application::ControllerDeliveryIdentityRepository;
use fleet_domain::delivery::{ReportClass, ReportKey};
use fleet_protocol::delivery_v2::{V2FinalResultReportBody, V2OutputSummary, V2TaskReportWire};

fn fixture(commit_original: bool) -> (tempfile::TempDir, ControllerAppState, V2TaskReportWire) {
    fixture_with_agent(commit_original, None)
}

fn fixture_with_agent(
    commit_original: bool,
    agent_keys: Option<&fleet_core::identity::AgentKeyPair>,
) -> (tempfile::TempDir, ControllerAppState, V2TaskReportWire) {
    fixture_with_options(commit_original, agent_keys, false)
}

fn fixture_with_options(
    commit_original: bool,
    agent_keys: Option<&fleet_core::identity::AgentKeyPair>,
    file_backed: bool,
) -> (tempfile::TempDir, ControllerAppState, V2TaskReportWire) {
    fixture_at_stage(commit_original, agent_keys, file_backed, 3)
}

fn fixture_at_stage(
    commit_original: bool,
    agent_keys: Option<&fleet_core::identity::AgentKeyPair>,
    file_backed: bool,
    stage: usize,
) -> (tempfile::TempDir, ControllerAppState, V2TaskReportWire) {
    let root = tempfile::tempdir().unwrap();
    let mut sqlite = if file_backed {
        SqliteStore::open(root.path().join("controller.db")).unwrap()
    } else {
        SqliteStore::in_memory().unwrap()
    };
    if let Some(keys) = agent_keys {
        sqlite
            .save_agent(agent_fixture(
                "agent-1",
                "agent-1",
                &keys.public_key_hex,
                &keys.fingerprint,
            ))
            .unwrap();
    } else {
        save_test_agent(&sqlite, "agent-1");
    }
    let mut job = Job::new(
        JobId::new("job-original").unwrap(),
        fleet_domain::TaskRisk::High,
        fleet_domain::ApprovalRequirement::AdminConfirmation,
        Duration::from_secs(30),
    );
    job.queue(true).unwrap();
    sqlite
        .save_runbook_job_record(
            &job,
            &fleet_domain::RunbookExecutionTask::new(
                include_str!("../../../../examples/runbooks/nginx-basic.yml"),
                Duration::from_secs(30),
            )
            .unwrap(),
        )
        .unwrap();
    save_test_assignment(&sqlite, "job-original", "task-original", "agent-1");
    for (status, seconds) in [
        (AssignmentStatus::Dispatched, 1),
        (AssignmentStatus::Accepted, 2),
        (AssignmentStatus::Started, 3),
    ]
    .into_iter()
    .take(stage)
    {
        sqlite
            .update_task_assignment_status(
                "task-original",
                status,
                UNIX_EPOCH + Duration::from_secs(seconds),
                None,
            )
            .unwrap();
    }
    sqlite
        .save_policy_source(
            "policy-verify",
            "policy-verify",
            1,
            include_str!("../../../../examples/policies/nginx-running.yml"),
        )
        .unwrap();
    let mut remediation = controller_remediation_request_record(
        "remediation-storage",
        "agent-1",
        "policy-verify",
        if stage == 3 { "running" } else { "job_created" },
        Some("job-original"),
    );
    remediation.policy_version = Some(1);
    sqlite
        .save_remediation_request_record(&remediation)
        .unwrap();
    let namespace = sqlite.controller_delivery_identity().unwrap().namespace;
    let pair = fleet_core::generate_agent_key_pair().unwrap();
    let identity = ControllerIdentity {
        public_key: pair.public_key_hex,
        fingerprint: pair.fingerprint,
        private_key: pair.private_key_hex,
    };
    let body = serde_json::to_vec(&V2FinalResultReportBody {
        exit_code: 0,
        status: fleet_protocol::TaskResultStatus::Succeeded,
        reason: String::new(),
        artifacts: vec![],
        output: V2OutputSummary {
            stdout_chunks: 0,
            stderr_chunks: 0,
            truncated: false,
        },
    })
    .unwrap();
    let report = V2TaskReportWire::new(
        &ReportKey::new(
            &namespace,
            "agent-1",
            "job-original",
            "task-original",
            "final-storage",
        )
        .unwrap(),
        ReportClass::FinalResult,
        &body,
    )
    .unwrap();
    if commit_original {
        use fleet_application::delivery::{
            CommitControllerInboxFinal, ControllerInboxFinalEffect, ControllerInboxReport,
            ControllerPreparedRemediation, StageControllerInboxReport,
        };
        // Exercise the existing prepared-effect contract independently from live ingress.
        let (updated, audit) = fleet_application::PrepareRemediationExecutionTransition::execute(
            remediation,
            "job-original",
            fleet_application::RemediationExecutionTransition::Result(
                fleet_application::RemediationJobResultStatus::Succeeded,
            ),
            "agent-1",
            UNIX_EPOCH + Duration::from_secs(500),
        )
        .unwrap()
        .unwrap();
        let key = ReportKey::new(
            &namespace,
            "agent-1",
            "job-original",
            "task-original",
            "final-storage",
        )
        .unwrap();
        let stored =
            ControllerInboxReport::new(key.clone(), ReportClass::FinalResult, body.clone());
        StageControllerInboxReport::execute(&mut sqlite, "agent-1", &namespace, 1024, &stored)
            .unwrap();
        let effect = ControllerInboxFinalEffect::new(
            key,
            body,
            AssignmentStatus::Succeeded,
            UNIX_EPOCH + Duration::from_secs(500),
            None,
            0,
        )
        .with_output_summary(fleet_application::delivery::TaskOutputSummary::new(
            0, 0, false,
        ))
        .with_prepared_remediation(ControllerPreparedRemediation::new(
            "running", updated, audit,
        ));
        CommitControllerInboxFinal::execute(&mut sqlite, &effect).unwrap();
    }
    let state = ControllerAppState {
        storage: None,
        store: Arc::new(Mutex::new(ControllerStore::Sqlite(sqlite))),
        artifact_store: Arc::new(Mutex::new(
            LocalArtifactStore::new(root.path().join("artifacts")).unwrap(),
        )),
        identity: Arc::new(identity),
        metadata: Arc::new(ControllerRuntimeMetadata::default()),
        sessions: Arc::new(Mutex::new(AgentSessionRegistry::default())),
        catalog_sync_submitter: None,
        verification_recovery: None,
        admin_auth: None,
    };
    (root, state, report)
}
fn commit(state: &ControllerAppState, report: &V2TaskReportWire) -> fleet_protocol::WireMessage {
    let mut store = state.store.lock().unwrap();
    commit_authenticated_final_result_report_with_artifact_store(
        &mut store,
        "agent-1",
        "corr-storage",
        report,
        &state.identity,
        500_000,
        Some(&state.artifact_store),
    )
    .unwrap()
}
fn receipt_bytes(message: &fleet_protocol::WireMessage) -> Vec<u8> {
    let fleet_protocol::WirePayload::ReportReceipt(receipt) = &message.payload else {
        panic!("stored receipt missing")
    };
    // Persisted receipt bytes cover the signed statement and signature. The
    // outer transport message_id is intentionally fresh on every delivery.
    serde_json::to_vec(receipt).unwrap()
}
fn correlation(state: &ControllerAppState) -> Option<String> {
    state
        .store
        .lock()
        .unwrap()
        .store_ref()
        .find_remediation_verification_job_id("remediation-storage")
        .unwrap()
}
fn assert_original_result(state: &ControllerAppState) {
    use fleet_application::delivery::ControllerInboxFinalRecoveryRepository;

    let store = state.store.lock().unwrap();
    let sqlite = sqlite_test_store(&store);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("succeeded")
    );
    assert_eq!(
        sqlite
            .find_job_status_value("job-original")
            .unwrap()
            .as_deref(),
        Some("success")
    );
    let remediation = sqlite
        .find_remediation_request_record("remediation-storage")
        .unwrap()
        .unwrap();
    assert_eq!(remediation.status, "succeeded_pending_verify");
    assert_eq!(remediation.job_id.as_deref(), Some("job-original"));
    assert_eq!(
        sqlite
            .list_audit_events_by_category(AuditCategory::Policy, 100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "remediation_job_succeeded_pending_verify")
            .count(),
        1
    );
    assert!(sqlite.load_pending_final_reports(10).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verification_pressure_preserves_exact_v2_receipt_and_resumes_only_first_verification() {
    let (_root, mut state, report) = fixture(true);
    let (owner, context, available, calls) = observer(10);
    state.storage = Some(context.clone());
    let first = commit(&state, &report);
    let fleet_protocol::WirePayload::ReportReceipt(receipt) = &first.payload else {
        panic!("stored receipt missing")
    };
    assert!(
        fleet_core::verify_challenge_signature(
            &state.identity.public_key,
            &receipt.statement.signing_preimage().unwrap(),
            &receipt.signature_hex
        )
        .unwrap()
    );
    let expected = receipt_bytes(&first);
    let guard = storage_runtime::prepare_admission(Some(context)).await;
    let summary = recover_pending_remediation_verifications(&state, 10, &guard).unwrap();
    assert_eq!(summary.deferred, 1);
    assert_eq!(summary.created, 0);
    assert!(correlation(&state).is_none());
    assert_original_result(&state);
    assert_eq!(receipt_bytes(&commit(&state, &report)), expected);
    let worker = start_remediation_verification_worker_with_interval(
        state.clone(),
        Duration::from_millis(5),
    );
    let previous = calls.load(Ordering::SeqCst);
    wait_for(|| calls.load(Ordering::SeqCst) >= previous + 3).await;
    assert!(correlation(&state).is_none());
    available.store(0, Ordering::SeqCst);
    let previous = calls.load(Ordering::SeqCst);
    wait_for(|| calls.load(Ordering::SeqCst) >= previous + 3).await;
    assert!(correlation(&state).is_none());
    available.store(30, Ordering::SeqCst);
    wait_for(|| correlation(&state).is_some()).await;
    worker.shutdown().await.unwrap();
    assert_original_result(&state);
    assert_eq!(receipt_bytes(&commit(&state, &report)), expected);
    let store = state.store.lock().unwrap();
    let sqlite = sqlite_test_store(&store);
    let pending = sqlite
        .list_pending_dispatch_assignments(None, None, 10)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].envelope.target_agent_id.as_str(), "agent-1");
    assert_ne!(pending[0].envelope.job_id.as_str(), "job-original");
    assert_eq!(
        sqlite
            .list_audit_events(100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "remediation_verification_created")
            .count(),
        1
    );
    drop(store);
    owner.shutdown().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_remediation_success_survives_pressure_reopen_and_creates_one_verification() {
    let (root, mut state, report) = fixture_with_options(false, None, true);
    let (owner, context, available, _calls) = observer(10);
    state.storage = Some(context.clone());
    let first = commit(&state, &report);
    let receipt = receipt_bytes(&first);
    assert_original_result(&state);
    let blocked = storage_runtime::prepare_admission(Some(context.clone())).await;
    let deferred = recover_pending_remediation_verifications(&state, 10, &blocked).unwrap();
    assert_eq!(deferred.deferred, 1);
    assert_eq!(deferred.created, 0);
    assert!(correlation(&state).is_none());
    assert_eq!(receipt_bytes(&commit(&state, &report)), receipt);
    {
        let mut guard = state.store.lock().unwrap();
        let old = std::mem::replace(
            &mut *guard,
            ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
        );
        drop(old);
        *guard =
            ControllerStore::Sqlite(SqliteStore::open(root.path().join("controller.db")).unwrap());
    }
    let deferred_after_reopen =
        recover_pending_remediation_verifications(&state, 10, &blocked).unwrap();
    assert_eq!(deferred_after_reopen.deferred, 1);
    assert_eq!(receipt_bytes(&commit(&state, &report)), receipt);
    available.store(30, Ordering::SeqCst);
    let allowed = storage_runtime::prepare_admission(Some(context.clone())).await;
    let created = recover_pending_remediation_verifications(&state, 10, &allowed).unwrap();
    assert_eq!(created.created, 1);
    let verification_id = correlation(&state).expect("durable verification correlation");
    let repeated = recover_pending_remediation_verifications(&state, 10, &allowed).unwrap();
    assert_eq!(repeated.created, 0);
    available.store(0, Ordering::SeqCst);
    let unavailable = storage_runtime::prepare_admission(Some(context)).await;
    let existing = create_remediation_verification_job(
        &state,
        "recovery-test",
        "remediation-storage".to_owned(),
        &unavailable,
    )
    .ok()
    .expect("existing correlation must bypass new-job guard");
    assert!(!existing.created);
    assert_eq!(existing.job_id, verification_id);
    assert_eq!(receipt_bytes(&commit(&state, &report)), receipt);
    assert_original_result(&state);
    let guard = state.store.lock().unwrap();
    let sqlite = sqlite_test_store(&guard);
    let pending = sqlite
        .list_pending_dispatch_assignments(None, None, 10)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].envelope.target_agent_id.as_str(), "agent-1");
    assert_eq!(pending[0].envelope.job_id.as_str(), verification_id);
    assert!(pending[0].envelope.signature.is_some());
    let provenance = sqlite
        .find_drift_assignment_provenance(pending[0].envelope.task_id.as_str())
        .unwrap()
        .expect("verification provenance");
    assert_eq!(provenance.policy_id, "policy-verify");
    assert_eq!(provenance.policy_version, 1);
    assert_eq!(provenance.agent_id, "agent-1");
    assert_eq!(
        sqlite
            .list_audit_events_by_category(AuditCategory::Policy, 100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "remediation_verification_created")
            .count(),
        1
    );
    drop(guard);
    owner.shutdown().unwrap();
}

#[test]
fn live_remediation_verification_does_not_switch_to_new_policy_version() {
    let (_root, state, report) = fixture(false);
    let receipt = receipt_bytes(&commit(&state, &report));
    {
        let guard = state.store.lock().unwrap();
        sqlite_test_store(&guard)
            .save_policy_source(
                "policy-verify",
                "policy-verify",
                2,
                include_str!("../../../../examples/policies/nginx-running.yml"),
            )
            .unwrap();
    }
    let summary = recover_pending_remediation_verifications(&state, 10, &TestAllowStorage).unwrap();
    assert_eq!(summary.created, 0);
    assert_eq!(summary.skipped, 1);
    assert!(correlation(&state).is_none());
    assert_original_result(&state);
    assert_eq!(receipt_bytes(&commit(&state, &report)), receipt);
}

#[test]
fn live_verification_final_and_fresh_evidence_resolve_only_origin_in_both_orders() {
    for (evidence_first, evidence_status, checked_seconds, final_status, should_resolve) in [
        (
            true,
            "compliant",
            600,
            fleet_protocol::TaskResultStatus::Succeeded,
            true,
        ),
        (
            false,
            "compliant",
            600,
            fleet_protocol::TaskResultStatus::Succeeded,
            true,
        ),
        (
            true,
            "compliant",
            400,
            fleet_protocol::TaskResultStatus::Succeeded,
            false,
        ),
        (
            true,
            "unknown",
            600,
            fleet_protocol::TaskResultStatus::Succeeded,
            false,
        ),
        (
            true,
            "drifted",
            600,
            fleet_protocol::TaskResultStatus::Succeeded,
            false,
        ),
        (
            true,
            "compliant",
            600,
            fleet_protocol::TaskResultStatus::Failed,
            false,
        ),
    ] {
        let (root, state, remediation_final) = fixture_with_options(false, None, true);
        let origin_id = {
            let guard = state.store.lock().unwrap();
            let sqlite = sqlite_test_store(&guard);
            let drift = DriftReport {
                policy_name: "policy-verify".to_owned(),
                status: DriftStatus::Drifted,
                severity: DriftSeverity::Warning,
                acknowledgement: DriftAcknowledgement::Open,
                expected: "running".to_owned(),
                actual: "stopped".to_owned(),
            };
            sqlite
                .insert_drift_report("agent-1", &drift, UNIX_EPOCH + Duration::from_secs(100))
                .unwrap();
            sqlite.latest_drift_report("agent-1").unwrap().unwrap().id
        };
        let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
        assert_eq!(db.execute("UPDATE remediation_requests SET origin_drift_report_id = ?1 WHERE id = 'remediation-storage'", [origin_id.as_i64()]).unwrap(), 1);
        let original_receipt = commit(&state, &remediation_final);
        let created =
            recover_pending_remediation_verifications(&state, 10, &TestAllowStorage).unwrap();
        assert_eq!(created.created, 1);
        let (verification_job, verification_task, later_id) = {
            let guard = state.store.lock().unwrap();
            let sqlite = sqlite_test_store(&guard);
            let pending = sqlite
                .list_pending_dispatch_assignments(None, None, 10)
                .unwrap();
            assert_eq!(pending.len(), 1);
            let job = pending[0].envelope.job_id.as_str().to_owned();
            let task = pending[0].envelope.task_id.as_str().to_owned();
            for (status, seconds) in [
                (AssignmentStatus::Dispatched, 510),
                (AssignmentStatus::Accepted, 511),
                (AssignmentStatus::Started, 512),
            ] {
                sqlite
                    .update_task_assignment_status(
                        &task,
                        status,
                        UNIX_EPOCH + Duration::from_secs(seconds),
                        None,
                    )
                    .unwrap();
            }
            let later = DriftReport {
                policy_name: "policy-verify".to_owned(),
                status: DriftStatus::Drifted,
                severity: DriftSeverity::Warning,
                acknowledgement: DriftAcknowledgement::Open,
                expected: "running".to_owned(),
                actual: "stopped again".to_owned(),
            };
            sqlite
                .insert_drift_report("agent-1", &later, UNIX_EPOCH + Duration::from_secs(550))
                .unwrap();
            (
                job,
                task,
                sqlite.latest_drift_report("agent-1").unwrap().unwrap().id,
            )
        };
        let key = |id: &str| {
            ReportKey::new(
                &remediation_final.controller_namespace,
                "agent-1",
                &verification_job,
                &verification_task,
                id,
            )
            .unwrap()
        };
        let evidence = V2TaskReportWire::new(
            &key("evidence"),
            ReportClass::DriftEvidence,
            &serde_json::to_vec(&serde_json::json!({"status": evidence_status, "expected":"running", "actual":"running"})).unwrap(),
        )
        .unwrap();
        let final_body = serde_json::to_vec(&V2FinalResultReportBody {
            exit_code: i32::from(final_status != fleet_protocol::TaskResultStatus::Succeeded),
            status: final_status,
            reason: String::new(),
            artifacts: vec![],
            output: V2OutputSummary {
                stdout_chunks: 0,
                stderr_chunks: 0,
                truncated: false,
            },
        })
        .unwrap();
        let final_report = V2TaskReportWire::new(
            &key("verification-final"),
            ReportClass::FinalResult,
            &final_body,
        )
        .unwrap();
        let mut guard = state.store.lock().unwrap();
        assert!(
            commit_authenticated_drift_evidence_report(
                &mut guard,
                "wrong-agent",
                "wrong-owner",
                &evidence,
                &state.identity,
                600_000,
                UNIX_EPOCH + Duration::from_secs(checked_seconds),
            )
            .is_err()
        );
        for (wrong_job, wrong_task) in [
            ("other-job", verification_task.as_str()),
            (verification_job.as_str(), "other-task"),
        ] {
            let wrong_key = ReportKey::new(
                &remediation_final.controller_namespace,
                "agent-1",
                wrong_job,
                wrong_task,
                "wrong-correlation",
            )
            .unwrap();
            let wrong = V2TaskReportWire::new(
                &wrong_key,
                ReportClass::DriftEvidence,
                &evidence.body_bytes().unwrap(),
            )
            .unwrap();
            assert!(
                commit_authenticated_drift_evidence_report(
                    &mut guard,
                    "agent-1",
                    "wrong-correlation",
                    &wrong,
                    &state.identity,
                    600_000,
                    UNIX_EPOCH + Duration::from_secs(checked_seconds),
                )
                .is_err()
            );
        }
        for (index, evidence_turn) in [evidence_first, !evidence_first].into_iter().enumerate() {
            let receipt = if evidence_turn {
                commit_authenticated_drift_evidence_report(
                    &mut guard,
                    "agent-1",
                    "evidence",
                    &evidence,
                    &state.identity,
                    600_000,
                    UNIX_EPOCH + Duration::from_secs(checked_seconds),
                )
                .unwrap()
            } else {
                commit_authenticated_final_result_report_with_artifact_store(
                    &mut guard,
                    "agent-1",
                    "verification-final",
                    &final_report,
                    &state.identity,
                    601_000,
                    Some(&state.artifact_store),
                )
                .unwrap()
            };
            assert!(matches!(
                receipt.payload,
                fleet_protocol::WirePayload::ReportReceipt(_)
            ));
            if index == 0 {
                assert_eq!(
                    sqlite_test_store(&guard)
                        .find_remediation_request_record("remediation-storage")
                        .unwrap()
                        .unwrap()
                        .status,
                    "succeeded_pending_verify"
                );
                let old = std::mem::replace(
                    &mut *guard,
                    ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
                );
                drop(old);
                *guard = ControllerStore::Sqlite(
                    SqliteStore::open(root.path().join("controller.db")).unwrap(),
                );
            }
        }
        commit_authenticated_drift_evidence_report(
            &mut guard,
            "agent-1",
            "evidence-replay",
            &evidence,
            &state.identity,
            602_000,
            UNIX_EPOCH + Duration::from_secs(checked_seconds),
        )
        .unwrap();
        commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "final-replay",
            &final_report,
            &state.identity,
            602_000,
            Some(&state.artifact_store),
        )
        .unwrap();
        let sqlite = sqlite_test_store(&guard);
        assert_eq!(
            sqlite
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            if should_resolve {
                "resolved"
            } else {
                "succeeded_pending_verify"
            }
        );
        let reports = sqlite.list_drift_reports("agent-1", 100, None).unwrap();
        let origin = reports
            .iter()
            .find(|record| record.id == origin_id)
            .unwrap();
        let later = reports.iter().find(|record| record.id == later_id).unwrap();
        assert_eq!(
            matches!(
                origin.report.acknowledgement,
                DriftAcknowledgement::Resolved { .. }
            ),
            should_resolve
        );
        assert!(matches!(
            later.report.acknowledgement,
            DriftAcknowledgement::Open
        ));
        assert_eq!(
            sqlite
                .list_audit_events_by_category(AuditCategory::Policy, 100)
                .unwrap()
                .iter()
                .filter(|event| event.action == "remediation_resolved_by_verification")
                .count(),
            usize::from(should_resolve)
        );
        drop(guard);
        assert_eq!(
            receipt_bytes(&commit(&state, &remediation_final)),
            receipt_bytes(&original_receipt)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_remediation_verification_worker_recovers_without_notification() {
    let (_root, mut state, report) = fixture(false);
    let (owner, context, available, calls) = observer(10);
    state.storage = Some(context);
    let receipt = receipt_bytes(&commit(&state, &report));
    // Start after commit so there is no retained process-local wakeup.
    let worker = start_remediation_verification_worker_with_interval(
        state.clone(),
        Duration::from_millis(5),
    );
    let previous = calls.load(Ordering::SeqCst);
    wait_for(|| calls.load(Ordering::SeqCst) >= previous + 2).await;
    assert!(correlation(&state).is_none());
    available.store(30, Ordering::SeqCst);
    wait_for(|| correlation(&state).is_some()).await;
    worker.shutdown().await.unwrap();
    let first = correlation(&state).unwrap();
    let summary = recover_pending_remediation_verifications(&state, 10, &TestAllowStorage).unwrap();
    assert_eq!(summary.created, 0);
    assert_eq!(correlation(&state).as_deref(), Some(first.as_str()));
    assert_eq!(receipt_bytes(&commit(&state, &report)), receipt);
    assert_original_result(&state);
    owner.shutdown().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verification_coalesced_wakeup_creates_once_and_joins_before_next_tick() {
    let (_root, mut state, report) = fixture(true);
    let (owner, context, _, _) = observer(30);
    state.storage = Some(context);
    commit(&state, &report);
    let worker =
        start_remediation_verification_worker_with_interval(state.clone(), Duration::from_secs(30));
    let notify = worker.notifier.clone();
    for _ in 0..10 {
        notify.notify_one();
    }
    wait_for(|| correlation(&state).is_some()).await;
    worker.shutdown().await.unwrap();
    assert_original_result(&state);
    assert_eq!(
        state
            .store
            .lock()
            .unwrap()
            .store_ref()
            .list_pending_dispatch_assignments(None, None, 10)
            .unwrap()
            .len(),
        1
    );
    owner.shutdown().unwrap();
}

#[test]
fn remediation_final_rejects_wrong_authenticated_agent_without_side_effects() {
    let (_root, state, report) = fixture(false);
    let mut store = state.store.lock().unwrap();
    assert!(matches!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut store,
            "agent-other",
            "corr-storage",
            &report,
            &state.identity,
            500_000,
            Some(&state.artifact_store),
        ),
        Err(ControllerError::Protocol(
            fleet_protocol::ProtocolError::InvalidV2Payload(
                fleet_protocol::delivery_v2::V2ProtocolError::IdentityMismatch
            )
        ))
    ));
    let sqlite = sqlite_test_store(&store);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("started")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "running"
    );
    assert!(
        sqlite
            .find_remediation_verification_job_id("remediation-storage")
            .unwrap()
            .is_none()
    );
}

#[test]
fn rejected_remediation_task_records_failed_request_without_verification() {
    let (_root, state, report) = fixture_at_stage(false, None, true, 1);
    let key = ReportKey::new(
        &report.controller_namespace,
        "agent-1",
        "job-original",
        "task-original",
        "task-rejected",
    )
    .unwrap();
    let rejected = V2TaskReportWire::new(
        &key,
        ReportClass::Lifecycle,
        br#"{"event":"task_rejected","reason_code":"local_policy","reason":"fixture rejection"}"#,
    )
    .unwrap();
    let mut guard = state.store.lock().unwrap();
    let receipt = commit_authenticated_task_lifecycle_report(
        &mut guard,
        "agent-1",
        "reject",
        &rejected,
        &state.identity,
        100_000,
    )
    .unwrap();
    assert!(matches!(
        receipt.payload,
        fleet_protocol::WirePayload::ReportReceipt(_)
    ));
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("rejected")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "failed"
    );
    assert!(
        sqlite
            .find_remediation_verification_job_id("remediation-storage")
            .unwrap()
            .is_none()
    );
}

#[test]
fn g2_remediation_recovery_records_failed_request_without_verification() {
    let (_root, state, _report) = fixture_with_options(false, None, true);
    let mut guard = state.store.lock().unwrap();
    let recovered =
        run_assignment_recovery_once(&mut guard, UNIX_EPOCH + Duration::from_secs(431)).unwrap();
    assert_eq!(recovered.recovered_count, 1);
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "failed"
    );
    assert!(
        sqlite
            .find_remediation_verification_job_id("remediation-storage")
            .unwrap()
            .is_none()
    );
}

#[test]
fn expired_queued_remediation_records_expired_request_without_dispatch() {
    let (root, state, _report) = fixture_at_stage(false, None, true, 0);
    let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fixture_expiry_audit_failure BEFORE INSERT ON audit_events WHEN NEW.action='remediation_job_expired' BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
    let guard = state.store.lock().unwrap();
    assert!(
        dispatch_pending_assignments_for_created_job(
            &*guard,
            &state.sessions,
            "job-original",
            &TestAllowStorage
        )
        .is_err()
    );
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_job_status_value("job-original")
            .unwrap()
            .as_deref(),
        Some("queued")
    );
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("queued")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "job_created"
    );
    db.execute_batch("DROP TRIGGER fixture_expiry_audit_failure")
        .unwrap();
    let result = dispatch_pending_assignments_for_created_job(
        &*guard,
        &state.sessions,
        "job-original",
        &TestAllowStorage,
    )
    .unwrap();
    assert_eq!(result.skipped_expired_count, 1);
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_job_status_value("job-original")
            .unwrap()
            .as_deref(),
        Some("expired")
    );
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("expired")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "expired"
    );
    assert!(
        sqlite
            .find_remediation_verification_job_id("remediation-storage")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        sqlite
            .list_audit_events_by_category(AuditCategory::Policy, 100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "remediation_job_expired")
            .count(),
        1
    );
    let repeated = dispatch_pending_assignments_for_created_job(
        &*guard,
        &state.sessions,
        "job-original",
        &TestAllowStorage,
    )
    .unwrap();
    assert_eq!(repeated.skipped_expired_count, 0);
}

#[test]
fn unsupported_capability_fails_remediation_without_dispatch() {
    let (root, state, _report) = fixture_at_stage(false, None, true, 0);
    let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 300;
    db.execute(
        "UPDATE task_assignments SET expires_at=?1 WHERE id='task-original'",
        [expiry],
    )
    .unwrap();
    let guard = state.store.lock().unwrap();
    let sqlite = sqlite_test_store(&guard);
    sqlite
        .save_agent_capability_snapshot(
            "agent-1",
            AgentCapabilitySnapshot::reported(
                AgentRuntimeProfile::new(PrivilegeLevel::Unprivileged, None, None, Vec::new()),
                SystemTime::now(),
            ),
        )
        .unwrap();
    for action in ["remediation_job_failed", "assignment_rejected_capability"] {
        db.execute_batch(&format!("CREATE TRIGGER fixture_capability_audit_failure BEFORE INSERT ON audit_events WHEN NEW.action='{action}' BEGIN SELECT RAISE(ABORT, 'fixture'); END;")).unwrap();
        assert!(
            dispatch_pending_assignments_for_created_job(
                &*guard,
                &state.sessions,
                "job-original",
                &TestAllowStorage
            )
            .is_err()
        );
        assert_eq!(
            sqlite
                .find_task_assignment_status("task-original")
                .unwrap()
                .as_deref(),
            Some("queued")
        );
        assert_eq!(
            sqlite
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            "job_created"
        );
        db.execute_batch("DROP TRIGGER fixture_capability_audit_failure")
            .unwrap();
    }
    let result = dispatch_pending_assignments_for_created_job(
        &*guard,
        &state.sessions,
        "job-original",
        &TestAllowStorage,
    )
    .unwrap();
    assert_eq!(result.failed_count, 1);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("rejected")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "failed"
    );
    assert!(
        sqlite
            .find_remediation_verification_job_id("remediation-storage")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        sqlite
            .list_audit_events_by_category(AuditCategory::Policy, 100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "remediation_job_failed")
            .count(),
        1
    );
}

#[test]
fn terminal_remediation_audit_failure_rolls_back_and_can_retry() {
    for g2 in [false, true] {
        let (root, state, final_report) =
            fixture_at_stage(false, None, true, if g2 { 3 } else { 1 });
        let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
        db.execute_batch("CREATE TRIGGER fixture_terminal_audit_failure BEFORE INSERT ON audit_events WHEN NEW.action='remediation_job_failed' BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
        let key = ReportKey::new(
            &final_report.controller_namespace,
            "agent-1",
            "job-original",
            "task-original",
            "task-rejected",
        )
        .unwrap();
        let rejected = V2TaskReportWire::new(&key, ReportClass::Lifecycle, br#"{"event":"task_rejected","reason_code":"local_policy","reason":"fixture rejection"}"#).unwrap();
        let mut guard = state.store.lock().unwrap();
        let run = |guard: &mut ControllerStore| {
            if g2 {
                run_assignment_recovery_once(guard, UNIX_EPOCH + Duration::from_secs(431))
                    .map(|_| ())
            } else {
                commit_authenticated_task_lifecycle_report(
                    guard,
                    "agent-1",
                    "reject",
                    &rejected,
                    &state.identity,
                    100_000,
                )
                .map(|_| ())
            }
        };
        assert!(run(&mut guard).is_err());
        let sqlite = sqlite_test_store(&guard);
        assert_eq!(
            sqlite
                .find_task_assignment_status("task-original")
                .unwrap()
                .as_deref(),
            Some(if g2 { "started" } else { "dispatched" })
        );
        assert_eq!(
            sqlite
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            if g2 { "running" } else { "job_created" }
        );
        assert!(
            sqlite
                .find_remediation_verification_job_id("remediation-storage")
                .unwrap()
                .is_none()
        );
        let receipt_count: i64 = db
            .query_row(
                "SELECT count(*) FROM controller_report_receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipt_count, 0);
        db.execute_batch("DROP TRIGGER fixture_terminal_audit_failure")
            .unwrap();
        run(&mut guard).unwrap();
        if !g2 {
            let first = commit_authenticated_task_lifecycle_report(
                &mut guard,
                "agent-1",
                "replay",
                &rejected,
                &state.identity,
                101_000,
            )
            .unwrap();
            let second = commit_authenticated_task_lifecycle_report(
                &mut guard,
                "agent-1",
                "replay",
                &rejected,
                &state.identity,
                102_000,
            )
            .unwrap();
            assert_eq!(receipt_bytes(&first), receipt_bytes(&second));
        }
        let sqlite = sqlite_test_store(&guard);
        assert_eq!(
            sqlite
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );
        assert_eq!(
            sqlite
                .list_audit_events_by_category(AuditCategory::Policy, 100)
                .unwrap()
                .iter()
                .filter(|event| event.action == "remediation_job_failed")
                .count(),
            1
        );
    }
}

#[test]
fn late_canceled_and_g2_remediation_final_receives_only_stored_disposition() {
    for g2 in [false, true] {
        let (root, state, report) = fixture_with_options(false, None, true);
        let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
        {
            let mut guard = state.store.lock().unwrap();
            if g2 {
                assert_eq!(
                    run_assignment_recovery_once(&mut guard, UNIX_EPOCH + Duration::from_secs(431))
                        .unwrap()
                        .recovered_count,
                    1
                );
            } else {
                let sqlite = sqlite_test_store(&guard);
                sqlite
                    .update_task_assignment_status(
                        "task-original",
                        AssignmentStatus::Canceled,
                        UNIX_EPOCH + Duration::from_secs(100),
                        Some("fixture cancel"),
                    )
                    .unwrap();
                sqlite
                    .recompute_job_status_from_assignments("job-original")
                    .unwrap();
                assert_eq!(db.execute("UPDATE remediation_requests SET status='canceled',updated_at=100 WHERE id='remediation-storage'", []).unwrap(), 1);
            }
        }
        let snapshot = || -> (String, Option<i64>, Option<String>, String, String) {
            db.query_row("SELECT a.status,a.completed_at,a.last_error,j.status,r.status FROM task_assignments a JOIN jobs j ON j.id=a.job_id JOIN remediation_requests r ON r.job_id=j.id WHERE a.id='task-original'", [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).unwrap()
        };
        let before = snapshot();
        let first = commit(&state, &report);
        let fleet_protocol::WirePayload::ReportReceipt(signed) = &first.payload else {
            panic!("signed late receipt required")
        };
        assert!(
            fleet_core::verify_challenge_signature(
                &state.identity.public_key,
                &signed.statement.signing_preimage().unwrap(),
                &signed.signature_hex
            )
            .unwrap()
        );
        let bytes = receipt_bytes(&first);
        assert_eq!(snapshot(), before);
        assert!(correlation(&state).is_none());
        let mut guard = state.store.lock().unwrap();
        let old = std::mem::replace(
            &mut *guard,
            ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
        );
        drop(old);
        *guard =
            ControllerStore::Sqlite(SqliteStore::open(root.path().join("controller.db")).unwrap());
        drop(guard);
        assert_eq!(receipt_bytes(&commit(&state, &report)), bytes);
        assert_eq!(snapshot(), before);
        let guard = state.store.lock().unwrap();
        let sqlite = sqlite_test_store(&guard);
        assert_eq!(
            sqlite
                .list_audit_events_by_category(AuditCategory::Job, 100)
                .unwrap()
                .iter()
                .filter(|event| event.action
                    == if g2 {
                        "assignment_late_final_result_received"
                    } else {
                        "assignment_canceled_final_result_received"
                    })
                .count(),
            1
        );
        assert!(
            sqlite
                .list_rendered_artifact_metadata_for_job("job-original")
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn late_remediation_rejects_undispatched_other_terminal_wrong_owner_and_output_gap() {
    for (assignment, reason, dispatched, remediation) in [
        ("canceled", "operator", false, "canceled"),
        ("failed", "execution_outcome_unknown", false, "failed"),
        ("failed", "other_failure", true, "failed"),
        ("expired", "timed out", true, "expired"),
        ("succeeded", "", true, "succeeded_pending_verify"),
    ] {
        let (root, state, report) = fixture_with_options(false, None, true);
        let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
        db.execute("UPDATE task_assignments SET status=?1,last_error=?2,dispatched_at=?3 WHERE id='task-original'", rusqlite::params![assignment, reason, if dispatched { Some(1_i64) } else { None }]).unwrap();
        db.execute(
            "UPDATE remediation_requests SET status=?1 WHERE id='remediation-storage'",
            [remediation],
        )
        .unwrap();
        let mut guard = state.store.lock().unwrap();
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "late",
                &report,
                &state.identity,
                500_000,
                Some(&state.artifact_store)
            )
            .is_err()
        );
        let receipt_count: i64 = db
            .query_row(
                "SELECT count(*) FROM controller_report_receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipt_count, 0);
        assert_eq!(
            sqlite_test_store(&guard)
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            remediation
        );
    }
    let (_root, state, report) = fixture_with_options(false, None, true);
    let mut guard = state.store.lock().unwrap();
    run_assignment_recovery_once(&mut guard, UNIX_EPOCH + Duration::from_secs(431)).unwrap();
    assert!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "wrong-agent",
            "wrong-owner",
            &report,
            &state.identity,
            500_000,
            Some(&state.artifact_store)
        )
        .is_err()
    );
    let key = ReportKey::new(
        &report.controller_namespace,
        &report.agent_id,
        &report.job_id,
        &report.task_id,
        &report.report_id,
    )
    .unwrap();
    let mut body: V2FinalResultReportBody =
        serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
    body.output.stdout_chunks = 1;
    let gap = V2TaskReportWire::new(
        &key,
        ReportClass::FinalResult,
        &serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    assert!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "missing-output",
            &gap,
            &state.identity,
            500_000,
            Some(&state.artifact_store)
        )
        .is_err()
    );
    assert_eq!(
        sqlite_test_store(&guard)
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "failed"
    );
}

#[test]
fn late_remediation_disposition_fault_is_atomic_and_receipt_replays() {
    for trigger in [
        "CREATE TRIGGER fixture_late_fault BEFORE INSERT ON audit_events WHEN NEW.action='assignment_late_final_result_received' BEGIN SELECT RAISE(ABORT,'fixture'); END;",
        "CREATE TRIGGER fixture_late_fault BEFORE UPDATE OF status ON controller_report_inbox WHEN NEW.status='committed' BEGIN SELECT RAISE(ABORT,'fixture'); END;",
    ] {
        let (root, state, report) = fixture_with_options(false, None, true);
        let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
        let mut guard = state.store.lock().unwrap();
        run_assignment_recovery_once(&mut guard, UNIX_EPOCH + Duration::from_secs(431)).unwrap();
        db.execute_batch(trigger).unwrap();
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "late",
                &report,
                &state.identity,
                500_000,
                Some(&state.artifact_store)
            )
            .is_err()
        );
        let sqlite = sqlite_test_store(&guard);
        assert_eq!(
            sqlite
                .find_task_assignment_status("task-original")
                .unwrap()
                .as_deref(),
            Some("failed")
        );
        assert_eq!(
            sqlite
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM controller_report_receipts",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            sqlite
                .list_audit_events_by_category(AuditCategory::Job, 100)
                .unwrap()
                .iter()
                .filter(|event| event.action == "assignment_late_final_result_received")
                .count(),
            0
        );
        db.execute_batch("DROP TRIGGER fixture_late_fault").unwrap();
        let first = commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "retry",
            &report,
            &state.identity,
            501_000,
            Some(&state.artifact_store),
        )
        .unwrap();
        let replay = commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "retry",
            &report,
            &state.identity,
            502_000,
            Some(&state.artifact_store),
        )
        .unwrap();
        assert_eq!(receipt_bytes(&first), receipt_bytes(&replay));
        let key = ReportKey::new(
            &report.controller_namespace,
            &report.agent_id,
            &report.job_id,
            &report.task_id,
            &report.report_id,
        )
        .unwrap();
        let mut changed: V2FinalResultReportBody =
            serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
        changed.reason = "changed body".to_owned();
        let conflict = V2TaskReportWire::new(
            &key,
            ReportClass::FinalResult,
            &serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "conflict",
                &conflict,
                &state.identity,
                503_000,
                Some(&state.artifact_store)
            )
            .is_err()
        );
        assert_eq!(
            sqlite_test_store(&guard)
                .list_audit_events_by_category(AuditCategory::Job, 100)
                .unwrap()
                .iter()
                .filter(
                    |event| event.action == "assignment_late_final_result_received"
                        && matches!(event.value, AuditValue::Redacted)
                )
                .count(),
            1
        );
    }
}

#[test]
fn late_remediation_missing_receipt_recovers_after_reopen_without_effects() {
    let (root, state, report) = fixture_with_options(false, None, true);
    let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
    let mut guard = state.store.lock().unwrap();
    run_assignment_recovery_once(&mut guard, UNIX_EPOCH + Duration::from_secs(431)).unwrap();
    let before: (String, Option<i64>, Option<String>) = db
        .query_row(
            "SELECT status,completed_at,last_error FROM task_assignments WHERE id='task-original'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let bad_signer = ControllerIdentity {
        private_key: "invalid-private-key".to_owned(),
        public_key: state.identity.public_key.clone(),
        fingerprint: state.identity.fingerprint.clone(),
    };
    assert!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "lost-receipt",
            &report,
            &bad_signer,
            500_000,
            Some(&state.artifact_store)
        )
        .is_err()
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM controller_report_receipts",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    let old = std::mem::replace(
        &mut *guard,
        ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
    );
    drop(old);
    *guard = ControllerStore::Sqlite(SqliteStore::open(root.path().join("controller.db")).unwrap());
    let recovered = run_pending_final_result_recovery_pass(
        &mut guard,
        &state.artifact_store,
        &state.identity,
        600_000,
    )
    .unwrap();
    assert_eq!(recovered.failed_count, 0);
    assert_eq!(recovered.receipt_recovered_count, 1);
    let replay = commit_authenticated_final_result_report_with_artifact_store(
        &mut guard,
        "agent-1",
        "replay",
        &report,
        &state.identity,
        601_000,
        Some(&state.artifact_store),
    )
    .unwrap();
    assert_eq!(
        receipt_bytes(&replay),
        receipt_bytes(&recovered.receipts[0].1)
    );
    let after: (String, Option<i64>, Option<String>) = db
        .query_row(
            "SELECT status,completed_at,last_error FROM task_assignments WHERE id='task-original'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(after, before);
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "failed"
    );
    assert!(
        sqlite
            .find_remediation_verification_job_id("remediation-storage")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        sqlite
            .list_audit_events_by_category(AuditCategory::Job, 100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "assignment_late_final_result_received")
            .count(),
        1
    );
}

#[test]
fn staged_remediation_final_overtaken_by_g2_is_dispositioned_without_effects() {
    use fleet_application::delivery::{ControllerInboxReport, StageControllerInboxReport};
    let (root, state, report) = fixture_with_options(false, None, true);
    let key = ReportKey::new(
        &report.controller_namespace,
        &report.agent_id,
        &report.job_id,
        &report.task_id,
        &report.report_id,
    )
    .unwrap();
    let mut guard = state.store.lock().unwrap();
    StageControllerInboxReport::execute(
        &mut *guard,
        "agent-1",
        &report.controller_namespace,
        4 * 1024 * 1024,
        &ControllerInboxReport::new(key, ReportClass::FinalResult, report.body_bytes().unwrap()),
    )
    .unwrap();
    assert_eq!(
        run_assignment_recovery_once(&mut guard, UNIX_EPOCH + Duration::from_secs(431))
            .unwrap()
            .recovered_count,
        1
    );
    let old = std::mem::replace(
        &mut *guard,
        ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
    );
    drop(old);
    *guard = ControllerStore::Sqlite(SqliteStore::open(root.path().join("controller.db")).unwrap());
    let recovered = run_pending_final_result_recovery_pass(
        &mut guard,
        &state.artifact_store,
        &state.identity,
        500_000,
    )
    .unwrap();
    assert_eq!(recovered.committed_count, 1);
    assert_eq!(recovered.receipts.len(), 1);
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "failed"
    );
    assert!(
        sqlite
            .find_remediation_verification_job_id("remediation-storage")
            .unwrap()
            .is_none()
    );
}

#[test]
fn remediation_exact_report_reissues_current_epoch_receipt_without_repeating_effect() {
    for late in [false, true] {
        let (root, state, report) = fixture_with_options(false, None, true);
        if late {
            let mut guard = state.store.lock().unwrap();
            run_assignment_recovery_once(&mut guard, UNIX_EPOCH + Duration::from_secs(431))
                .unwrap();
        }
        let old = commit(&state, &report);
        let fleet_protocol::WirePayload::ReportReceipt(old) = old.payload else {
            panic!("old receipt")
        };
        let mut guard = state.store.lock().unwrap();
        let identity = match &mut *guard {
            ControllerStore::Sqlite(store) => {
                fleet_application::delivery::RotateControllerStoreEpoch::execute(store).unwrap()
            }
            #[cfg(feature = "postgres")]
            ControllerStore::Postgres(_) => panic!("SQLite fixture required"),
        };
        assert_ne!(identity.store_epoch, old.statement.store_epoch);
        assert_eq!(identity.namespace, old.statement.controller_namespace);
        let prior = std::mem::replace(
            &mut *guard,
            ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
        );
        drop(prior);
        *guard =
            ControllerStore::Sqlite(SqliteStore::open(root.path().join("controller.db")).unwrap());
        let replay = commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "new-epoch",
            &report,
            &state.identity,
            700_000,
            None,
        )
        .unwrap();
        let fleet_protocol::WirePayload::ReportReceipt(new) = replay.payload else {
            panic!("new receipt")
        };
        assert_eq!(new.statement.store_epoch, identity.store_epoch);
        assert_eq!(new.statement.digest_hex, old.statement.digest_hex);
        assert_ne!(new.signature_hex, old.signature_hex);
        assert!(
            fleet_core::verify_challenge_signature(
                &state.identity.public_key,
                &new.statement.signing_preimage().unwrap(),
                &new.signature_hex
            )
            .unwrap()
        );
        let sqlite = sqlite_test_store(&guard);
        assert_eq!(
            sqlite
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            if late {
                "failed"
            } else {
                "succeeded_pending_verify"
            }
        );
        assert_eq!(
            sqlite
                .list_audit_events(100)
                .unwrap()
                .iter()
                .filter(|event| event.action
                    == if late {
                        "assignment_late_final_result_received"
                    } else {
                        "remediation_job_succeeded_pending_verify"
                    })
                .count(),
            1
        );
    }
}

#[test]
fn authenticated_reads_expose_original_and_verification_correlation() {
    let (root, state, report) = fixture_with_options(false, None, true);
    let origin = {
        let guard = state.store.lock().unwrap();
        let sqlite = sqlite_test_store(&guard);
        sqlite
            .insert_admin_token_hash(&hash_token("admin-token"))
            .unwrap();
        let drift = DriftReport {
            policy_name: "policy-verify".into(),
            status: DriftStatus::Drifted,
            severity: DriftSeverity::Warning,
            acknowledgement: DriftAcknowledgement::Open,
            expected: "running".into(),
            actual: "stopped".into(),
        };
        sqlite
            .insert_drift_report("agent-1", &drift, UNIX_EPOCH + Duration::from_secs(100))
            .unwrap();
        sqlite.latest_drift_report("agent-1").unwrap().unwrap().id
    };
    let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
    db.execute(
        "UPDATE remediation_requests SET origin_drift_report_id=?1 WHERE id='remediation-storage'",
        [origin.as_i64()],
    )
    .unwrap();
    commit(&state, &report);
    recover_pending_remediation_verifications(&state, 10, &TestAllowStorage).unwrap();
    let expected_job = correlation(&state).unwrap();
    let guard = state.store.lock().unwrap();
    let sqlite = sqlite_test_store(&guard);
    let get = |path: &str| {
        let response = route_request(
            &format!("GET {path} HTTP/1.1\r\nAuthorization: Bearer admin-token\r\n\r\n"),
            sqlite,
        )
        .unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        serde_json::from_str::<serde_json::Value>(response.split("\r\n\r\n").nth(1).unwrap())
            .unwrap()
    };
    let detail = get("/api/remediations/remediation-storage");
    assert_eq!(detail["job_id"], "job-original");
    assert_eq!(detail["verification_job_id"], expected_job);
    assert_eq!(
        detail["origin_drift_report_id"],
        origin.as_i64().to_string()
    );
    let list = get("/api/remediations");
    assert_eq!(
        list[0]["origin_drift_report_id"],
        origin.as_i64().to_string()
    );
    assert_eq!(list[0]["verification_job_id"], expected_job);
    let history = get("/api/agents/agent-1/drift?limit=10");
    assert_eq!(
        history["items"][0]["report_id"],
        origin.as_i64().to_string()
    );
    let latest = get("/api/agents/agent-1/drift/latest");
    assert_eq!(latest["report_id"], origin.as_i64().to_string());
    let unauthenticated = route_request(
        "GET /api/remediations/remediation-storage HTTP/1.1\r\n\r\n",
        sqlite,
    )
    .unwrap();
    assert!(unauthenticated.starts_with("HTTP/1.1 401"));
}

#[test]
fn authenticated_remediation_final_commits_result_and_signed_receipt() {
    let (_root, state, report) = fixture(false);
    let message = commit(&state, &report);
    let fleet_protocol::WirePayload::ReportReceipt(receipt) = &message.payload else {
        panic!("stored receipt missing");
    };
    assert!(
        fleet_core::verify_challenge_signature(
            &state.identity.public_key,
            &receipt.statement.signing_preimage().unwrap(),
            &receipt.signature_hex,
        )
        .unwrap()
    );
    assert_original_result(&state);
    assert!(correlation(&state).is_none());
}

#[test]
fn authenticated_remediation_non_success_finals_commit_matching_terminal_state() {
    for (status, expected) in [
        (fleet_protocol::TaskResultStatus::Failed, "failed"),
        (fleet_protocol::TaskResultStatus::Canceled, "canceled"),
        (fleet_protocol::TaskResultStatus::TimedOut, "expired"),
    ] {
        let (_root, state, report) = fixture(false);
        let mut body: V2FinalResultReportBody =
            serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
        body.status = status;
        body.exit_code = 1;
        body.reason = "fixture non-success".into();
        let key = ReportKey::new(
            &report.controller_namespace,
            &report.agent_id,
            &report.job_id,
            &report.task_id,
            &report.report_id,
        )
        .unwrap();
        let report = V2TaskReportWire::new(
            &key,
            ReportClass::FinalResult,
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let receipt = commit(&state, &report);
        assert!(matches!(
            receipt.payload,
            fleet_protocol::WirePayload::ReportReceipt(_)
        ));
        let guard = state.store.lock().unwrap();
        let store = sqlite_test_store(&guard);
        assert_eq!(
            store
                .find_task_assignment_status("task-original")
                .unwrap()
                .as_deref(),
            Some(expected)
        );
        assert_eq!(
            store
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            expected
        );
        assert!(
            store
                .find_remediation_verification_job_id("remediation-storage")
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn remediation_final_audit_failure_rolls_back_effect_and_receipt_then_retries() {
    use fleet_application::delivery::ControllerInboxFinalRecoveryRepository;

    let (root, state, report) = fixture_with_options(false, None, true);
    let initial_job_status = {
        let guard = state.store.lock().unwrap();
        sqlite_test_store(&guard)
            .find_job_status_value("job-original")
            .unwrap()
    };
    let fault = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
    fault
        .execute_batch(
            "CREATE TRIGGER fixture_remediation_audit_failure BEFORE INSERT ON audit_events
             WHEN NEW.action = 'remediation_job_succeeded_pending_verify'
             BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
        )
        .unwrap();
    {
        let mut guard = state.store.lock().unwrap();
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "corr-storage",
                &report,
                &state.identity,
                500_000,
                Some(&state.artifact_store),
            )
            .is_err()
        );
        let store = sqlite_test_store(&guard);
        assert_eq!(
            store
                .find_task_assignment_status("task-original")
                .unwrap()
                .as_deref(),
            Some("started")
        );
        assert_eq!(
            store
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            "running"
        );
        assert_eq!(
            store.find_job_status_value("job-original").unwrap(),
            initial_job_status
        );
        assert!(
            store
                .list_rendered_artifact_metadata_for_job("job-original")
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .list_audit_events_by_category(AuditCategory::Policy, 100)
                .unwrap()
                .iter()
                .all(|event| event.action != "remediation_job_succeeded_pending_verify")
        );
        assert_eq!(store.load_pending_final_reports(10).unwrap().len(), 1);
        assert!(
            store
                .find_remediation_verification_job_id("remediation-storage")
                .unwrap()
                .is_none()
        );
        let receipts: i64 = fault
            .query_row(
                "SELECT count(*) FROM controller_report_receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipts, 0);
    }
    fault
        .execute_batch("DROP TRIGGER fixture_remediation_audit_failure")
        .unwrap();
    let receipt = commit(&state, &report);
    assert!(matches!(
        receipt.payload,
        fleet_protocol::WirePayload::ReportReceipt(_)
    ));
    assert_original_result(&state);
}

#[test]
fn remediation_pending_and_lost_receipt_recover_after_reopen_without_reapplying() {
    use fleet_application::delivery::ControllerInboxFinalRecoveryRepository;

    for failure in ["pending", "receipt"] {
        let (root, state, report) = fixture_with_options(false, None, true);
        let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
        let mut guard = state.store.lock().unwrap();
        if failure == "pending" {
            db.execute_batch("CREATE TRIGGER fixture_pending BEFORE INSERT ON audit_events WHEN NEW.action = 'remediation_job_succeeded_pending_verify' BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
        }
        let bad_signer = ControllerIdentity {
            private_key: "invalid-private-key".to_owned(),
            public_key: state.identity.public_key.clone(),
            fingerprint: state.identity.fingerprint.clone(),
        };
        let signer = if failure == "receipt" {
            &bad_signer
        } else {
            &state.identity
        };
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "recovery-test",
                &report,
                signer,
                500_000,
                Some(&state.artifact_store),
            )
            .is_err()
        );
        let sqlite = sqlite_test_store(&guard);
        assert_eq!(
            sqlite.load_pending_final_reports(10).unwrap().len(),
            usize::from(failure == "pending")
        );
        if failure == "pending" {
            db.execute_batch("DROP TRIGGER fixture_pending").unwrap();
        }
        let old = std::mem::replace(
            &mut *guard,
            ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
        );
        drop(old);
        *guard =
            ControllerStore::Sqlite(SqliteStore::open(root.path().join("controller.db")).unwrap());
        let recovered = run_pending_final_result_recovery_pass(
            &mut guard,
            &state.artifact_store,
            &state.identity,
            600_000,
        )
        .unwrap();
        assert_eq!(recovered.failed_count, 0);
        assert_eq!(recovered.receipts.len(), 1);
        assert_eq!(recovered.committed_count, usize::from(failure == "pending"));
        assert_eq!(
            recovered.receipt_recovered_count,
            usize::from(failure == "receipt")
        );
        let fleet_protocol::WirePayload::ReportReceipt(signed) = &recovered.receipts[0].1.payload
        else {
            panic!("recovery must return a signed receipt");
        };
        assert!(
            fleet_core::verify_challenge_signature(
                &state.identity.public_key,
                &signed.statement.signing_preimage().unwrap(),
                &signed.signature_hex,
            )
            .unwrap()
        );
        let expected = receipt_bytes(&recovered.receipts[0].1);
        let retry = commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "exact-replay",
            &report,
            &state.identity,
            700_000,
            Some(&state.artifact_store),
        )
        .unwrap();
        assert_eq!(receipt_bytes(&retry), expected);
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "other-agent",
                "wrong-owner",
                &report,
                &state.identity,
                700_000,
                Some(&state.artifact_store),
            )
            .is_err()
        );
        let key = ReportKey::new(
            &report.controller_namespace,
            &report.agent_id,
            &report.job_id,
            &report.task_id,
            &report.report_id,
        )
        .unwrap();
        let mut changed: V2FinalResultReportBody =
            serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
        changed.reason = "different body".to_owned();
        let conflict = V2TaskReportWire::new(
            &key,
            ReportClass::FinalResult,
            &serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "conflict",
                &conflict,
                &state.identity,
                700_000,
                Some(&state.artifact_store),
            )
            .is_err()
        );
        let second = run_pending_final_result_recovery_pass(
            &mut guard,
            &state.artifact_store,
            &state.identity,
            800_000,
        )
        .unwrap();
        assert!(second.receipts.is_empty());
        drop(guard);
        assert_original_result(&state);
    }
}

#[test]
fn remediation_final_before_started_remains_pending_and_recovers_after_real_lifecycle() {
    use fleet_application::delivery::ControllerInboxFinalRecoveryRepository;

    let (_root, state, final_report) = fixture_at_stage(false, None, true, 2);
    let mut guard = state.store.lock().unwrap();
    assert!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut guard,
            "agent-1",
            "early-final",
            &final_report,
            &state.identity,
            500_000,
            Some(&state.artifact_store),
        )
        .is_err()
    );
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(sqlite.load_pending_final_reports(10).unwrap().len(), 1);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("accepted")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "job_created"
    );
    let key = ReportKey::new(
        &final_report.controller_namespace,
        "agent-1",
        "job-original",
        "task-original",
        "task-started",
    )
    .unwrap();
    let started =
        V2TaskReportWire::new(&key, ReportClass::Lifecycle, br#"{"event":"task_started"}"#)
            .unwrap();
    let receipt = commit_authenticated_task_lifecycle_report(
        &mut guard,
        "agent-1",
        "started",
        &started,
        &state.identity,
        501_000,
    )
    .unwrap();
    assert!(matches!(
        receipt.payload,
        fleet_protocol::WirePayload::ReportReceipt(_)
    ));
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_task_assignment_status("task-original")
            .unwrap()
            .as_deref(),
        Some("started")
    );
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "running"
    );
    let recovered = run_pending_final_result_recovery_pass(
        &mut guard,
        &state.artifact_store,
        &state.identity,
        502_000,
    )
    .unwrap();
    assert_eq!(recovered.failed_count, 0);
    assert_eq!(recovered.committed_count, 1);
    assert_eq!(recovered.receipts.len(), 1);
    drop(guard);
    assert_original_result(&state);
}

#[test]
fn committed_remediation_receipt_replays_after_request_is_resolved() {
    let (root, state, report) = fixture_with_options(false, None, true);
    let original = commit(&state, &report);
    assert_original_result(&state);
    // Seed the later state to isolate the already-committed report contract;
    // real origin-only resolution is exercised separately in task 0005.
    let db = rusqlite::Connection::open(root.path().join("controller.db")).unwrap();
    assert_eq!(db.execute("UPDATE remediation_requests SET status = 'resolved' WHERE id = 'remediation-storage' AND status = 'succeeded_pending_verify'", []).unwrap(), 1);
    let replay = commit(&state, &report);
    assert_eq!(receipt_bytes(&replay), receipt_bytes(&original));
    let guard = state.store.lock().unwrap();
    let sqlite = sqlite_test_store(&guard);
    assert_eq!(
        sqlite
            .find_remediation_request_record("remediation-storage")
            .unwrap()
            .unwrap()
            .status,
        "resolved"
    );
    assert_eq!(
        sqlite
            .list_audit_events_by_category(AuditCategory::Policy, 100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "remediation_job_succeeded_pending_verify")
            .count(),
        1
    );
}

#[test]
fn remediation_final_waits_for_complete_output_and_rejects_truncated_success() {
    use fleet_application::delivery::ControllerInboxFinalRecoveryRepository;

    let (_root, state, original) = fixture(false);
    let key = ReportKey::new(
        &original.controller_namespace,
        &original.agent_id,
        &original.job_id,
        &original.task_id,
        &original.report_id,
    )
    .unwrap();
    let mut body: V2FinalResultReportBody =
        serde_json::from_slice(&original.body_bytes().unwrap()).unwrap();
    body.output.stdout_chunks = 1;
    body.output.truncated = true;
    let report_for = |body: &V2FinalResultReportBody| {
        V2TaskReportWire::new(
            &key,
            ReportClass::FinalResult,
            &serde_json::to_vec(body).unwrap(),
        )
        .unwrap()
    };
    {
        let mut guard = state.store.lock().unwrap();
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "corr-storage",
                &report_for(&body),
                &state.identity,
                500_000,
                Some(&state.artifact_store),
            )
            .is_err()
        );
        assert!(
            sqlite_test_store(&guard)
                .load_pending_final_reports(10)
                .unwrap()
                .is_empty()
        );
    }
    body.output.truncated = false;
    let report = report_for(&body);
    {
        let mut guard = state.store.lock().unwrap();
        assert!(
            commit_authenticated_final_result_report_with_artifact_store(
                &mut guard,
                "agent-1",
                "corr-storage",
                &report,
                &state.identity,
                500_000,
                Some(&state.artifact_store),
            )
            .is_err()
        );
        let store = sqlite_test_store(&guard);
        assert_eq!(store.load_pending_final_reports(10).unwrap().len(), 1);
        assert_eq!(
            store
                .find_remediation_request_record("remediation-storage")
                .unwrap()
                .unwrap()
                .status,
            "running"
        );
        let output_key = ReportKey::new(
            &original.controller_namespace,
            "agent-1",
            "job-original",
            "task-original",
            "output-stdout-00000000000000000000",
        )
        .unwrap();
        let output = V2TaskReportWire::new(
            &output_key,
            ReportClass::Output,
            &serde_json::to_vec(&serde_json::json!({
                "stream": "stdout", "sequence": 0, "data": "fixture output"
            }))
            .unwrap(),
        )
        .unwrap();
        commit_authenticated_output_report(
            &mut guard,
            "agent-1",
            "corr-output",
            &output,
            &state.identity,
            500_001,
        )
        .unwrap();
    }
    let receipt = commit(&state, &report);
    assert!(matches!(
        receipt.payload,
        fleet_protocol::WirePayload::ReportReceipt(_)
    ));
    assert_original_result(&state);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_websocket_remediation_final_returns_signed_receipt() {
    let agent_keys = fleet_core::generate_agent_key_pair().unwrap();
    let (_root, state, report) = fixture_with_agent(false, Some(&agent_keys));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/api/agents/ws", get(axum_agent_websocket))
        .with_state(state.clone());
    let (shutdown, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = stopped.await;
            })
            .await
    });

    let client = tokio::task::spawn_blocking(move || -> Result<_, String> {
        use tungstenite::Message;

        fn send(
            socket: &mut tungstenite::WebSocket<std::net::TcpStream>,
            message: fleet_protocol::WireMessage,
        ) -> Result<(), String> {
            let body = fleet_protocol::encode_message(&message).map_err(|e| e.to_string())?;
            socket.send(Message::Text(body)).map_err(|e| e.to_string())
        }

        fn read(
            socket: &mut tungstenite::WebSocket<std::net::TcpStream>,
        ) -> Result<fleet_protocol::WireMessage, String> {
            loop {
                match socket.read().map_err(|e| e.to_string())? {
                    Message::Text(body) => {
                        return fleet_protocol::decode_message(&body).map_err(|e| e.to_string());
                    }
                    Message::Ping(body) => {
                        socket
                            .send(Message::Pong(body))
                            .map_err(|e| e.to_string())?;
                    }
                    Message::Close(_) => return Err("session closed before receipt".into()),
                    _ => {}
                }
            }
        }

        let stream = std::net::TcpStream::connect(address).map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        let (mut socket, _) = tungstenite::client(format!("ws://{address}/api/agents/ws"), stream)
            .map_err(|e| e.to_string())?;
        send(
            &mut socket,
            fleet_protocol::WireMessage::new(
                "msg-remediation-hello",
                "corr-remediation-session",
                Some("agent-1".into()),
                1,
                fleet_protocol::WirePayload::AgentHello {
                    agent_id: "agent-1".into(),
                    fingerprint: agent_keys.fingerprint,
                },
            ),
        )?;
        let fleet_protocol::WirePayload::AuthChallenge { nonce } = read(&mut socket)?.payload
        else {
            return Err("expected authentication challenge".into());
        };
        let signature = fleet_core::sign_challenge(&agent_keys.private_key_hex, &nonce)
            .map_err(|e| e.to_string())?;
        send(
            &mut socket,
            fleet_protocol::WireMessage::new(
                "msg-remediation-auth",
                "corr-remediation-session",
                Some("agent-1".into()),
                2,
                fleet_protocol::WirePayload::AuthResponse { nonce, signature },
            ),
        )?;
        if !matches!(
            read(&mut socket)?.payload,
            fleet_protocol::WirePayload::AuthAccepted { .. }
        ) {
            return Err("agent authentication failed".into());
        }
        send(
            &mut socket,
            fleet_protocol::WireMessage::new(
                "msg-remediation-heartbeat",
                "corr-remediation-session",
                Some("agent-1".into()),
                3,
                fleet_protocol::WirePayload::Heartbeat {
                    agent_id: "agent-1".into(),
                    status: "online".into(),
                },
            ),
        )?;
        send(
            &mut socket,
            fleet_protocol::WireMessage::new(
                "msg-remediation-final",
                "corr-remediation-final",
                Some("agent-1".into()),
                4,
                fleet_protocol::WirePayload::TaskReport(report),
            ),
        )?;
        loop {
            if let fleet_protocol::WirePayload::ReportReceipt(receipt) = read(&mut socket)?.payload
            {
                return Ok(receipt);
            }
        }
    });
    let result = tokio::time::timeout(Duration::from_secs(10), client).await;
    let _ = shutdown.send(());
    tokio::time::timeout(Duration::from_secs(6), server)
        .await
        .expect("fixture server did not stop")
        .expect("fixture server task failed")
        .expect("fixture server failed");
    {
        use fleet_application::delivery::ControllerInboxFinalRecoveryRepository;
        let guard = state.store.lock().unwrap();
        let store = sqlite_test_store(&guard);
        assert!(
            store
                .list_audit_events_by_category(AuditCategory::Security, 100)
                .unwrap()
                .iter()
                .all(|event| event.action != "websocket_invalid_heartbeat")
        );
        if matches!(&result, Ok(Ok(Err(_)))) {
            assert_eq!(
                store.load_pending_final_reports(10).unwrap().len(),
                1,
                "the authenticated final must reach the inbox before receipt failure"
            );
        }
    }
    let receipt = result
        .expect("fixture client timed out")
        .expect("fixture client task failed")
        .expect("authenticated final did not receive a stored receipt");
    assert_eq!(receipt.statement.agent_id, "agent-1");
    assert_eq!(receipt.statement.job_id, "job-original");
    assert_eq!(
        receipt.statement.disposition,
        fleet_protocol::receipt::ReportDispositionWire::Stored
    );
    assert!(
        fleet_core::verify_challenge_signature(
            &state.identity.public_key,
            &receipt.statement.signing_preimage().unwrap(),
            &receipt.signature_hex,
        )
        .unwrap()
    );
    assert_original_result(&state);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_verification_reaches_valid_intent_after_full_legacy_batch_without_repeated_audit()
{
    let (_root, mut state, report) = fixture(true);
    let (owner, context, _, calls) = observer(30);
    state.storage = Some(context);
    commit(&state, &report);
    {
        let store = state.store.lock().unwrap();
        let sqlite = sqlite_test_store(&store);
        for index in 0..MAX_REMEDIATION_VERIFICATION_RECOVERY_BATCH {
            let record = controller_remediation_request_record(
                &format!("a-legacy-{index:04}"),
                "agent-1",
                "missing-policy",
                "succeeded_pending_verify",
                None,
            );
            sqlite.save_remediation_request_record(&record).unwrap();
        }
    }
    let worker = start_remediation_verification_worker_with_interval(
        state.clone(),
        Duration::from_millis(5),
    );
    let previous = calls.load(Ordering::SeqCst);
    wait_for(|| calls.load(Ordering::SeqCst) >= previous + 3).await;
    let skipped = state
        .store
        .lock()
        .unwrap()
        .store_ref()
        .list_audit_events(100)
        .unwrap()
        .iter()
        .filter(|event| event.action == "remediation_verification_recovery_skipped")
        .count();
    assert_eq!(
        skipped, 0,
        "periodic passes must not append startup skip audit repeatedly"
    );
    wait_for(|| correlation(&state).is_some()).await;
    worker.shutdown().await.unwrap();
    assert_original_result(&state);
    owner.shutdown().unwrap();
}
