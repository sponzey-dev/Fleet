//! Canonical public/secret Controller report rejection, disposition and receipt boundaries.
use super::*;
use fleet_application::delivery::ControllerInboxFinalRecoveryRepository;
use fleet_domain::delivery::{ReportClass, ReportKey};

const DOCUMENT: &str = "apiVersion: fleet.sponzey.dev/v1alpha1\nkind: Runbook\nname: secret-report\nselector: role=web\nsteps:\n  - id: template\n    file.template:\n      dest: /private-test/value\n      content: public\n      secretRefs: unused=secret://fixture/value\n";

struct Fixture {
    root: PathBuf,
    store: ControllerStore,
    signer: ControllerIdentity,
    namespace: String,
    artifacts: Mutex<LocalArtifactStore>,
}
impl Fixture {
    fn new(label: &str) -> Self {
        Self::with_document(label, DOCUMENT)
    }
    fn with_document(label: &str, document: &str) -> Self {
        let root = artifact_test_root(label);
        std::fs::create_dir_all(&root).unwrap();
        let sqlite = SqliteStore::open(root.join("controller.db")).unwrap();
        save_test_agent(&sqlite, "agent-secret");
        let mut job = Job::new(
            JobId::new("job-secret").unwrap(),
            fleet_domain::TaskRisk::High,
            fleet_domain::ApprovalRequirement::AdminConfirmation,
            Duration::from_secs(30),
        );
        job.queue(true).unwrap();
        sqlite
            .save_runbook_job_record(
                &job,
                &fleet_domain::RunbookExecutionTask::new(document, Duration::from_secs(30))
                    .unwrap(),
            )
            .unwrap();
        save_test_assignment(&sqlite, "job-secret", "task-secret", "agent-secret");
        for (status, seconds) in [
            (AssignmentStatus::Dispatched, 1),
            (AssignmentStatus::Accepted, 2),
            (AssignmentStatus::Started, 3),
        ] {
            sqlite
                .update_task_assignment_status(
                    "task-secret",
                    status,
                    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
                    None,
                )
                .unwrap();
        }
        let namespace = sqlite.controller_delivery_identity().unwrap().namespace;
        let pair = fleet_core::generate_agent_key_pair().unwrap();
        let signer = ControllerIdentity {
            public_key: pair.public_key_hex,
            fingerprint: pair.fingerprint,
            private_key: pair.private_key_hex,
        };
        let artifacts = Mutex::new(LocalArtifactStore::new(root.join("artifacts")).unwrap());
        Self {
            root,
            store: ControllerStore::Sqlite(sqlite),
            signer,
            namespace,
            artifacts,
        }
    }
    fn report(
        &self,
        bytes: Option<Vec<u8>>,
        id: &str,
    ) -> fleet_protocol::delivery_v2::V2TaskReportWire {
        let (checksum, size) = match &bytes {
            Some(bytes) => (format!("{:x}", Sha256::digest(bytes)), bytes.len() as u64),
            None => ("a".repeat(64), 7),
        };
        let key = ReportKey::new(
            &self.namespace,
            "agent-secret",
            "job-secret",
            "task-secret",
            id,
        )
        .unwrap();
        let body = serde_json::to_vec(&fleet_protocol::delivery_v2::V2FinalResultReportBody {
            exit_code: 0,
            status: fleet_protocol::TaskResultStatus::Succeeded,
            reason: String::new(),
            artifacts: vec![fleet_protocol::TaskResultArtifactWire {
                artifact_id: "artifact-secret".to_owned(),
                step_id: "template:template".to_owned(),
                destination: "/private-test/value".to_owned(),
                checksum_sha256: checksum,
                size_bytes: size,
                retention_class: "rendered_template".to_owned(),
                content_bytes: bytes,
            }],
            output: fleet_protocol::delivery_v2::V2OutputSummary {
                stdout_chunks: 0,
                stderr_chunks: 0,
                truncated: false,
            },
        })
        .unwrap();
        fleet_protocol::delivery_v2::V2TaskReportWire::new(&key, ReportClass::FinalResult, &body)
            .unwrap()
    }
    fn commit(
        &mut self,
        report: &fleet_protocol::delivery_v2::V2TaskReportWire,
    ) -> Result<fleet_protocol::WireMessage, ControllerError> {
        commit_authenticated_final_result_report_with_artifact_store(
            &mut self.store,
            "agent-secret",
            "secret-report",
            report,
            &self.signer,
            500_000,
            Some(&self.artifacts),
        )
    }
    fn sqlite(&self) -> &SqliteStore {
        sqlite_test_store(&self.store)
    }
    fn reopen(&mut self) {
        let old = std::mem::replace(
            &mut self.store,
            ControllerStore::Sqlite(SqliteStore::in_memory().unwrap()),
        );
        drop(old);
        self.store =
            ControllerStore::Sqlite(SqliteStore::open(self.root.join("controller.db")).unwrap());
    }
}

#[test]
fn public_final_before_lifecycle_receipts_does_not_poison_reconnect() {
    let document = DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "");
    let mut fixture = Fixture::with_document("public-final-before-lifecycle", &document);
    let final_report = fixture.report(Some(b"public fixture body".to_vec()), "final-result");
    fixture.commit(&final_report).unwrap();
    fixture.reopen();
    for (id, body) in [
        ("task-ack", br#"{"event":"task_ack"}"#.as_slice()),
        ("task-started", br#"{"event":"task_started"}"#.as_slice()),
    ] {
        let key = ReportKey::new(
            &fixture.namespace,
            "agent-secret",
            "job-secret",
            "task-secret",
            id,
        )
        .unwrap();
        let report =
            fleet_protocol::delivery_v2::V2TaskReportWire::new(&key, ReportClass::Lifecycle, body)
                .unwrap();
        let receipt = commit_authenticated_task_lifecycle_report(
            &mut fixture.store,
            "agent-secret",
            "late-public",
            &report,
            &fixture.signer,
            501_000,
        )
        .expect("already committed final must not strand earlier lifecycle reports");
        assert!(matches!(
            receipt.payload,
            fleet_protocol::WirePayload::ReportReceipt(_)
        ));
        fixture.reopen();
        let replay = commit_authenticated_task_lifecycle_report(
            &mut fixture.store,
            "agent-secret",
            "late-public",
            &report,
            &fixture.signer,
            502_000,
        )
        .unwrap();
        assert_eq!(receipt.payload, replay.payload);
        assert_eq!(
            fixture
                .sqlite()
                .find_task_assignment_status("task-secret")
                .unwrap(),
            Some("succeeded".into())
        );
        assert_eq!(
            fixture
                .sqlite()
                .find_job_status_value("job-secret")
                .unwrap(),
            Some("success".into())
        );
    }
    assert!(
        fixture
            .artifacts
            .lock()
            .unwrap()
            .get(
                &ArtifactId::new("artifact-secret").unwrap(),
                ArtifactRetentionClass::RenderedTemplate
            )
            .unwrap()
            .is_some()
    );
    let key = ReportKey::new(
        &fixture.namespace,
        "agent-secret",
        "job-secret",
        "task-secret",
        "task-rejected",
    )
    .unwrap();
    let rejected = fleet_protocol::delivery_v2::V2TaskReportWire::new(
        &key,
        ReportClass::Lifecycle,
        br#"{"event":"task_rejected","reason_code":"invalid_signature","reason":"late rejection"}"#,
    )
    .unwrap();
    assert!(
        commit_authenticated_task_lifecycle_report(
            &mut fixture.store,
            "agent-secret",
            "late-public",
            &rejected,
            &fixture.signer,
            503_000
        )
        .is_err(),
        "a committed final must not authorize a contradictory rejection"
    );
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn secret_report_body_is_rejected_before_inbox_and_artifact_put_including_empty_body() {
    for (case, bytes) in [b"forbidden-secret-report-fixture".to_vec(), Vec::new()]
        .into_iter()
        .enumerate()
    {
        let mut fixture = Fixture::new(&format!("secret-report-early-reject-{case}"));
        let report = fixture.report(Some(bytes), "final");
        let result = fixture.commit(&report);
        assert!(result.is_err(), "secret body must be rejected");
        assert!(result.unwrap_err().to_string().contains("secret-bearing"));
        assert!(
            fixture
                .sqlite()
                .load_pending_final_reports(10)
                .unwrap()
                .is_empty()
        );
        assert!(
            fixture
                .artifacts
                .lock()
                .unwrap()
                .get(
                    &ArtifactId::new("artifact-secret").unwrap(),
                    ArtifactRetentionClass::RenderedTemplate
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fixture
                .sqlite()
                .find_task_assignment_status("task-secret")
                .unwrap(),
            Some("started".to_owned())
        );
    }
}

#[test]
fn remediation_artifact_final_preserves_canonical_secret_body_policy() {
    for secret in [false, true] {
        let document = if secret {
            DOCUMENT.to_owned()
        } else {
            DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "")
        };
        let mut fixture = Fixture::with_document(
            if secret {
                "remediation-secret-metadata"
            } else {
                "remediation-public-artifact"
            },
            &document,
        );
        fixture
            .sqlite()
            .save_remediation_request_record(&controller_remediation_request_record(
                "remediation-artifact",
                "agent-secret",
                "policy-artifact",
                "running",
                Some("job-secret"),
            ))
            .unwrap();
        if secret {
            for bytes in [b"synthetic-secret".to_vec(), Vec::new()] {
                let rejected = fixture.report(Some(bytes), "rejected-secret-body");
                assert!(fixture.commit(&rejected).is_err());
                assert!(
                    fixture
                        .sqlite()
                        .load_pending_final_reports(10)
                        .unwrap()
                        .is_empty()
                );
                assert_eq!(
                    fixture
                        .sqlite()
                        .find_remediation_request_record("remediation-artifact")
                        .unwrap()
                        .unwrap()
                        .status,
                    "running"
                );
            }
        }
        let expected_body = (!secret).then(|| b"public fixture body".to_vec());
        let report = fixture.report(expected_body.clone(), "remediation-final");
        let receipt = fixture.commit(&report).unwrap();
        assert!(matches!(
            receipt.payload,
            fleet_protocol::WirePayload::ReportReceipt(_)
        ));
        assert_eq!(
            fixture
                .sqlite()
                .find_remediation_request_record("remediation-artifact")
                .unwrap()
                .unwrap()
                .status,
            "succeeded_pending_verify"
        );
        let artifacts = fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(
            fixture
                .artifacts
                .lock()
                .unwrap()
                .get(&artifacts[0].id, artifacts[0].retention_class)
                .unwrap(),
            expected_body
        );
    }
}

#[test]
fn remediation_artifact_put_failure_preserves_result_until_retry() {
    let document = DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "");
    let mut fixture = Fixture::with_document("remediation-artifact-put-failure", &document);
    fixture
        .sqlite()
        .save_remediation_request_record(&controller_remediation_request_record(
            "remediation-artifact",
            "agent-secret",
            "policy-artifact",
            "running",
            Some("job-secret"),
        ))
        .unwrap();
    let report = fixture.report(Some(b"public fixture body".to_vec()), "remediation-final");
    let artifact_root = fixture.root.join("artifacts");
    std::fs::write(&artifact_root, b"fixture prevents directory creation").unwrap();
    let prior_job = fixture
        .sqlite()
        .find_job_status_value("job-secret")
        .unwrap();
    assert!(fixture.commit(&report).is_err());
    assert_eq!(
        fixture
            .sqlite()
            .find_job_status_value("job-secret")
            .unwrap(),
        prior_job
    );
    assert_eq!(
        fixture
            .sqlite()
            .find_task_assignment_status("task-secret")
            .unwrap()
            .as_deref(),
        Some("started")
    );
    assert_eq!(
        fixture
            .sqlite()
            .find_remediation_request_record("remediation-artifact")
            .unwrap()
            .unwrap()
            .status,
        "running"
    );
    assert!(
        fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fixture
            .sqlite()
            .load_pending_final_reports(10)
            .unwrap()
            .len(),
        1
    );
    assert!(
        fixture
            .sqlite()
            .list_audit_events_by_category(AuditCategory::Policy, 100)
            .unwrap()
            .iter()
            .all(|event| event.action != "remediation_job_succeeded_pending_verify")
    );
    let db = rusqlite::Connection::open(fixture.root.join("controller.db")).unwrap();
    let receipts: i64 = db
        .query_row(
            "SELECT count(*) FROM controller_report_receipts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(receipts, 0);
    std::fs::remove_file(artifact_root).unwrap();
    let receipt = fixture.commit(&report).unwrap();
    assert!(matches!(
        receipt.payload,
        fleet_protocol::WirePayload::ReportReceipt(_)
    ));
    assert_eq!(
        fixture
            .sqlite()
            .find_remediation_request_record("remediation-artifact")
            .unwrap()
            .unwrap()
            .status,
        "succeeded_pending_verify"
    );
    assert_eq!(
        fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn remediation_artifact_lost_receipt_recovers_without_republishing() {
    let document = DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "");
    let mut fixture = Fixture::with_document("remediation-artifact-lost-receipt", &document);
    fixture
        .sqlite()
        .save_remediation_request_record(&controller_remediation_request_record(
            "remediation-artifact",
            "agent-secret",
            "policy-artifact",
            "running",
            Some("job-secret"),
        ))
        .unwrap();
    let report = fixture.report(Some(b"public fixture body".to_vec()), "remediation-final");
    let bad_signer = ControllerIdentity {
        private_key: "invalid-private-key".to_owned(),
        public_key: fixture.signer.public_key.clone(),
        fingerprint: fixture.signer.fingerprint.clone(),
    };
    assert!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut fixture.store,
            "agent-secret",
            "lost",
            &report,
            &bad_signer,
            500_000,
            Some(&fixture.artifacts),
        )
        .is_err()
    );
    let original = fixture
        .sqlite()
        .list_rendered_artifact_metadata_for_job("job-secret")
        .unwrap();
    assert_eq!(original.len(), 1);
    assert_eq!(
        fixture
            .sqlite()
            .find_remediation_request_record("remediation-artifact")
            .unwrap()
            .unwrap()
            .status,
        "succeeded_pending_verify"
    );
    fixture.reopen();
    let recovered = run_pending_final_result_recovery_pass(
        &mut fixture.store,
        &fixture.artifacts,
        &fixture.signer,
        600_000,
    )
    .unwrap();
    assert_eq!(recovered.failed_count, 0);
    assert_eq!(recovered.receipt_recovered_count, 1);
    assert_eq!(recovered.receipts.len(), 1);
    // A committed duplicate must not depend on, or call, an artifact store.
    let replay = commit_authenticated_final_result_report_with_artifact_store(
        &mut fixture.store,
        "agent-secret",
        "replay",
        &report,
        &fixture.signer,
        700_000,
        None,
    )
    .unwrap();
    assert_eq!(replay.payload, recovered.receipts[0].1.payload);
    assert_eq!(
        fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap(),
        original
    );
    assert_eq!(
        fixture
            .artifacts
            .lock()
            .unwrap()
            .get(&original[0].id, original[0].retention_class)
            .unwrap(),
        Some(b"public fixture body".to_vec())
    );
    assert_eq!(
        fixture
            .sqlite()
            .list_audit_events_by_category(AuditCategory::Policy, 100)
            .unwrap()
            .iter()
            .filter(|event| event.action == "remediation_job_succeeded_pending_verify")
            .count(),
        1
    );
}

#[test]
fn late_remediation_artifacts_are_not_published_and_secret_bodies_are_rejected() {
    for (secret, g2) in [(false, false), (false, true), (true, false), (true, true)] {
        let document = if secret {
            DOCUMENT.to_owned()
        } else {
            DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "")
        };
        let mut fixture =
            Fixture::with_document(&format!("late-remediation-{secret}-{g2}"), &document);
        fixture
            .sqlite()
            .save_remediation_request_record(&controller_remediation_request_record(
                "remediation-artifact",
                "agent-secret",
                "policy-artifact",
                "running",
                Some("job-secret"),
            ))
            .unwrap();
        if g2 {
            assert_eq!(
                run_assignment_recovery_once(
                    &mut fixture.store,
                    UNIX_EPOCH + Duration::from_secs(431)
                )
                .unwrap()
                .recovered_count,
                1
            );
        } else {
            fixture
                .sqlite()
                .update_task_assignment_status(
                    "task-secret",
                    AssignmentStatus::Canceled,
                    UNIX_EPOCH + Duration::from_secs(100),
                    Some("fixture cancel"),
                )
                .unwrap();
            fixture
                .sqlite()
                .recompute_job_status_from_assignments("job-secret")
                .unwrap();
            let db = rusqlite::Connection::open(fixture.root.join("controller.db")).unwrap();
            assert_eq!(db.execute("UPDATE remediation_requests SET status='canceled',updated_at=100 WHERE id='remediation-artifact'", []).unwrap(), 1);
        }
        let expected = if g2 { "failed" } else { "canceled" };
        if secret {
            for body in [Vec::new(), b"synthetic-secret".to_vec()] {
                let invalid = fixture.report(Some(body), "secret-rejected");
                assert!(fixture.commit(&invalid).is_err());
            }
        }
        let original = if secret {
            None
        } else {
            let bytes = b"previous public body".to_vec();
            let checksum = controller_test_artifact_checksum(&bytes);
            let metadata = RenderedArtifactMetadata::new(
                ArtifactId::new("artifact-secret").unwrap(),
                JobId::new("job-secret").unwrap(),
                AgentId::new("agent-secret").unwrap(),
                TaskId::new("task-secret").unwrap(),
                "/private-test/value",
                checksum.clone(),
                bytes.len() as u64,
                ArtifactRetentionClass::RenderedTemplate,
                UNIX_EPOCH,
            )
            .unwrap();
            fixture
                .artifacts
                .lock()
                .unwrap()
                .put(fleet_application::ArtifactStorePut {
                    id: metadata.id.clone(),
                    retention_class: metadata.retention_class,
                    expected_checksum: checksum,
                    bytes: bytes.clone(),
                })
                .unwrap();
            fixture
                .sqlite()
                .save_rendered_artifact_metadata_record(&metadata)
                .unwrap();
            Some((metadata, bytes))
        };
        let report = fixture.report(
            if secret {
                None
            } else {
                Some(b"public late body".to_vec())
            },
            "remediation-final",
        );
        if !secret {
            let mut corrupted: fleet_protocol::delivery_v2::V2FinalResultReportBody =
                serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
            corrupted.artifacts[0].checksum_sha256 = "0".repeat(64);
            let key = ReportKey::new(
                &fixture.namespace,
                "agent-secret",
                "job-secret",
                "task-secret",
                "corrupted",
            )
            .unwrap();
            let invalid = fleet_protocol::delivery_v2::V2TaskReportWire::new(
                &key,
                ReportClass::FinalResult,
                &serde_json::to_vec(&corrupted).unwrap(),
            )
            .unwrap();
            assert!(fixture.commit(&invalid).is_err());
        }
        let receipt = fixture.commit(&report).unwrap();
        assert!(matches!(
            receipt.payload,
            fleet_protocol::WirePayload::ReportReceipt(_)
        ));
        assert_eq!(
            fixture
                .sqlite()
                .find_remediation_request_record("remediation-artifact")
                .unwrap()
                .unwrap()
                .status,
            expected
        );
        assert_eq!(
            fixture
                .sqlite()
                .find_task_assignment_status("task-secret")
                .unwrap()
                .as_deref(),
            Some(expected)
        );
        let metadata = fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap();
        assert_eq!(
            metadata,
            original
                .as_ref()
                .map(|(metadata, _)| vec![metadata.clone()])
                .unwrap_or_default()
        );
        let id = ArtifactId::new("artifact-secret").unwrap();
        assert_eq!(
            fixture
                .artifacts
                .lock()
                .unwrap()
                .get(&id, ArtifactRetentionClass::RenderedTemplate)
                .unwrap(),
            original.as_ref().map(|(_, bytes)| bytes.clone())
        );
        fixture.reopen();
        assert_eq!(fixture.commit(&report).unwrap().payload, receipt.payload);
    }
}

#[test]
fn secret_metadata_receipt_preserves_g2_or_cancel_and_replays_after_reopen() {
    for state in ["started", "g2", "canceled"] {
        let mut fixture = Fixture::new(&format!("secret-metadata-receipt-{state}"));
        let expected_terminal = match state {
            "g2" => {
                let recovered = run_assignment_recovery_once(
                    &mut fixture.store,
                    SystemTime::UNIX_EPOCH + Duration::from_secs(431),
                )
                .unwrap();
                assert_eq!(recovered.recovered_count, 1);
                "failed"
            }
            "canceled" => {
                fixture
                    .sqlite()
                    .update_task_assignment_status(
                        "task-secret",
                        AssignmentStatus::Canceled,
                        SystemTime::UNIX_EPOCH + Duration::from_secs(100),
                        Some("operator requested cancel"),
                    )
                    .unwrap();
                fixture
                    .sqlite()
                    .recompute_job_status_from_assignments("job-secret")
                    .unwrap();
                "canceled"
            }
            _ => "succeeded",
        };
        let report = fixture.report(None, "metadata-final");
        let first = fixture.commit(&report).unwrap();
        let fleet_protocol::WirePayload::ReportReceipt(receipt) = first.payload else {
            panic!("receipt")
        };
        assert!(
            fleet_core::verify_challenge_signature(
                &fixture.signer.public_key,
                &receipt.statement.signing_preimage().unwrap(),
                &receipt.signature_hex
            )
            .unwrap()
        );
        assert_eq!(
            fixture
                .sqlite()
                .find_task_assignment_status("task-secret")
                .unwrap()
                .as_deref(),
            Some(expected_terminal)
        );
        let expected_artifacts = usize::from(state == "started");
        assert_eq!(
            fixture
                .sqlite()
                .list_rendered_artifact_metadata_for_job("job-secret")
                .unwrap()
                .len(),
            expected_artifacts
        );
        assert!(
            fixture
                .artifacts
                .lock()
                .unwrap()
                .get(
                    &ArtifactId::new("artifact-secret").unwrap(),
                    ArtifactRetentionClass::RenderedTemplate
                )
                .unwrap()
                .is_none()
        );
        fixture.reopen();
        let replay = fixture.commit(&report).unwrap();
        let fleet_protocol::WirePayload::ReportReceipt(replayed) = replay.payload else {
            panic!("receipt")
        };
        assert_eq!(replayed, receipt);
        assert_eq!(
            fixture
                .sqlite()
                .find_task_assignment_status("task-secret")
                .unwrap()
                .as_deref(),
            Some(expected_terminal)
        );
        assert_eq!(
            fixture
                .sqlite()
                .list_rendered_artifact_metadata_for_job("job-secret")
                .unwrap()
                .len(),
            expected_artifacts
        );
    }
}

#[test]
fn secret_metadata_rejects_foreign_scope_digest_and_gap_without_blocking_valid_final() {
    let mut fixture = Fixture::new("secret-metadata-scope-and-output");
    let report = fixture.report(None, "final");
    for field in ["agent", "namespace", "task", "digest"] {
        let mut forged = report.clone();
        match field {
            "agent" => forged.agent_id = "agent-other".to_owned(),
            "namespace" => forged.controller_namespace = "0".repeat(64),
            "task" => forged.task_id = "task-other".to_owned(),
            _ => forged.digest_hex = "0".repeat(64),
        }
        assert!(fixture.commit(&forged).is_err());
        assert!(
            fixture
                .sqlite()
                .load_pending_final_reports(10)
                .unwrap()
                .is_empty()
        );
    }
    let mut body: fleet_protocol::delivery_v2::V2FinalResultReportBody =
        serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
    body.output.stdout_chunks = 1;
    let key = ReportKey::new(
        &fixture.namespace,
        "agent-secret",
        "job-secret",
        "task-secret",
        "gap",
    )
    .unwrap();
    let gap = fleet_protocol::delivery_v2::V2TaskReportWire::new(
        &key,
        ReportClass::FinalResult,
        &serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    assert!(fixture.commit(&gap).is_err());
    assert_eq!(
        fixture
            .sqlite()
            .find_task_assignment_status("task-secret")
            .unwrap()
            .as_deref(),
        Some("started")
    );
    assert!(fixture.commit(&report).is_ok());
    assert_eq!(
        fixture
            .sqlite()
            .find_task_assignment_status("task-secret")
            .unwrap()
            .as_deref(),
        Some("succeeded")
    );
}

#[test]
fn secret_metadata_committed_before_receipt_failure_recovers_after_reopen() {
    let mut fixture = Fixture::new("secret-metadata-receipt-failure");
    assert_eq!(
        run_assignment_recovery_once(
            &mut fixture.store,
            SystemTime::UNIX_EPOCH + Duration::from_secs(431)
        )
        .unwrap()
        .recovered_count,
        1
    );
    let report = fixture.report(None, "final");
    let bad_signer = ControllerIdentity {
        private_key: "invalid-private-key".to_owned(),
        public_key: fixture.signer.public_key.clone(),
        fingerprint: fixture.signer.fingerprint.clone(),
    };
    assert!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut fixture.store,
            "agent-secret",
            "secret-report",
            &report,
            &bad_signer,
            500_000,
            Some(&fixture.artifacts)
        )
        .is_err()
    );
    assert!(
        fixture
            .sqlite()
            .load_pending_final_reports(10)
            .unwrap()
            .is_empty()
    );
    let count = fixture
        .sqlite()
        .list_audit_events_by_category(AuditCategory::Job, 50)
        .unwrap()
        .iter()
        .filter(|e| e.action == "assignment_late_final_result_received")
        .count();
    assert_eq!(count, 1);
    fixture.reopen();
    assert!(fixture.commit(&report).is_ok());
    assert_eq!(
        fixture
            .sqlite()
            .list_audit_events_by_category(AuditCategory::Job, 50)
            .unwrap()
            .iter()
            .filter(|e| e.action == "assignment_late_final_result_received")
            .count(),
        count
    );
    assert_eq!(
        fixture
            .sqlite()
            .find_task_assignment_status("task-secret")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    assert!(
        fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn secret_metadata_size_limit_is_enforced_before_staging() {
    let mut fixture = Fixture::new("secret-metadata-bound");
    let report = fixture.report(None, "oversize");
    let mut body: fleet_protocol::delivery_v2::V2FinalResultReportBody =
        serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
    body.reason = "m".repeat(fleet_domain::secret_preparation::SECRET_MAX_FINAL_BODY_BYTES);
    let key = ReportKey::new(
        &fixture.namespace,
        "agent-secret",
        "job-secret",
        "task-secret",
        "oversize",
    )
    .unwrap();
    let report = fleet_protocol::delivery_v2::V2TaskReportWire::new(
        &key,
        ReportClass::FinalResult,
        &serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    assert!(fixture.commit(&report).is_err());
    assert!(
        fixture
            .sqlite()
            .load_pending_final_reports(10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fixture
            .sqlite()
            .find_task_assignment_status("task-secret")
            .unwrap()
            .as_deref(),
        Some("started")
    );
}

#[test]
fn ordinary_artifact_late_g2_or_cancel_preserves_existing_body_and_returns_receipt() {
    let document = DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "");
    for canceled in [false, true] {
        let mut fixture = Fixture::with_document("ordinary-late-artifact-disposition", &document);
        let report = fixture.report(Some(b"different late body".to_vec()), "final-result");
        let mut body: fleet_protocol::delivery_v2::V2FinalResultReportBody =
            serde_json::from_slice(&report.body_bytes().unwrap()).unwrap();
        let mut new_artifact = body.artifacts[0].clone();
        new_artifact.artifact_id = "new-late-artifact".to_owned();
        body.artifacts.push(new_artifact);
        let key = ReportKey::new(
            &fixture.namespace,
            "agent-secret",
            "job-secret",
            "task-secret",
            "final-result",
        )
        .unwrap();
        let report = fleet_protocol::delivery_v2::V2TaskReportWire::new(
            &key,
            ReportClass::FinalResult,
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        // Stage while active, then let cancellation/G2 overtake final effects.
        fleet_application::delivery::StageControllerInboxReport::execute(
            &mut fixture.store,
            "agent-secret",
            &fixture.namespace,
            4 * 1024 * 1024,
            &fleet_application::delivery::ControllerInboxReport::new(
                key.clone(),
                ReportClass::FinalResult,
                report.body_bytes().unwrap(),
            ),
        )
        .unwrap();
        if canceled {
            fixture
                .sqlite()
                .update_task_assignment_status(
                    "task-secret",
                    AssignmentStatus::Canceled,
                    UNIX_EPOCH + Duration::from_secs(100),
                    Some("operator requested cancel"),
                )
                .unwrap();
            fixture
                .sqlite()
                .recompute_job_status_from_assignments("job-secret")
                .unwrap();
        } else {
            assert_eq!(
                run_assignment_recovery_once(
                    &mut fixture.store,
                    UNIX_EPOCH + Duration::from_secs(431)
                )
                .unwrap()
                .recovered_count,
                1
            );
        }
        let before_status = fixture
            .sqlite()
            .list_task_assignment_summaries_for_job("job-secret")
            .unwrap();
        let before_job = fixture
            .sqlite()
            .find_job_status_value("job-secret")
            .unwrap();
        let original = b"previous committed body".to_vec();
        let checksum = controller_test_artifact_checksum(&original);
        let metadata = RenderedArtifactMetadata::new(
            ArtifactId::new("artifact-secret").unwrap(),
            JobId::new("job-secret").unwrap(),
            AgentId::new("agent-secret").unwrap(),
            TaskId::new("task-secret").unwrap(),
            "/private-test/value",
            checksum.clone(),
            original.len() as u64,
            ArtifactRetentionClass::RenderedTemplate,
            UNIX_EPOCH,
        )
        .unwrap();
        fixture
            .artifacts
            .lock()
            .unwrap()
            .put(fleet_application::ArtifactStorePut {
                id: metadata.id.clone(),
                retention_class: metadata.retention_class,
                expected_checksum: checksum,
                bytes: original.clone(),
            })
            .unwrap();
        fixture
            .sqlite()
            .save_rendered_artifact_metadata_record(&metadata)
            .unwrap();
        let first = fixture
            .commit(&report)
            .expect("canonical ordinary late report requires durable no-effect disposition");
        let fleet_protocol::WirePayload::ReportReceipt(receipt) = &first.payload else {
            panic!("signed stored receipt")
        };
        assert!(
            fleet_core::verify_challenge_signature(
                &fixture.signer.public_key,
                &receipt.statement.signing_preimage().unwrap(),
                &receipt.signature_hex
            )
            .unwrap()
        );
        assert_eq!(receipt.statement.digest_hex, report.digest_hex);
        assert_eq!(
            receipt.statement.store_epoch,
            fixture
                .sqlite()
                .controller_delivery_identity()
                .unwrap()
                .store_epoch
        );
        assert_eq!(
            fixture
                .sqlite()
                .list_task_assignment_summaries_for_job("job-secret")
                .unwrap(),
            before_status
        );
        assert_eq!(
            fixture
                .sqlite()
                .find_job_status_value("job-secret")
                .unwrap(),
            before_job
        );
        assert_eq!(
            fixture
                .sqlite()
                .list_rendered_artifact_metadata_for_job("job-secret")
                .unwrap(),
            vec![metadata.clone()]
        );
        assert_eq!(
            fixture
                .artifacts
                .lock()
                .unwrap()
                .get(&metadata.id, metadata.retention_class)
                .unwrap(),
            Some(original)
        );
        assert_eq!(
            fixture
                .artifacts
                .lock()
                .unwrap()
                .get(
                    &ArtifactId::new("new-late-artifact").unwrap(),
                    metadata.retention_class
                )
                .unwrap(),
            None
        );
        assert!(
            fixture
                .sqlite()
                .load_pending_final_reports(10)
                .unwrap()
                .is_empty()
        );
        let action = if canceled {
            "assignment_canceled_final_result_received"
        } else {
            "assignment_late_final_result_received"
        };
        let audit = fixture
            .sqlite()
            .list_audit_events_by_category(AuditCategory::Job, 50)
            .unwrap();
        assert_eq!(
            audit.iter().filter(|event| event.action == action).count(),
            1
        );
        assert!(
            audit
                .iter()
                .filter(|event| event.action == action)
                .all(|event| event.value == fleet_domain::AuditValue::Redacted)
        );
        fixture.reopen();
        assert_eq!(fixture.commit(&report).unwrap().payload, first.payload);
        assert_eq!(
            fixture
                .sqlite()
                .list_rendered_artifact_metadata_for_job("job-secret")
                .unwrap(),
            vec![metadata]
        );
    }
}

#[test]
fn ordinary_artifact_committed_before_receipt_failure_recovers_once_after_reopen() {
    let document = DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "");
    let mut fixture = Fixture::with_document("ordinary-artifact-lost-receipt", &document);
    let report = fixture.report(Some(b"public committed body".to_vec()), "final-result");
    let bad_signer = ControllerIdentity {
        private_key: "invalid-private-key".to_owned(),
        public_key: fixture.signer.public_key.clone(),
        fingerprint: fixture.signer.fingerprint.clone(),
    };
    assert!(
        commit_authenticated_final_result_report_with_artifact_store(
            &mut fixture.store,
            "agent-secret",
            "lost-receipt",
            &report,
            &bad_signer,
            500_000,
            Some(&fixture.artifacts)
        )
        .is_err()
    );
    assert_eq!(
        fixture
            .sqlite()
            .find_task_assignment_status("task-secret")
            .unwrap()
            .as_deref(),
        Some("succeeded")
    );
    assert!(
        fixture
            .sqlite()
            .load_pending_final_reports(10)
            .unwrap()
            .is_empty()
    );
    let before = fixture
        .sqlite()
        .list_rendered_artifact_metadata_for_job("job-secret")
        .unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(
        fixture
            .artifacts
            .lock()
            .unwrap()
            .get(&before[0].id, before[0].retention_class)
            .unwrap(),
        Some(b"public committed body".to_vec())
    );
    fixture.reopen();
    let recovered = run_pending_final_result_recovery_pass(
        &mut fixture.store,
        &fixture.artifacts,
        &fixture.signer,
        600_000,
    )
    .unwrap();
    assert_eq!(recovered.failed_count, 0);
    assert_eq!(recovered.receipts.len(), 1);
    let expected = recovered.receipts[0].1.payload.clone();
    let repeated = commit_authenticated_final_result_report_with_artifact_store(
        &mut fixture.store,
        "agent-secret",
        "lost-receipt-replay",
        &report,
        &fixture.signer,
        700_000,
        None,
    )
    .unwrap();
    assert_eq!(repeated.payload, expected);
    assert_eq!(
        fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap(),
        before
    );
    assert_eq!(
        fixture
            .sqlite()
            .list_audit_events_by_category(AuditCategory::Job, 50)
            .unwrap()
            .iter()
            .filter(|event| event.action == "job_completed")
            .count(),
        1
    );
    let recovered_again = run_pending_final_result_recovery_pass(
        &mut fixture.store,
        &fixture.artifacts,
        &fixture.signer,
        800_000,
    )
    .unwrap();
    assert!(recovered_again.receipts.is_empty());
}

#[test]
fn ordinary_artifact_epoch_change_reissues_receipt_without_repeating_body_or_effect() {
    let document = DOCUMENT.replace("      secretRefs: unused=secret://fixture/value\n", "");
    let mut fixture = Fixture::with_document("ordinary-artifact-new-epoch", &document);
    let report = fixture.report(Some(b"public epoch fixture".to_vec()), "final-result");
    let first = fixture.commit(&report).unwrap();
    let fleet_protocol::WirePayload::ReportReceipt(old) = first.payload else {
        panic!("old receipt")
    };
    let before = fixture
        .sqlite()
        .list_rendered_artifact_metadata_for_job("job-secret")
        .unwrap();
    let identity = match &mut fixture.store {
        ControllerStore::Sqlite(store) => {
            fleet_application::delivery::RotateControllerStoreEpoch::execute(store).unwrap()
        }
        #[cfg(feature = "postgres")]
        ControllerStore::Postgres(_) => panic!("owned SQLite fixture required"),
    };
    assert_eq!(identity.namespace, old.statement.controller_namespace);
    assert_ne!(identity.store_epoch, old.statement.store_epoch);
    fixture.reopen();
    let replay = commit_authenticated_final_result_report_with_artifact_store(
        &mut fixture.store,
        "agent-secret",
        "new-epoch",
        &report,
        &fixture.signer,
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
            &fixture.signer.public_key,
            &new.statement.signing_preimage().unwrap(),
            &new.signature_hex
        )
        .unwrap()
    );
    assert_eq!(
        fixture
            .sqlite()
            .list_rendered_artifact_metadata_for_job("job-secret")
            .unwrap(),
        before
    );
    assert_eq!(
        fixture
            .sqlite()
            .list_audit_events_by_category(AuditCategory::Job, 50)
            .unwrap()
            .iter()
            .filter(|event| event.action == "job_completed")
            .count(),
        1
    );
    assert_eq!(
        fixture
            .artifacts
            .lock()
            .unwrap()
            .get(&before[0].id, before[0].retention_class)
            .unwrap(),
        Some(b"public epoch fixture".to_vec())
    );
}
