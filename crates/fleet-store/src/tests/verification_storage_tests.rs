//! Verification creation cannot consume an already reported remediation result.

use super::*;
use fleet_application::storage_admission::{
    NewJobCommitError, NewWorkStorageCheck, StorageAdmissionError,
};
use fleet_domain::storage_pressure::CapacityBlockReason;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) struct Guard {
    pub(crate) calls: AtomicUsize,
    pub(crate) reject_at: usize,
    pub(crate) reason: CapacityBlockReason,
}
impl NewWorkStorageCheck for Guard {
    fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
        if self.calls.fetch_add(1, Ordering::Relaxed) + 1 == self.reject_at {
            Err(StorageAdmissionError::new(self.reason))
        } else {
            Ok(())
        }
    }
}
pub(crate) fn input<R>(store: &mut R) -> AppRemediationVerificationJobPersistenceInput
where
    R: fleet_application::AgentRepository<Error = StoreError>
        + RemediationRequestRepository<Error = StoreError>,
{
    fleet_application::AgentRepository::save(store, agent()).unwrap();
    let mut record = remediation_request_record("remediation-storage", "a1", "nginx-running");
    record.status = "succeeded_pending_verify".into();
    record.policy_version = Some(1);
    record.job_id = Some("existing-execution".into());
    RemediationRequestRepository::save_remediation_request(store, record).unwrap();
    let task = DriftCheckTask::new(
        "apiVersion: fleet.sponzey.dev/v1alpha1",
        Duration::from_secs(30),
    )
    .unwrap();
    let mut job = Job::new(
        JobId::new("job-storage-verification").unwrap(),
        task.risk(),
        fleet_domain::ApprovalRequirement::NotRequired,
        Duration::from_secs(30),
    );
    job.queue(false).unwrap();
    AppRemediationVerificationJobPersistenceInput {
        remediation_id: "remediation-storage".into(),
        job,
        task,
        assignment: task_envelope_for_job(
            "job-storage-verification",
            "a1",
            "nonce-storage-verification",
            "task-storage-verification",
        ),
        provenance: DriftJobProvenance::remediation_verification("nginx-running", 1),
        audit: AuditEvent {
            category: AuditCategory::Policy,
            action: "remediation_verification_created".into(),
            actor: AuditActor::new("controller"),
            target: AuditTarget::new("a1"),
            value: AuditValue::Redacted,
            occurred_at: SystemTime::UNIX_EPOCH,
        },
    }
}

#[test]
fn verification_storage_refusal_rolls_back_every_new_effect_and_preserves_pending_result() {
    for (reject_at, reason) in [
        (1, CapacityBlockReason::LowSpace),
        (1, CapacityBlockReason::Unavailable),
        (2, CapacityBlockReason::Stale),
    ] {
        let mut store = SqliteStore::in_memory().unwrap();
        let input = input(&mut store);
        let before =
            RemediationRequestRepository::find_remediation_request(&store, &input.remediation_id)
                .unwrap();
        let guard = Guard {
            calls: AtomicUsize::new(0),
            reject_at,
            reason,
        };
        let result = RemediationVerificationJobRepository::commit_new_remediation_verification_job(
            &mut store,
            input.clone(),
            &guard,
        );
        assert!(matches!(result, Err(NewJobCommitError::Storage(error)) if error.reason()==reason));
        for table in [
            "jobs",
            "task_assignments",
            "job_targets",
            "remediation_verification_jobs",
            "audit_events",
        ] {
            assert_eq!(row_count(&store, table), 0, "{table}");
        }
        assert_eq!(
            RemediationRequestRepository::find_remediation_request(&store, &input.remediation_id)
                .unwrap(),
            before
        );
    }
}

pub(crate) fn assert_recovery_pages<R>(store: &mut R)
where
    R: fleet_application::AgentRepository<Error = StoreError>
        + RemediationRequestRepository<Error = StoreError>
        + fleet_application::RemediationVerificationRecoveryRepository<Error = StoreError>,
{
    use fleet_application::{
        ListPendingRemediationVerificationRecovery, RemediationVerificationRecoveryPosition,
    };
    fleet_application::AgentRepository::save(store, agent()).unwrap();
    let mut expected = Vec::new();
    for (id, seconds) in [("page-a", 1), ("page-b", 1), ("page-c", 2)] {
        let mut record = remediation_request_record(id, "a1", "policy-page");
        record.status = "succeeded_pending_verify".into();
        record.created_at = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        record.updated_at = record.created_at;
        RemediationRequestRepository::save_remediation_request(store, record.clone()).unwrap();
        expected.push(record);
    }
    let mut after = None;
    for expected_record in &expected {
        let page =
            ListPendingRemediationVerificationRecovery::execute_after(store, after.as_ref(), 1)
                .unwrap();
        assert_eq!(page, vec![expected_record.clone()]);
        after = Some(RemediationVerificationRecoveryPosition {
            created_at: expected_record.created_at,
            id: expected_record.id.clone(),
        });
    }
    assert!(
        ListPendingRemediationVerificationRecovery::execute_after(store, after.as_ref(), 1)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        ListPendingRemediationVerificationRecovery::execute(store, 10).unwrap(),
        expected
    );
    for record in expected {
        assert_eq!(
            store.find_remediation_request(&record.id).unwrap(),
            Some(record)
        );
    }
}

#[test]
fn verification_recovery_position_keeps_equal_timestamp_order_without_mutating_rows() {
    assert_recovery_pages(&mut SqliteStore::in_memory().unwrap());
}

#[test]
fn existing_verification_correlation_is_returned_without_new_work_guard() {
    let mut store = SqliteStore::in_memory().unwrap();
    let input = input(&mut store);
    let available = Guard {
        calls: AtomicUsize::new(0),
        reject_at: usize::MAX,
        reason: CapacityBlockReason::Unavailable,
    };
    let first = RemediationVerificationJobRepository::commit_new_remediation_verification_job(
        &mut store,
        input.clone(),
        &available,
    )
    .unwrap();
    assert!(first.created);
    assert_eq!(available.calls.load(Ordering::Relaxed), 2);
    let blocked = Guard {
        calls: AtomicUsize::new(0),
        reject_at: 1,
        reason: CapacityBlockReason::LowSpace,
    };
    let existing = RemediationVerificationJobRepository::commit_new_remediation_verification_job(
        &mut store, input, &blocked,
    )
    .unwrap();
    assert!(!existing.created);
    assert_eq!(existing.job_id, first.job_id);
    assert_eq!(blocked.calls.load(Ordering::Relaxed), 0);
    for table in [
        "jobs",
        "task_assignments",
        "job_targets",
        "remediation_verification_jobs",
        "audit_events",
    ] {
        assert_eq!(row_count(&store, table), 1, "{table}");
    }
}
