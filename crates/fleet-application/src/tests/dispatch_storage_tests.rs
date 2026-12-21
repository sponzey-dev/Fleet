//! Pure admission/time contracts; transport and repository are explicit fixtures.

use super::*;
use crate::storage_admission::{NewWorkStorageCheck, StorageAdmissionError};
use fleet_domain::storage_pressure::CapacityBlockReason;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Guard {
    calls: AtomicUsize,
    reject_at: usize,
    reason: CapacityBlockReason,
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
fn fixture() -> (
    FakeDispatchAssignmentRepository,
    FakePendingAssignmentDispatcher,
    FakeAuditWriter,
    SystemTime,
) {
    let now = UNIX_EPOCH + Duration::from_secs(100);
    (
        FakeDispatchAssignmentRepository {
            agents: vec![agent("web-01", "web")],
            assignments: vec![pending_assignment(
                "job-1",
                "task-1",
                "web-01",
                now + Duration::from_secs(60),
            )],
            ..Default::default()
        },
        FakePendingAssignmentDispatcher {
            active_agent_ids: vec!["web-01".into()],
            storage_guard_agent_ids: vec!["web-01".into()],
            ..Default::default()
        },
        FakeAuditWriter::default(),
        now,
    )
}
fn input(now: SystemTime) -> DispatchPendingAssignmentsInput {
    DispatchPendingAssignmentsInput {
        agent_id: None,
        job_id: None,
        now,
        limit: 10,
    }
}

#[test]
fn storage_deferral_leaves_original_envelope_queued_then_allows_one_first_send() {
    for reason in [
        CapacityBlockReason::LowSpace,
        CapacityBlockReason::Unavailable,
        CapacityBlockReason::Stale,
    ] {
        let (mut repo, mut dispatcher, mut audit, now) = fixture();
        let original = repo.assignments[0].envelope.clone();
        let blocked = Guard {
            calls: AtomicUsize::new(0),
            reject_at: 1,
            reason,
        };
        let output = DispatchPendingAssignments::execute(
            &mut repo,
            &mut dispatcher,
            &mut audit,
            input(now),
            &blocked,
            &|| now,
        )
        .unwrap();
        assert_eq!(output.deferred_storage_count, 1);
        assert_eq!(output.storage_reason, Some(reason));
        assert_eq!(output.queued_count, 1);
        assert!(repo.dispatched_assignments.is_empty());
        assert_eq!(repo.guarded_claim_calls, 0);
        assert!(repo.rejected_assignments.is_empty());
        assert!(repo.expired_jobs.is_empty());
        assert!(dispatcher.sent_task_ids.is_empty());
        assert!(audit.events.is_empty());
        assert_eq!(repo.assignments[0].envelope, original);
        let output = DispatchPendingAssignments::execute(
            &mut repo,
            &mut dispatcher,
            &mut audit,
            input(now),
            &TestStorageAvailable,
            &|| now,
        )
        .unwrap();
        assert_eq!(output.dispatched_count, 1);
        assert_eq!(repo.guarded_claim_calls, 1);
        assert_eq!(dispatcher.sent_task_ids, vec!["task-1"]);
        assert_eq!(repo.assignments[0].envelope, original);
    }
}

#[test]
fn stale_after_claim_releases_without_send_or_new_terminal_audit() {
    let (mut repo, mut dispatcher, mut audit, now) = fixture();
    let guard = Guard {
        calls: AtomicUsize::new(0),
        reject_at: 2,
        reason: CapacityBlockReason::Stale,
    };
    let output = DispatchPendingAssignments::execute(
        &mut repo,
        &mut dispatcher,
        &mut audit,
        input(now),
        &guard,
        &|| now,
    )
    .unwrap();
    assert_eq!(output.deferred_storage_count, 1);
    assert_eq!(output.queued_count, 1);
    assert_eq!(
        repo.released_dispatch_claims,
        vec![("task-1".into(), "storage_pressure".into())]
    );
    assert!(dispatcher.sent_task_ids.is_empty());
    assert!(repo.running_jobs.is_empty());
    assert!(repo.rejected_assignments.is_empty());
    assert!(audit.events.is_empty());
}

#[test]
fn expiration_between_claim_and_send_releases_and_preserves_original_deadline() {
    let (mut repo, mut dispatcher, mut audit, now) = fixture();
    let original = repo.assignments[0].envelope.clone();
    let reads = AtomicUsize::new(0);
    let clock = || {
        if reads.fetch_add(1, Ordering::Relaxed) >= 2 {
            now + Duration::from_secs(60)
        } else {
            now
        }
    };
    let output = DispatchPendingAssignments::execute(
        &mut repo,
        &mut dispatcher,
        &mut audit,
        input(now),
        &TestStorageAvailable,
        &clock,
    )
    .unwrap();
    assert_eq!(output.skipped_expired_count, 1);
    assert_eq!(
        repo.released_dispatch_claims,
        vec![("task-1".into(), "task_expired_before_dispatch".into())]
    );
    assert!(dispatcher.sent_task_ids.is_empty());
    assert_eq!(repo.expired_jobs, vec!["job-1"]);
    assert_eq!(repo.assignments[0].envelope, original);
}

#[test]
fn existing_expiry_cleanup_does_not_use_new_work_capacity_guard() {
    let (mut repo, mut dispatcher, mut audit, now) = fixture();
    repo.assignments[0].envelope.expires_at = TaskExpiry::new(now);
    let blocked = Guard {
        calls: AtomicUsize::new(0),
        reject_at: 1,
        reason: CapacityBlockReason::LowSpace,
    };
    let output = DispatchPendingAssignments::execute(
        &mut repo,
        &mut dispatcher,
        &mut audit,
        input(now),
        &blocked,
        &|| now,
    )
    .unwrap();
    assert_eq!(output.skipped_expired_count, 1);
    assert_eq!(blocked.calls.load(Ordering::Relaxed), 0);
    assert!(dispatcher.sent_task_ids.is_empty());
    assert_eq!(repo.expired_jobs, vec!["job-1"]);
}

#[test]
fn dispatch_defers_missing_current_guard_profile_without_claim_or_terminal_effect() {
    let (mut repo, mut dispatcher, mut audit, now) = fixture();
    let original = repo.assignments[0].envelope.clone();
    dispatcher.storage_guard_agent_ids.clear();
    let output = DispatchPendingAssignments::execute(
        &mut repo,
        &mut dispatcher,
        &mut audit,
        input(now),
        &TestStorageAvailable,
        &|| now,
    )
    .unwrap();
    assert_eq!(output.deferred_peer_count, 1);
    assert_eq!(output.queued_count, 1);
    assert_eq!(output.failed_count, 0);
    assert_eq!(repo.guarded_claim_calls, 0);
    assert!(repo.rejected_assignments.is_empty());
    assert!(repo.expired_jobs.is_empty());
    assert!(audit.events.is_empty());
    assert!(dispatcher.sent_task_ids.is_empty());
    assert_eq!(repo.assignments[0].envelope, original);
    dispatcher.storage_guard_agent_ids.push("web-01".into());
    let output = DispatchPendingAssignments::execute(
        &mut repo,
        &mut dispatcher,
        &mut audit,
        input(now),
        &TestStorageAvailable,
        &|| now,
    )
    .unwrap();
    assert_eq!(output.dispatched_count, 1);
    assert_eq!(dispatcher.sent_task_ids, vec!["task-1"]);
    assert_eq!(repo.assignments[0].envelope, original);
}

#[test]
fn dispatch_peer_replacement_after_claim_releases_unsent_claim_without_failure_audit() {
    let (mut repo, mut dispatcher, mut audit, now) = fixture();
    dispatcher.defer_peer_at_send = true;
    let output = DispatchPendingAssignments::execute(
        &mut repo,
        &mut dispatcher,
        &mut audit,
        input(now),
        &TestStorageAvailable,
        &|| now,
    )
    .unwrap();
    assert_eq!(repo.guarded_claim_calls, 1);
    assert_eq!(output.deferred_peer_count, 1);
    assert_eq!(output.queued_count, 1);
    assert_eq!(output.failed_count, 0);
    assert_eq!(
        repo.released_dispatch_claims,
        vec![("task-1".into(), "storage_guard_peer_unavailable".into())]
    );
    assert!(dispatcher.sent_task_ids.is_empty());
    assert!(repo.running_jobs.is_empty());
    assert!(audit.events.is_empty());
}
