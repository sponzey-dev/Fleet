//! Actual canonical claim boundaries; fixture signatures prove binding only.

use super::verification_storage_tests::Guard;
use super::*;
use fleet_application::AssignmentDispatchClaim;
use fleet_domain::storage_pressure::CapacityBlockReason;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) fn input_parts() -> (Agent, Job, DriftCheckTask, TaskEnvelope, SystemTime) {
    let task = DriftCheckTask::new(
        "apiVersion: fleet.sponzey.dev/v1alpha1",
        Duration::from_secs(30),
    )
    .unwrap();
    let mut job = Job::new(
        JobId::new("job-claim").unwrap(),
        task.risk(),
        fleet_domain::ApprovalRequirement::NotRequired,
        Duration::from_secs(30),
    );
    job.queue(false).unwrap();
    let envelope = task_envelope_for_job("job-claim", "a1", "nonce-claim", "task-claim");
    (
        agent(),
        job,
        task,
        envelope,
        SystemTime::UNIX_EPOCH + Duration::from_secs(10),
    )
}
fn seed(store: &SqliteStore) -> TaskEnvelope {
    let (agent, job, task, envelope, _) = input_parts();
    store.save_agent(agent).unwrap();
    store
        .save_drift_check_job_with_assignments_record(&job, &task, std::slice::from_ref(&envelope))
        .unwrap();
    envelope
}
fn fixture() -> (SqliteStore, TaskEnvelope, SystemTime) {
    let store = SqliteStore::in_memory().unwrap();
    let envelope = seed(&store);
    (
        store,
        envelope,
        SystemTime::UNIX_EPOCH + Duration::from_secs(10),
    )
}
fn snapshot(store: &SqliteStore) -> Vec<Vec<rusqlite::types::Value>> {
    let mut statement = store
        .connection
        .prepare("SELECT * FROM task_assignments ORDER BY id")
        .unwrap();
    let count = statement.column_count();
    statement
        .query_map([], |row| (0..count).map(|column| row.get(column)).collect())
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}
fn available() -> Guard {
    Guard {
        calls: AtomicUsize::new(0),
        reject_at: usize::MAX,
        reason: CapacityBlockReason::Unavailable,
    }
}

pub(crate) fn assert_storage_claim_contract<F, S, T>(
    mut claim: F,
    mut snapshot: S,
    envelope: &TaskEnvelope,
    now: SystemTime,
) where
    F: FnMut(
        &TaskEnvelope,
        &Guard,
        &dyn Fn() -> SystemTime,
    ) -> Result<AssignmentDispatchClaim, StoreError>,
    S: FnMut() -> T,
    T: std::fmt::Debug + PartialEq,
{
    for (reject_at, reason) in [
        (1, CapacityBlockReason::LowSpace),
        (1, CapacityBlockReason::Unavailable),
        (2, CapacityBlockReason::Stale),
    ] {
        let before = snapshot();
        let guard = Guard {
            calls: AtomicUsize::new(0),
            reject_at,
            reason,
        };
        let result = claim(envelope, &guard, &|| now).unwrap();
        assert!(
            matches!(result,AssignmentDispatchClaim::DeferredStorage(error) if error.reason()==reason)
        );
        assert_eq!(snapshot(), before);
    }
}

#[test]
fn first_claim_storage_rejection_before_effects_or_commit_preserves_every_assignment_column() {
    let (store, envelope, now) = fixture();
    assert_storage_claim_contract(
        |envelope, guard, clock| {
            store.claim_new_task_assignment_for_dispatch(envelope, guard, clock)
        },
        || snapshot(&store),
        &envelope,
        now,
    );
    assert_eq!(
        store.find_job_status_value("job-claim").unwrap().as_deref(),
        Some("queued")
    );
    assert_eq!(row_count(&store, "audit_events"), 0);
}

#[test]
fn first_claim_expiry_before_effects_or_commit_is_not_a_durable_claim() {
    for expire_at_final in [false, true] {
        let (store, envelope, now) = fixture();
        let before = snapshot(&store);
        let reads = AtomicUsize::new(0);
        let clock = || {
            if !expire_at_final || reads.fetch_add(1, Ordering::Relaxed) > 0 {
                envelope.expires_at.as_system_time()
            } else {
                now
            }
        };
        let result = store
            .claim_new_task_assignment_for_dispatch(&envelope, &available(), &clock)
            .unwrap();
        assert_eq!(result, AssignmentDispatchClaim::Expired);
        assert_eq!(snapshot(&store), before);
    }
}

#[test]
fn first_claim_rechecks_cancel_disabled_terminal_and_binding_without_touching_new_work_guard() {
    for case in [
        "job_canceled",
        "agent_disabled",
        "assignment_terminal",
        "target",
        "nonce",
        "signature",
        "expiry",
        "payload",
        "unsigned",
        "job",
        "task",
        "issued",
        "issued_fraction",
        "issued_negative",
        "expiry_fraction",
    ] {
        let (store, mut envelope, now) = fixture();
        match case {
            "job_canceled" => {
                store
                    .update_job_status("job-claim", JobStatus::Canceled)
                    .unwrap();
            }
            "agent_disabled" => {
                store
                    .connection
                    .execute("UPDATE agents SET status='disabled' WHERE id='a1'", [])
                    .unwrap();
            }
            "assignment_terminal" => {
                store
                    .connection
                    .execute(
                        "UPDATE task_assignments SET status='succeeded' WHERE id='task-claim'",
                        [],
                    )
                    .unwrap();
            }
            "target" => envelope.target_agent_id = AgentId::new("other").unwrap(),
            "nonce" => envelope.nonce = fleet_domain::TaskNonce::new("other").unwrap(),
            "signature" => {
                envelope.signature = Some(fleet_domain::TaskSignature::new("other").unwrap())
            }
            "expiry" => {
                envelope.expires_at = fleet_domain::TaskExpiry::new(now + Duration::from_secs(999))
            }
            "payload" => envelope.payload_hash = "other".into(),
            "unsigned" => envelope.signature = None,
            "job" => envelope.job_id = JobId::new("other").unwrap(),
            "task" => envelope.task_id = fleet_domain::TaskId::new("other").unwrap(),
            "issued" => envelope.issued_at += Duration::from_secs(1),
            "issued_fraction" => envelope.issued_at += Duration::from_millis(1),
            "issued_negative" => {
                envelope.issued_at = SystemTime::UNIX_EPOCH - Duration::from_secs(1)
            }
            "expiry_fraction" => {
                envelope.expires_at = fleet_domain::TaskExpiry::new(
                    envelope.expires_at.as_system_time() + Duration::from_millis(1),
                )
            }
            _ => unreachable!(),
        }
        let before = snapshot(&store);
        let guard = Guard {
            calls: AtomicUsize::new(0),
            reject_at: 1,
            reason: CapacityBlockReason::LowSpace,
        };
        assert_eq!(
            store
                .claim_new_task_assignment_for_dispatch(&envelope, &guard, &|| now)
                .unwrap(),
            AssignmentDispatchClaim::NotClaimed,
            "{case}"
        );
        assert_eq!(guard.calls.load(Ordering::Relaxed), 0, "{case}");
        assert_eq!(snapshot(&store), before, "{case}");
    }
}

#[test]
fn first_claim_is_once_and_existing_owner_does_not_reenter_storage_admission() {
    let (store, envelope, now) = fixture();
    let guard = available();
    assert_eq!(
        store
            .claim_new_task_assignment_for_dispatch(&envelope, &guard, &|| now)
            .unwrap(),
        AssignmentDispatchClaim::Claimed
    );
    assert_eq!(guard.calls.load(Ordering::Relaxed), 2);
    let claimed = snapshot(&store);
    let blocked = Guard {
        calls: AtomicUsize::new(0),
        reject_at: 1,
        reason: CapacityBlockReason::LowSpace,
    };
    assert_eq!(
        store
            .claim_new_task_assignment_for_dispatch(&envelope, &blocked, &|| now)
            .unwrap(),
        AssignmentDispatchClaim::NotClaimed
    );
    assert_eq!(blocked.calls.load(Ordering::Relaxed), 0);
    assert_eq!(snapshot(&store), claimed);
}

#[test]
fn first_claim_invalid_clock_before_effects_or_commit_never_becomes_epoch_zero() {
    for invalid_at_final in [false, true] {
        let (store, envelope, now) = fixture();
        let before = snapshot(&store);
        let reads = AtomicUsize::new(0);
        let clock = || {
            if !invalid_at_final || reads.fetch_add(1, Ordering::Relaxed) > 0 {
                SystemTime::UNIX_EPOCH - Duration::from_secs(1)
            } else {
                now
            }
        };
        assert!(
            matches!(store.claim_new_task_assignment_for_dispatch(&envelope,&available(),&clock).unwrap(),AssignmentDispatchClaim::DeferredStorage(error) if error.reason()==CapacityBlockReason::InvalidTime)
        );
        assert_eq!(snapshot(&store), before);
    }
}

#[test]
fn first_claim_rechecks_retained_sample_after_waiting_for_sqlite_writer() {
    use fleet_application::storage_admission::{ObservedStorageAdmission, StorageAdmissionScope};
    use fleet_application::storage_observation::{
        StorageCapacityObservation, StorageLocation, StorageLocationCapacity,
        StorageProtectionSettings, StorageVolumeCapacity,
    };
    use fleet_domain::storage_pressure::CapacitySample;
    use std::sync::{Arc, atomic::AtomicU64, mpsc};
    let root = tempfile::tempdir().unwrap();
    let database = root.path().join("controller.db");
    let writer = SqliteStore::open(&database).unwrap();
    let envelope = seed(&writer);
    let claimant = SqliteStore::open(&database).unwrap();
    let before = snapshot(&writer);
    let transaction = rusqlite::Transaction::new_unchecked(
        &writer.connection,
        rusqlite::TransactionBehavior::Immediate,
    )
    .unwrap();
    let nanos = Arc::new(AtomicU64::new(10_000_000_000));
    let (entered, started) = mpsc::channel();
    let result = std::thread::scope(|scope| {
        let nanos = nanos.clone();
        let changing = nanos.clone();
        let task = scope.spawn(move || {
            let clock =
                || SystemTime::UNIX_EPOCH + Duration::from_nanos(changing.load(Ordering::SeqCst));
            let observed_at = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
            let observation = StorageCapacityObservation {
                observed_at,
                elapsed: Duration::from_millis(1),
                volumes: vec![StorageVolumeCapacity {
                    volume_id: 1,
                    capacity: CapacitySample::new(100, 30, observed_at).unwrap(),
                }],
                locations: [
                    StorageLocation::ControllerDatabase,
                    StorageLocation::ControllerArtifacts,
                ]
                .into_iter()
                .map(|location| StorageLocationCapacity {
                    location,
                    volume: Ok(1),
                })
                .collect(),
            };
            let guard = ObservedStorageAdmission::new(
                StorageAdmissionScope::Controller,
                observation,
                StorageProtectionSettings::new(10, 20).unwrap(),
                &clock,
            );
            entered.send(()).unwrap();
            claimant.claim_new_task_assignment_for_dispatch(&envelope, &guard, &clock)
        });
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        nanos.store(11_000_000_001, Ordering::SeqCst);
        transaction.rollback().unwrap();
        task.join().unwrap().unwrap()
    });
    assert!(
        matches!(result,AssignmentDispatchClaim::DeferredStorage(error) if error.reason()==CapacityBlockReason::Stale)
    );
    assert_eq!(snapshot(&writer), before);
}
