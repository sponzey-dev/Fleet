//! Synthetic capacity with real SQLite scheduling and joined worker lifecycle.

use super::*;
use fleet_application::storage_admission::{NewWorkStorageCheck, StorageAdmissionError};
use fleet_application::storage_observation::{
    StorageCapacityObservation, StorageCapacityPort, StorageLocation, StorageLocationCapacity,
    StorageObservationError, StorageProtectionSettings, StorageUsageObservation, StorageUsagePort,
    StorageVolumeCapacity,
};
use fleet_domain::storage_pressure::{CapacityBlockReason, CapacitySample};
use fleet_store::storage_monitor::StorageMonitor;
use std::sync::atomic::AtomicU64;

const POLICY: &str = include_str!("../../../../examples/policies/nginx-running.yml");

fn fixture(now: SystemTime) -> SqliteStore {
    let store = SqliteStore::in_memory().unwrap();
    save_test_agent_with_labels(&store, "agent-1", vec![("role", "web")]);
    store
        .save_policy_source("storage-policy", "nginx-running", 1, POLICY)
        .unwrap();
    store
        .upsert_policy_schedule(
            "storage-policy",
            "agent-1",
            Duration::from_secs(300),
            now - Duration::from_secs(1),
        )
        .unwrap();
    store
}

struct Rejected(CapacityBlockReason);
impl NewWorkStorageCheck for Rejected {
    fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
        Err(StorageAdmissionError::new(self.0))
    }
}

#[test]
fn scheduled_storage_refusal_preserves_due_schedule_and_audit() {
    let now = UNIX_EPOCH + Duration::from_secs(600);
    for reason in [
        CapacityBlockReason::LowSpace,
        CapacityBlockReason::Unavailable,
        CapacityBlockReason::Stale,
    ] {
        let store = fixture(now);
        let due = store.due_scheduled_drift_checks(now, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert!(
            matches!(run_due_scheduled_drift_once(&store, &ControllerIdentity::dev_insecure(), now, &Rejected(reason)), Err(ControllerError::StorageAdmission(error)) if error.reason()==reason)
        );
        assert!(
            store
                .list_pending_dispatch_assignments(None, None, 10)
                .unwrap()
                .is_empty()
        );
        let after = store.due_scheduled_drift_checks(now, 10).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].next_due_at, due[0].next_due_at);
        assert!(
            store
                .list_audit_events_by_category(AuditCategory::Drift, 10)
                .unwrap()
                .is_empty()
        );
    }
}

struct CapacitySource {
    available: Arc<AtomicU64>,
    calls: Arc<AtomicU64>,
}
impl StorageCapacityPort for CapacitySource {
    fn observe_capacity(&self) -> StorageCapacityObservation {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let now = SystemTime::now();
        let available = self.available.load(Ordering::SeqCst);
        StorageCapacityObservation {
            observed_at: now,
            elapsed: Duration::from_millis(1),
            volumes: vec![StorageVolumeCapacity {
                volume_id: 1,
                capacity: CapacitySample::new(100, available, now).unwrap(),
            }],
            locations: [
                StorageLocation::ControllerDatabase,
                StorageLocation::ControllerArtifacts,
            ]
            .into_iter()
            .map(|location| StorageLocationCapacity {
                location,
                volume: if available == 0 {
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
pub(super) fn observer(
    available: u64,
) -> (
    StorageMonitor,
    Arc<storage_runtime::ControllerStorageContext>,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
) {
    let available = Arc::new(AtomicU64::new(available));
    let calls = Arc::new(AtomicU64::new(0));
    let owner = StorageMonitor::spawn(CapacitySource {
        available: available.clone(),
        calls: calls.clone(),
    })
    .unwrap();
    let context = Arc::new(storage_runtime::ControllerStorageContext {
        settings: StorageProtectionSettings::new(10, 20).unwrap(),
        client: owner.client(),
    });
    (owner, context, available, calls)
}
pub(super) async fn wait_for(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("owned worker made no progress");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_worker_defers_unknown_and_low_then_creates_once_and_joins() {
    let now = SystemTime::now();
    let store = Arc::new(Mutex::new(ControllerStore::Sqlite(fixture(now))));
    let (owner, context, available, calls) = observer(0);
    let worker = start_scheduled_drift_worker_with_interval(
        store.clone(),
        Arc::new(ControllerIdentity::dev_insecure()),
        Some(context),
        Duration::from_millis(5),
    );
    wait_for(|| calls.load(Ordering::SeqCst) >= 3).await;
    assert_eq!(
        store
            .lock()
            .unwrap()
            .store_ref()
            .due_scheduled_drift_checks(SystemTime::now(), 10)
            .unwrap()
            .len(),
        1
    );
    available.store(10, Ordering::SeqCst);
    let previous = calls.load(Ordering::SeqCst);
    wait_for(|| calls.load(Ordering::SeqCst) >= previous + 3).await;
    assert!(
        store
            .lock()
            .unwrap()
            .store_ref()
            .list_pending_dispatch_assignments(None, None, 10)
            .unwrap()
            .is_empty()
    );
    available.store(30, Ordering::SeqCst);
    wait_for(|| {
        store
            .lock()
            .unwrap()
            .store_ref()
            .list_pending_dispatch_assignments(None, None, 10)
            .unwrap()
            .len()
            == 1
    })
    .await;
    worker.shutdown().await.unwrap();
    let pending = store
        .lock()
        .unwrap()
        .store_ref()
        .list_pending_dispatch_assignments(None, None, 10)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].envelope.target_agent_id.as_str(), "agent-1");
    assert_eq!(
        pending[0]
            .envelope
            .expires_at
            .as_system_time()
            .duration_since(pending[0].envelope.issued_at)
            .unwrap(),
        SCHEDULED_DRIFT_JOB_EXPIRES_IN
    );
    // Make another pass due only after the joined owner has stopped.
    store
        .lock()
        .unwrap()
        .store_ref()
        .upsert_policy_schedule("storage-policy", "agent-1", Duration::from_secs(300), now)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(
        store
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_probe_runs_before_store_lock_and_shutdown_joins_waiting_pass() {
    let store = Arc::new(Mutex::new(ControllerStore::Sqlite(fixture(
        SystemTime::now(),
    ))));
    let (owner, context, _, calls) = observer(30);
    wait_for(|| calls.load(Ordering::SeqCst) > 0).await;
    let (locked, held) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let held_store = store.clone();
    let holder = std::thread::spawn(move || {
        let _guard = held_store.lock().unwrap();
        locked.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    held.recv_timeout(Duration::from_secs(2)).unwrap();
    let previous = calls.load(Ordering::SeqCst);
    let worker = start_scheduled_drift_worker_with_interval(
        store.clone(),
        Arc::new(ControllerIdentity::dev_insecure()),
        Some(context),
        Duration::from_millis(1),
    );
    // The only additional capacity request is the worker's admission probe. It
    // completes while another owner holds the canonical store lock.
    wait_for(|| calls.load(Ordering::SeqCst) > previous).await;
    let cancelled = worker.cancelled.clone();
    let shutdown = tokio::spawn(worker.shutdown());
    wait_for(|| cancelled.load(Ordering::Acquire)).await;
    release.send(()).unwrap();
    holder.join().unwrap();
    tokio::time::timeout(Duration::from_secs(3), shutdown)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        store
            .lock()
            .unwrap()
            .store_ref()
            .list_pending_dispatch_assignments(None, None, 10)
            .unwrap()
            .is_empty()
    );
    owner.shutdown().unwrap();
}
