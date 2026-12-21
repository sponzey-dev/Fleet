//! One owned producer resumes durable, successful-remediation verification
//! intents. Notifications are coalesced hints; SQLite remains the replay source.

use super::*;
use fleet_application::storage_admission::NewWorkStorageCheck;

pub(super) struct VerificationWorker {
    pub(super) notifier: Arc<tokio::sync::Notify>,
    shutdown: oneshot::Sender<()>,
    cancelled: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}
impl VerificationWorker {
    pub(super) async fn shutdown(self) -> Result<(), tokio::task::JoinError> {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.shutdown.send(());
        self.task.await
    }
}

/// Report storage/receipt delivery never waits for new-Job storage admission.
/// A lost notification is harmless: the bounded periodic pass reads the intent.
pub(super) fn notify_verification_recovery(state: &ControllerAppState) {
    if let Some(notifier) = &state.verification_recovery {
        notifier.notify_one();
    }
}

pub(super) fn start_remediation_verification_worker(
    state: ControllerAppState,
) -> VerificationWorker {
    start_remediation_verification_worker_with_interval(
        state,
        PENDING_FINAL_RESULT_RECOVERY_WORKER_INTERVAL,
    )
}

pub(super) fn start_remediation_verification_worker_with_interval(
    state: ControllerAppState,
    interval: Duration,
) -> VerificationWorker {
    let notifier = Arc::new(tokio::sync::Notify::new());
    let wakeup = notifier.clone();
    let (shutdown, mut stopping) = oneshot::channel();
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = cancelled.clone();
    let task = tokio::spawn(async move {
        tracing::info!("remediation_verification_worker_started");
        let mut after: Option<fleet_application::RemediationVerificationRecoveryPosition> = None;
        loop {
            tokio::select! {
                _ = &mut stopping => break,
                _ = tokio::time::sleep(interval) => {},
                _ = wakeup.notified() => {},
            }
            let admission = CancellableStorageAdmission {
                storage: storage_runtime::prepare_admission(state.storage.clone()).await,
                cancelled: worker_cancelled.clone(),
            };
            let pass_state = state.clone();
            let position = after.clone();
            // The capacity wait has completed outside the store. Joining this
            // pass also covers a commit waiting for the canonical store lock.
            let result = tokio::task::spawn_blocking(move || {
                admission
                    .check_new_work()
                    .map_err(ControllerError::StorageAdmission)?;
                run_pass(&pass_state, &admission, position.as_ref())
            })
            .await;
            match result {
                Ok(Ok((summary, next))) => {
                    after = next;
                    if summary.created > 0 {
                        tracing::info!(
                            created = summary.created,
                            existing = summary.existing,
                            deferred = summary.deferred,
                            "remediation_verification_recovery_completed"
                        );
                    } else if summary.skipped > 0 {
                        tracing::debug!(
                            skipped = summary.skipped,
                            "remediation_verification_candidates_skipped"
                        );
                    }
                }
                Ok(Err(ControllerError::StorageAdmission(error))) => {
                    tracing::debug!(reason=%error, "remediation_verification_storage_deferred");
                }
                Ok(Err(_)) | Err(_) => {
                    tracing::error!("remediation_verification_recovery_unavailable");
                }
            }
        }
        tracing::info!("remediation_verification_worker_stopped");
    });
    VerificationWorker {
        notifier,
        shutdown,
        cancelled,
        task,
    }
}

/// Each pass advances over invalid preserved rows without mutating them or
/// repeating startup skip audit. Wrap/restart reconsiders them after repair.
fn run_pass(
    state: &ControllerAppState,
    storage: &dyn NewWorkStorageCheck,
    after: Option<&fleet_application::RemediationVerificationRecoveryPosition>,
) -> Result<
    (
        RemediationVerificationRecoverySummary,
        Option<fleet_application::RemediationVerificationRecoveryPosition>,
    ),
    ControllerError,
> {
    let records = {
        let store = lock_store(state)?;
        let repo = ControllerJobRepository {
            store: (&*store).into(),
        };
        ListPendingRemediationVerificationRecovery::execute_after(
            &repo,
            after,
            MAX_REMEDIATION_VERIFICATION_RECOVERY_BATCH,
        )
        .map_err(ControllerError::Store)?
    };
    let next = if records.len() == MAX_REMEDIATION_VERIFICATION_RECOVERY_BATCH {
        records.last().map(
            |record| fleet_application::RemediationVerificationRecoveryPosition {
                created_at: record.created_at,
                id: record.id.clone(),
            },
        )
    } else {
        None
    };
    let summary = recover_verification_candidates(
        state,
        records,
        storage,
        VerificationRecoveryOrigin::Worker,
    )?;
    Ok((
        summary,
        if summary.deferred > 0 {
            after.cloned()
        } else {
            next
        },
    ))
}
