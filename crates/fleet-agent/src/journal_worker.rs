//! Owned blocking journal I/O, isolated from session heartbeat/read/write.
//! Requests and unconsumed replies share a bounded logical-byte/count budget.
//! No socket or concrete store dependency belongs in this module.

use fleet_application::delivery::{
    AdmitAgentExecution, AdmitAgentExecutionWithReportFloor, AdmitNewAgentExecution,
    AgentExecutionRepository, AgentReportRepository, AppendReportOutcome, ConfirmAgentReport,
    ConfirmSensitiveFileCleanup, ExecutionAdmission, FindAgentExecution, JournalError,
    JournalReport, PendingReport, QueueAgentReport, RegisterSensitiveFileParent,
    StartAgentExecution, StartNewAgentExecution,
};
use fleet_application::storage_admission::NewWorkStorageCheck;
use fleet_domain::delivery::{
    ExecutionRecord, JournalCapacity, JournalUsage, ReportDigest, ReportKey,
};
use fleet_domain::secret_preparation::{
    SECRET_MAX_CLEANUP_PARENT_BYTES, SECRET_MAX_CLEANUP_PARENTS, SensitiveFileCleanupParent,
};
use std::fmt::{Debug, Display, Formatter};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Immutable bootstrap limits; this is logical payload accounting, not allocator
/// exactness. A replay read reserves its entire requested maximum response size.
#[derive(Clone, Copy, Debug)]
pub struct JournalWorkerLimits {
    requests: usize,
    total_bytes: u64,
    request_bytes: u64,
}

impl JournalWorkerLimits {
    /// Accepts 1..=4096 outstanding requests and positive logical byte limits,
    /// with the per-request bound no greater than the combined bound.
    pub fn new(
        requests: usize,
        total_bytes: u64,
        request_bytes: u64,
    ) -> Result<Self, JournalWorkerError> {
        if requests == 0 || requests > 4096 || request_bytes == 0 || request_bytes > total_bytes {
            return Err(JournalWorkerError::InvalidLimits);
        }
        Ok(Self {
            requests,
            total_bytes,
            request_bytes,
        })
    }
}

/// Numeric process-local observations. Completion counts include repository
/// errors and do not prove a commit, receipt or execution result. Queue permits
/// include unconsumed completions, matching the worker's existing capacity rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalObservation {
    pub outstanding_requests: usize,
    pub outstanding_bytes: u64,
    pub high_water_requests: usize,
    pub high_water_bytes: u64,
    pub submitted: u64,
    pub started: u64,
    pub completed: u64,
    pub failed: u64,
    pub busy: u64,
    pub wait_us: u64,
    pub max_wait_us: u64,
    pub work_us: u64,
    pub max_work_us: u64,
}

struct Gate {
    sender: Option<mpsc::SyncSender<WorkItem>>,
    limits: JournalWorkerLimits,
    requests: usize,
    bytes: u64,
    observation: JournalObservation,
}

struct Lease {
    gate: Weak<Mutex<Gate>>,
    bytes: u64,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.upgrade() {
            let mut gate = gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gate.requests -= 1;
            gate.bytes -= self.bytes;
        }
    }
}

type Reply<T> = mpsc::SyncSender<Result<T, JournalError>>;

enum Operation {
    FindExecution(ReportKey, Reply<Option<ExecutionRecord>>),
    LogicalUsage(Reply<JournalUsage>),
    Append(JournalReport, Reply<AppendReportOutcome>),
    Pending(u32, u64, Reply<Vec<PendingReport>>),
    Acknowledge(ReportKey, ReportDigest, Reply<bool>),
    Admit(ExecutionRecord, Reply<ExecutionAdmission>),
    AdmitWithReportFloor(ExecutionRecord, JournalUsage, Reply<ExecutionAdmission>),
    Start(ReportKey, Reply<()>),
    AdmitNew(
        ExecutionRecord,
        JournalUsage,
        Arc<dyn NewWorkStorageCheck>,
        Reply<ExecutionAdmission>,
    ),
    StartNew(ReportKey, Arc<dyn NewWorkStorageCheck>, Reply<()>),
    Interrupted(Reply<Option<ExecutionRecord>>),
    RegisterSensitiveParent(SensitiveFileCleanupParent, Reply<()>),
    SensitiveParents(Reply<Vec<SensitiveFileCleanupParent>>),
    ConfirmSensitiveCleanup(SensitiveFileCleanupParent, Reply<bool>),
}

struct WorkItem {
    operation: Operation,
    _lease: Arc<Lease>,
    queued_at: Instant,
}

/// Closing the owner atomically refuses new submissions (including cloned
/// clients), drains accepted requests, and joins the worker. An OS-blocked disk
/// operation cannot safely be canceled or detached; shutdown waits for it.
pub struct JournalWorker {
    client: JournalClient,
    join: Option<JoinHandle<()>>,
}

impl JournalWorker {
    /// Moves the repository to one owned thread. Shutdown closes every cloned
    /// client's submission gate and joins that thread; no worker is detached.
    pub fn spawn<R>(
        repository: R,
        capacity: JournalCapacity,
        limits: JournalWorkerLimits,
    ) -> Result<Self, JournalWorkerError>
    where
        R: AgentReportRepository + AgentExecutionRepository + Send + 'static,
    {
        let (sender, receiver) = mpsc::sync_channel(limits.requests);
        let client = JournalClient {
            gate: Arc::new(Mutex::new(Gate {
                sender: Some(sender),
                limits,
                requests: 0,
                bytes: 0,
                observation: JournalObservation::default(),
            })),
        };
        let join = thread::Builder::new()
            .name("fleet-agent-journal".to_owned())
            .spawn(move || run(repository, capacity, receiver))
            .map_err(|_| JournalWorkerError::Stopped)?;
        Ok(Self {
            client,
            join: Some(join),
        })
    }

    pub fn client(&self) -> JournalClient {
        self.client.clone()
    }

    /// Must be called outside the session loop; joins all accepted disk work.
    pub fn shutdown(mut self) -> Result<(), JournalWorkerError> {
        self.stop()
    }

    fn stop(&mut self) -> Result<(), JournalWorkerError> {
        let sender = self
            .client
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sender
            .take();
        drop(sender);
        if let Some(join) = self.join.take() {
            join.join().map_err(|_| JournalWorkerError::Panicked)?;
        }
        Ok(())
    }
}

impl Drop for JournalWorker {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Submission only takes a short in-memory lock and never waits for disk or queue
/// space. Busy means not submitted; caller retains the original report for retry.
#[derive(Clone)]
pub struct JournalClient {
    gate: Arc<Mutex<Gate>>,
}

impl JournalClient {
    /// Bounded metadata-only lookup on the existing exclusive owner. Includes
    /// committed records until exact final-receipt cleanup releases them.
    /// It is independent of new-work capacity and does not consume a nonce.
    pub fn find_execution(
        &self,
        key: &ReportKey,
    ) -> Result<JournalTicket<Option<ExecutionRecord>>, JournalWorkerError> {
        self.submit(5 * 256 + 96, |reply| {
            Operation::FindExecution(key.clone(), reply)
        })
    }

    /// Bounded metadata read on the existing serial journal owner. This does not
    /// open another database connection or acknowledge any report.
    pub fn logical_usage(&self) -> Result<JournalTicket<JournalUsage>, JournalWorkerError> {
        self.submit(
            std::mem::size_of::<JournalUsage>() as u64,
            Operation::LogicalUsage,
        )
    }

    /// Takes a short in-memory snapshot; never submits work or reads the store.
    pub fn observation(&self) -> Result<JournalObservation, JournalWorkerError> {
        let gate = self.gate.lock().map_err(|_| JournalWorkerError::Stopped)?;
        Ok(JournalObservation {
            outstanding_requests: gate.requests,
            outstanding_bytes: gate.bytes,
            ..gate.observation
        })
    }

    pub fn append(
        &self,
        report: &JournalReport,
    ) -> Result<JournalTicket<AppendReportOutcome>, JournalWorkerError> {
        self.submit(report.accounted_bytes(), |reply| {
            Operation::Append(report.clone(), reply)
        })
    }

    pub fn pending(
        &self,
        max_reports: u32,
        max_bytes: u64,
    ) -> Result<JournalTicket<Vec<PendingReport>>, JournalWorkerError> {
        if max_reports == 0 || max_reports > 4096 || max_bytes == 0 {
            return Err(JournalWorkerError::InvalidLimits);
        }
        self.submit(max_bytes, |reply| {
            Operation::Pending(max_reports, max_bytes, reply)
        })
    }

    /// Only an authenticated Controller's durable receipt may reach this method.
    pub fn acknowledge(
        &self,
        key: &ReportKey,
        digest: ReportDigest,
    ) -> Result<JournalTicket<bool>, JournalWorkerError> {
        self.submit(key_bytes(key), |reply| {
            Operation::Acknowledge(key.clone(), digest, reply)
        })
    }

    /// Signature, target, expiry and durable nonce checks precede admission.
    pub fn admit(
        &self,
        record: &ExecutionRecord,
    ) -> Result<JournalTicket<ExecutionAdmission>, JournalWorkerError> {
        self.submit(record.accounted_bytes(), |reply| {
            Operation::Admit(record.clone(), reply)
        })
    }

    /// A known-count floor is checked by the repository in its admission transaction.
    pub fn admit_with_report_floor(
        &self,
        record: &ExecutionRecord,
        known_non_final: JournalUsage,
    ) -> Result<JournalTicket<ExecutionAdmission>, JournalWorkerError> {
        self.submit(
            record.accounted_bytes() + std::mem::size_of::<JournalUsage>() as u64,
            |reply| Operation::AdmitWithReportFloor(record.clone(), known_non_final, reply),
        )
    }

    /// Wait for successful completion before permitting any host side effect.
    pub fn start(&self, key: &ReportKey) -> Result<JournalTicket<()>, JournalWorkerError> {
        self.submit(key_bytes(key), |reply| Operation::Start(key.clone(), reply))
    }

    /// Pass only an immutable, bounded retained observation. Physical collection
    /// happens before submission; the repository checks after queue/lock waits.
    /// Logical accounting includes the key/record and fixed guard-handle overhead,
    /// not allocator RSS. A successful wait is still required before host effects.
    pub fn admit_new(
        &self,
        record: &ExecutionRecord,
        known_non_final: JournalUsage,
        storage: Arc<dyn NewWorkStorageCheck>,
    ) -> Result<JournalTicket<ExecutionAdmission>, JournalWorkerError> {
        self.submit(
            record.accounted_bytes() + std::mem::size_of::<JournalUsage>() as u64 + 64,
            |reply| Operation::AdmitNew(record.clone(), known_non_final, storage, reply),
        )
    }

    /// Only a New admission's live owner may request this guarded durable start.
    /// An accepted request is not canceled by dropping or timing out its ticket.
    pub fn start_new(
        &self,
        key: &ReportKey,
        storage: Arc<dyn NewWorkStorageCheck>,
    ) -> Result<JournalTicket<()>, JournalWorkerError> {
        self.submit(key_bytes(key) + 64, |reply| {
            Operation::StartNew(key.clone(), storage, reply)
        })
    }

    /// For process bootstrap only, not reconnection of the still-live task owner.
    pub fn interrupted(
        &self,
    ) -> Result<JournalTicket<Option<ExecutionRecord>>, JournalWorkerError> {
        self.submit(5 * 256 + 96, Operation::Interrupted)
    }

    /// New execution owner must wait for this commit before any private staging.
    pub fn register_sensitive_parent(
        &self,
        parent: &SensitiveFileCleanupParent,
    ) -> Result<JournalTicket<()>, JournalWorkerError> {
        self.submit(parent.as_str().len() as u64 + 64, |reply| {
            Operation::RegisterSensitiveParent(parent.clone(), reply)
        })
    }

    /// Bootstrap-only bounded read; live reconnect does not reclaim a task owner.
    pub fn sensitive_parents(
        &self,
    ) -> Result<JournalTicket<Vec<SensitiveFileCleanupParent>>, JournalWorkerError> {
        self.submit(
            (SECRET_MAX_CLEANUP_PARENTS * (SECRET_MAX_CLEANUP_PARENT_BYTES + 32) + 64) as u64,
            Operation::SensitiveParents,
        )
    }

    /// Called only after filesystem cleanup is confirmed; no report is deleted here.
    pub fn confirm_sensitive_cleanup(
        &self,
        parent: &SensitiveFileCleanupParent,
    ) -> Result<JournalTicket<bool>, JournalWorkerError> {
        self.submit(parent.as_str().len() as u64 + 64, |reply| {
            Operation::ConfirmSensitiveCleanup(parent.clone(), reply)
        })
    }

    fn submit<T>(
        &self,
        bytes: u64,
        operation: impl FnOnce(Reply<T>) -> Operation,
    ) -> Result<JournalTicket<T>, JournalWorkerError> {
        let (reply, receiver) = mpsc::sync_channel(1);
        let mut gate = self.gate.lock().map_err(|_| JournalWorkerError::Stopped)?;
        if gate.sender.is_none() {
            return Err(JournalWorkerError::Stopped);
        }
        if bytes > gate.limits.request_bytes {
            return Err(JournalWorkerError::RequestTooLarge);
        }
        let total = gate
            .bytes
            .checked_add(bytes)
            .ok_or(JournalWorkerError::Busy)?;
        if gate.requests >= gate.limits.requests || total > gate.limits.total_bytes {
            gate.observation.busy = gate.observation.busy.saturating_add(1);
            return Err(JournalWorkerError::Busy);
        }
        gate.requests += 1;
        gate.bytes = total;
        let lease = Arc::new(Lease {
            gate: Arc::downgrade(&self.gate),
            bytes,
        });
        let work = WorkItem {
            operation: operation(reply),
            _lease: lease.clone(),
            queued_at: Instant::now(),
        };
        let result = gate
            .sender
            .as_ref()
            .ok_or(JournalWorkerError::Stopped)?
            .try_send(work);
        if result.is_ok() {
            gate.observation.submitted = gate.observation.submitted.saturating_add(1);
            gate.observation.high_water_requests =
                gate.observation.high_water_requests.max(gate.requests);
            gate.observation.high_water_bytes = gate.observation.high_water_bytes.max(gate.bytes);
        } else if matches!(result, Err(mpsc::TrySendError::Full(_))) {
            gate.observation.busy = gate.observation.busy.saturating_add(1);
        }
        drop(gate); // Drop rejected work/leases only after releasing the gate lock.
        match result {
            Ok(()) => Ok(JournalTicket {
                receiver,
                lease: Some(lease),
            }),
            Err(mpsc::TrySendError::Full(_)) => Err(JournalWorkerError::Busy),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(JournalWorkerError::Stopped),
        }
    }
}

fn key_bytes(key: &ReportKey) -> u64 {
    key.parts()
        .iter()
        .map(|part| part.len() as u64)
        .sum::<u64>()
        + 64
}

/// A queue submission is not a commit. Only Ok(Some(value)) / successful wait
/// crosses the repository completion barrier. Dropping/timing out does NOT cancel
/// an accepted write: it may still commit, and must be retried with the same ID.
pub struct JournalTicket<T> {
    receiver: mpsc::Receiver<Result<T, JournalError>>,
    lease: Option<Arc<Lease>>,
}

impl<T> JournalTicket<T> {
    pub fn poll(&mut self) -> Result<Option<T>, JournalWorkerError> {
        if self.lease.is_none() {
            return Err(JournalWorkerError::AlreadyCompleted);
        }
        match self.receiver.try_recv() {
            Ok(value) => {
                self.lease.take();
                value.map(Some).map_err(JournalWorkerError::Repository)
            }
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => {
                self.lease.take();
                Err(JournalWorkerError::Stopped)
            }
        }
    }

    /// Blocking alternative for execution workers, never for the socket owner.
    /// TimedOut means the write's outcome is still pending, not that it was undone.
    pub fn wait(self, timeout: Duration) -> Result<T, JournalWorkerError> {
        if self.lease.is_none() {
            return Err(JournalWorkerError::AlreadyCompleted);
        }
        self.receiver
            .recv_timeout(timeout)
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => JournalWorkerError::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => JournalWorkerError::Stopped,
            })?
            .map_err(JournalWorkerError::Repository)
    }
}

impl<T> Debug for JournalTicket<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalTicket")
            .field("completed", &self.lease.is_none())
            .finish_non_exhaustive()
    }
}

fn run<R: AgentReportRepository + AgentExecutionRepository>(
    mut repository: R,
    capacity: JournalCapacity,
    receiver: mpsc::Receiver<WorkItem>,
) {
    for work in receiver {
        let WorkItem {
            operation,
            _lease: lease,
            queued_at,
        } = work;
        let timing = WorkTiming::start(&lease, queued_at);
        match operation {
            Operation::FindExecution(key, reply) => {
                complete(
                    reply,
                    FindAgentExecution::execute(&repository, &key),
                    lease,
                    &timing,
                );
            }
            Operation::LogicalUsage(reply) => {
                complete(reply, repository.logical_usage(), lease, &timing);
            }
            Operation::Append(report, reply) => {
                complete(
                    reply,
                    QueueAgentReport::execute(&mut repository, &report, capacity),
                    lease,
                    &timing,
                );
            }
            Operation::Pending(count, bytes, reply) => {
                complete(reply, repository.pending(count, bytes), lease, &timing);
            }
            Operation::Acknowledge(key, digest, reply) => {
                complete(
                    reply,
                    ConfirmAgentReport::execute(&mut repository, &key, digest),
                    lease,
                    &timing,
                );
            }
            Operation::Admit(record, reply) => {
                complete(
                    reply,
                    AdmitAgentExecution::execute(&mut repository, &record, capacity),
                    lease,
                    &timing,
                );
            }
            Operation::AdmitWithReportFloor(record, minimum, reply) => {
                complete(
                    reply,
                    AdmitAgentExecutionWithReportFloor::execute(
                        &mut repository,
                        &record,
                        capacity,
                        minimum,
                    ),
                    lease,
                    &timing,
                );
            }
            Operation::Start(key, reply) => {
                complete(
                    reply,
                    StartAgentExecution::execute(&mut repository, &key),
                    lease,
                    &timing,
                );
            }
            Operation::AdmitNew(record, minimum, storage, reply) => {
                complete(
                    reply,
                    AdmitNewAgentExecution::execute(
                        &mut repository,
                        &record,
                        capacity,
                        minimum,
                        &*storage,
                    ),
                    lease,
                    &timing,
                );
            }
            Operation::StartNew(key, storage, reply) => {
                complete(
                    reply,
                    StartNewAgentExecution::execute(&mut repository, &key, &*storage),
                    lease,
                    &timing,
                );
            }
            Operation::RegisterSensitiveParent(parent, reply) => {
                complete(
                    reply,
                    RegisterSensitiveFileParent::execute(&mut repository, &parent),
                    lease,
                    &timing,
                );
            }
            Operation::SensitiveParents(reply) => {
                complete(
                    reply,
                    repository.pending_sensitive_file_parents(),
                    lease,
                    &timing,
                );
            }
            Operation::ConfirmSensitiveCleanup(parent, reply) => {
                complete(
                    reply,
                    ConfirmSensitiveFileCleanup::execute(&mut repository, &parent),
                    lease,
                    &timing,
                );
            }
            Operation::Interrupted(reply) => {
                complete(reply, repository.interrupted_execution(), lease, &timing);
            }
        }
    }
}

struct WorkTiming {
    gate: Weak<Mutex<Gate>>,
    started: Instant,
}

fn elapsed_us(duration: Duration) -> u64 {
    duration.as_micros().min(u128::from(u64::MAX)) as u64
}

impl WorkTiming {
    fn start(lease: &Lease, queued_at: Instant) -> Self {
        let started = Instant::now();
        if let Some(gate) = lease.gate.upgrade() {
            let mut gate = gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let wait = elapsed_us(started.duration_since(queued_at));
            gate.observation.started = gate.observation.started.saturating_add(1);
            gate.observation.wait_us = gate.observation.wait_us.saturating_add(wait);
            gate.observation.max_wait_us = gate.observation.max_wait_us.max(wait);
        }
        Self {
            gate: lease.gate.clone(),
            started,
        }
    }

    fn complete(&self, failed: bool) {
        let work = elapsed_us(self.started.elapsed());
        if let Some(gate) = self.gate.upgrade() {
            let mut gate = gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gate.observation.completed = gate.observation.completed.saturating_add(1);
            gate.observation.failed = gate.observation.failed.saturating_add(u64::from(failed));
            gate.observation.work_us = gate.observation.work_us.saturating_add(work);
            gate.observation.max_work_us = gate.observation.max_work_us.max(work);
        }
    }
}

fn complete<T>(
    reply: Reply<T>,
    value: Result<T, JournalError>,
    lease: Arc<Lease>,
    timing: &WorkTiming,
) {
    timing.complete(value.is_err());
    // An unconsumed ticket still owns the permit. Release the worker's share
    // before publishing completion so a consumed ticket immediately frees budget.
    drop(lease);
    let _ = reply.send(value);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalWorkerError {
    InvalidLimits,
    RequestTooLarge,
    Busy,
    Stopped,
    Panicked,
    TimedOut,
    AlreadyCompleted,
    Repository(JournalError),
}

impl Display for JournalWorkerError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid journal worker limits"),
            Self::RequestTooLarge => f.write_str("journal worker request exceeds byte limit"),
            Self::Busy => f.write_str("journal worker capacity exhausted"),
            Self::Stopped => f.write_str("journal worker stopped"),
            Self::Panicked => f.write_str("journal worker panicked"),
            Self::TimedOut => f.write_str("journal operation still pending after wait timeout"),
            Self::AlreadyCompleted => f.write_str("journal completion already consumed"),
            Self::Repository(error) => Display::fmt(error, f),
        }
    }
}
impl std::error::Error for JournalWorkerError {}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_domain::delivery::{ExecutionPhase, ExecutionSnapshot, JournalUsage, ReportClass};

    #[test]
    fn new_execution_storage_guard_is_evaluated_after_serial_queue_wait_without_changing_reports() {
        use fleet_application::storage_admission::{NewWorkStorageCheck, StorageAdmissionError};
        use fleet_domain::storage_pressure::CapacityBlockReason;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct Guard {
            stale: AtomicBool,
            calls: AtomicUsize,
            caller: thread::ThreadId,
        }
        impl NewWorkStorageCheck for Guard {
            fn check_new_work(&self) -> Result<(), StorageAdmissionError> {
                assert_ne!(thread::current().id(), self.caller);
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.stale.load(Ordering::SeqCst) {
                    Err(StorageAdmissionError::new(CapacityBlockReason::Stale))
                } else {
                    Ok(())
                }
            }
        }
        for start in [false, true] {
            let (worker, entered, release) =
                worker(JournalWorkerLimits::new(4, 10_000, 5_000).unwrap());
            let client = worker.client();
            let record = ExecutionRecord::restore(ExecutionSnapshot {
                final_report_key: report().key,
                nonce_digest: ReportDigest([2; 32]),
                envelope_digest: ReportDigest([3; 32]),
                phase: ExecutionPhase::Admitted,
                admitted_at_ms: 1,
                final_max_bytes: 1000,
                stdout_chunks: 0,
                stderr_chunks: 0,
            })
            .unwrap();
            if start {
                client
                    .admit(&record)
                    .unwrap()
                    .wait(Duration::from_secs(1))
                    .unwrap();
            }
            let output = report();
            let append = client.append(&output).unwrap();
            entered.recv_timeout(Duration::from_secs(1)).unwrap();
            let guard = Arc::new(Guard {
                stale: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
                caller: thread::current().id(),
            });
            let expected = Err(JournalWorkerError::Repository(
                JournalError::StoragePressure(StorageAdmissionError::new(
                    CapacityBlockReason::Stale,
                )),
            ));
            if start {
                let ticket = client
                    .start_new(&record.snapshot().final_report_key, guard.clone())
                    .unwrap();
                assert_eq!(guard.calls.load(Ordering::SeqCst), 0);
                guard.stale.store(true, Ordering::SeqCst);
                release.send(()).unwrap();
                assert_eq!(ticket.wait(Duration::from_secs(1)), expected);
            } else {
                let ticket = client
                    .admit_new(&record, JournalUsage::default(), guard.clone())
                    .unwrap();
                assert_eq!(guard.calls.load(Ordering::SeqCst), 0);
                guard.stale.store(true, Ordering::SeqCst);
                release.send(()).unwrap();
                assert_eq!(
                    ticket.wait(Duration::from_secs(1)),
                    expected.map(|()| ExecutionAdmission::New)
                );
            }
            append.wait(Duration::from_secs(1)).unwrap();
            assert_eq!(guard.calls.load(Ordering::SeqCst), 1);
            let current = client
                .interrupted()
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap();
            assert_eq!(
                current.as_ref().map(ExecutionRecord::snapshot),
                start.then(|| record.snapshot())
            );
            let reports = client
                .pending(10, 4_000)
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap();
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].report, output);
            worker.shutdown().unwrap();
        }
    }

    struct FakeRepository {
        entered: mpsc::SyncSender<()>,
        release: mpsc::Receiver<()>,
        reports: Vec<JournalReport>,
        execution: Option<ExecutionRecord>,
        parents: Vec<SensitiveFileCleanupParent>,
        caller: thread::ThreadId,
        panic_on_pending: bool,
    }
    impl AgentReportRepository for FakeRepository {
        fn logical_usage(&self) -> Result<JournalUsage, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            Ok(JournalUsage {
                reports: self.reports.len() as u64,
                bytes: self
                    .reports
                    .iter()
                    .map(JournalReport::accounted_bytes)
                    .sum(),
            })
        }
        fn append(
            &mut self,
            report: &JournalReport,
            _: JournalCapacity,
        ) -> Result<AppendReportOutcome, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            let _ = self.entered.send(());
            self.release
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| JournalError::Unavailable)?;
            self.reports.push(report.clone());
            Ok(AppendReportOutcome::Inserted)
        }
        fn pending(
            &self,
            max_reports: u32,
            max_bytes: u64,
        ) -> Result<Vec<PendingReport>, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            assert!(!self.panic_on_pending, "injected repository panic");
            let mut bytes = 0;
            Ok(self
                .reports
                .iter()
                .take(max_reports as usize)
                .take_while(|report| {
                    bytes += report.accounted_bytes();
                    bytes <= max_bytes
                })
                .cloned()
                .map(|report| PendingReport {
                    report,
                    digest: ReportDigest([1; 32]),
                })
                .collect())
        }
        fn acknowledge(
            &mut self,
            key: &ReportKey,
            digest: ReportDigest,
        ) -> Result<bool, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            if digest != ReportDigest([1; 32]) {
                return Err(JournalError::InvalidReceipt);
            }
            let before = self.reports.len();
            self.reports.retain(|report| &report.key != key);
            Ok(self.reports.len() != before)
        }
    }
    impl AgentExecutionRepository for FakeRepository {
        fn find_execution(&self, key: &ReportKey) -> Result<Option<ExecutionRecord>, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            Ok(self
                .execution
                .as_ref()
                .filter(|record| &record.snapshot().final_report_key == key)
                .cloned())
        }

        fn admit_new_execution(
            &mut self,
            record: &ExecutionRecord,
            capacity: JournalCapacity,
            known_non_final: JournalUsage,
            storage: &dyn NewWorkStorageCheck,
        ) -> Result<ExecutionAdmission, JournalError> {
            // Controlled queue fixture; exact owner/atomic checks use real SQLite tests.
            storage
                .check_new_work()
                .map_err(JournalError::StoragePressure)?;
            if known_non_final != JournalUsage::default() {
                return self.admit_execution_with_report_floor(record, capacity, known_non_final);
            }
            self.admit_execution(record, capacity)
        }

        fn start_new_execution(
            &mut self,
            key: &ReportKey,
            storage: &dyn NewWorkStorageCheck,
        ) -> Result<(), JournalError> {
            storage
                .check_new_work()
                .map_err(JournalError::StoragePressure)?;
            self.start_execution(key)
        }

        fn admit_execution(
            &mut self,
            record: &ExecutionRecord,
            _: JournalCapacity,
        ) -> Result<ExecutionAdmission, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            assert_eq!(record.snapshot().phase, ExecutionPhase::Admitted);
            self.execution = Some(record.clone());
            Ok(ExecutionAdmission::New)
        }
        fn start_execution(&mut self, key: &ReportKey) -> Result<(), JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            let execution = self
                .execution
                .as_mut()
                .ok_or(JournalError::InvalidExecutionTransition)?;
            if &execution.snapshot().final_report_key != key {
                return Err(JournalError::Conflict);
            }
            execution
                .record_start_intent()
                .map_err(|_| JournalError::InvalidExecutionTransition)
        }
        fn interrupted_execution(&self) -> Result<Option<ExecutionRecord>, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            Ok(self.execution.clone())
        }
        fn register_sensitive_file_parent(
            &mut self,
            parent: &SensitiveFileCleanupParent,
        ) -> Result<(), JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            if self.parents.contains(parent) {
                return Ok(());
            }
            if self.parents.len() >= SECRET_MAX_CLEANUP_PARENTS {
                return Err(JournalError::CapacityExceeded);
            }
            self.parents.push(parent.clone());
            Ok(())
        }
        fn pending_sensitive_file_parents(
            &self,
        ) -> Result<Vec<SensitiveFileCleanupParent>, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            Ok(self.parents.clone())
        }
        fn confirm_sensitive_file_cleanup(
            &mut self,
            parent: &SensitiveFileCleanupParent,
        ) -> Result<bool, JournalError> {
            assert_ne!(thread::current().id(), self.caller);
            let before = self.parents.len();
            self.parents.retain(|p| p != parent);
            Ok(before != self.parents.len())
        }
    }
    #[test]
    fn logical_usage_queries_share_the_existing_serial_owner_and_do_not_acknowledge_reports() {
        let (worker, entered, release) =
            worker(JournalWorkerLimits::new(4, 10_000, 10_000).unwrap());
        let client = worker.client();
        assert_eq!(
            client
                .logical_usage()
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap(),
            JournalUsage {
                reports: 0,
                bytes: 0
            }
        );
        let output = report();
        let append = client.append(&output).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let usage = client.logical_usage().unwrap();
        release.send(()).unwrap();
        append.wait(Duration::from_secs(1)).unwrap();
        assert_eq!(
            usage.wait(Duration::from_secs(1)).unwrap(),
            JournalUsage {
                reports: 1,
                bytes: output.accounted_bytes()
            }
        );
        assert_eq!(
            client
                .pending(10, 10_000)
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
                .len(),
            1
        );
        worker.shutdown().unwrap();
        assert!(matches!(
            client.logical_usage(),
            Err(JournalWorkerError::Stopped)
        ));
    }

    fn capacity() -> JournalCapacity {
        JournalCapacity::new(
            JournalUsage {
                reports: 16,
                bytes: 10_000,
            },
            JournalUsage {
                reports: 2,
                bytes: 1000,
            },
        )
        .unwrap()
    }
    fn report() -> JournalReport {
        JournalReport::new(
            ReportKey::new("controller", "agent", "job", "task", "report").unwrap(),
            ReportClass::Output,
            b"private fixture output".to_vec(),
        )
        .unwrap()
    }
    fn worker(
        limits: JournalWorkerLimits,
    ) -> (JournalWorker, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        let (entered, entering) = mpsc::sync_channel(8);
        let (release, releasing) = mpsc::sync_channel(8);
        (
            JournalWorker::spawn(
                FakeRepository {
                    entered,
                    release: releasing,
                    reports: vec![],
                    execution: None,
                    parents: Vec::new(),
                    caller: thread::current().id(),
                    panic_on_pending: false,
                },
                capacity(),
                limits,
            )
            .unwrap(),
            entering,
            release,
        )
    }

    #[test]
    fn numeric_observation_preserves_held_permits_and_never_calls_the_repository() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(2, 10_000, 5000).unwrap());
        let client = worker.client();
        let write = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let scan = client.pending(1, 1024).unwrap();
        assert!(matches!(
            client.pending(1, 1024),
            Err(JournalWorkerError::Busy)
        ));
        let before = client.observation().unwrap();
        assert_eq!(before.submitted, 2);
        assert_eq!(before.started, 1);
        assert_eq!(before.completed, 0);
        assert_eq!(before.outstanding_requests, 2);
        assert_eq!(before.high_water_requests, 2);
        assert_eq!(before.busy, 1);
        assert_eq!(client.observation().unwrap(), before);
        assert!(
            entered.try_recv().is_err(),
            "observation must not submit repository work"
        );
        release.send(()).unwrap();
        write.wait(Duration::from_secs(1)).unwrap();
        scan.wait(Duration::from_secs(1)).unwrap();
        let after = client.observation().unwrap();
        assert_eq!(after.submitted, 2);
        assert_eq!(after.started, 2);
        assert_eq!(after.completed, 2);
        assert_eq!(after.outstanding_requests, 0);
        assert_eq!(after.outstanding_bytes, 0);
        assert_eq!(after.high_water_requests, 2);
        assert_eq!(after.busy, 1);
        assert!(after.high_water_bytes > 0);
        worker.shutdown().unwrap();
    }

    #[test]
    fn cleanup_parent_requests_and_unconsumed_reads_keep_their_budget() {
        let (worker, _, _) = worker(JournalWorkerLimits::new(1, 1024 * 1024, 512 * 1024).unwrap());
        let client = worker.client();
        let parent = SensitiveFileCleanupParent::new("/tmp/owned-parent").unwrap();
        client
            .register_sensitive_parent(&parent)
            .unwrap()
            .wait(Duration::from_secs(1))
            .unwrap();
        let pending = client.sensitive_parents().unwrap();
        assert!(matches!(
            client.register_sensitive_parent(&parent),
            Err(JournalWorkerError::Busy)
        ));
        assert_eq!(
            pending.wait(Duration::from_secs(1)).unwrap(),
            vec![parent.clone()]
        );
        assert!(
            client
                .confirm_sensitive_cleanup(&parent)
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
        );
        assert!(
            client
                .sensitive_parents()
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
                .is_empty()
        );
        worker.shutdown().unwrap();
        let (small_worker, _, _) = self::worker(JournalWorkerLimits::new(1, 10000, 5000).unwrap());
        assert!(matches!(
            small_worker.client().sensitive_parents(),
            Err(JournalWorkerError::RequestTooLarge)
        ));
        small_worker.shutdown().unwrap();
    }

    #[test]
    fn uncommitted_write_never_returns_a_send_permission() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(4, 10_000, 5000).unwrap());
        let mut ticket = worker.client().append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(ticket.poll(), Ok(None));
        release.send(()).unwrap();
        assert_eq!(
            ticket.wait(Duration::from_secs(1)),
            Ok(AppendReportOutcome::Inserted)
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn outstanding_request_limit_includes_running_and_unconsumed_work() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(1, 10_000, 5000).unwrap());
        let client = worker.client();
        let first = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            client.append(&report()),
            Err(JournalWorkerError::Busy)
        ));
        release.send(()).unwrap();
        first.wait(Duration::from_secs(1)).unwrap();
        worker.shutdown().unwrap();
    }

    #[test]
    fn slow_write_does_not_block_session_poll_or_another_submission() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(4, 10_000, 5000).unwrap());
        let client = worker.client();
        let mut write = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let mut read = client.pending(4, 4000).unwrap();
        for _ in 0..100 {
            assert_eq!(write.poll(), Ok(None));
            assert_eq!(read.poll(), Ok(None));
        }
        release.send(()).unwrap();
        write.wait(Duration::from_secs(1)).unwrap();
        assert_eq!(
            read.wait(Duration::from_secs(1)).unwrap()[0].report,
            report()
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn retained_response_still_counts_until_consumed() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(1, 10_000, 5000).unwrap());
        let client = worker.client();
        let mut ticket = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        release.send(()).unwrap();
        // Receiving directly only in this test leaves the ticket's lease intact.
        assert!(
            ticket
                .receiver
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .is_ok()
        );
        assert!(matches!(
            client.pending(1, 1000),
            Err(JournalWorkerError::Busy)
        ));
        drop(ticket.lease.take());
        assert_eq!(ticket.poll(), Err(JournalWorkerError::AlreadyCompleted));
        let next = client.pending(1, 1000).unwrap();
        assert_eq!(next.wait(Duration::from_secs(1)).unwrap().len(), 1);
        worker.shutdown().unwrap();
    }

    #[test]
    fn dropped_or_timed_out_ticket_does_not_cancel_accepted_write() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(2, 10_000, 5000).unwrap());
        let client = worker.client();
        let ticket = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(
            ticket.wait(Duration::ZERO),
            Err(JournalWorkerError::TimedOut)
        );
        let pending = client.pending(2, 4000).unwrap();
        assert!(matches!(
            client.append(&report()),
            Err(JournalWorkerError::Busy)
        ));
        release.send(()).unwrap();
        assert_eq!(
            pending.wait(Duration::from_secs(1)).unwrap()[0].report,
            report()
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn byte_limits_bound_writes_and_reserved_replay_responses() {
        let bytes = report().accounted_bytes();
        let (worker, entered, release) =
            worker(JournalWorkerLimits::new(8, bytes * 2 - 1, bytes).unwrap());
        let client = worker.client();
        let ticket = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            client.append(&report()),
            Err(JournalWorkerError::Busy)
        ));
        assert!(matches!(
            client.pending(1, bytes),
            Err(JournalWorkerError::Busy)
        ));
        assert!(matches!(
            client.pending(1, bytes + 1),
            Err(JournalWorkerError::RequestTooLarge)
        ));
        release.send(()).unwrap();
        ticket.wait(Duration::from_secs(1)).unwrap();
        worker.shutdown().unwrap();
    }

    #[test]
    fn shutdown_drains_accepted_requests_and_revokes_all_clients() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(4, 10_000, 5000).unwrap());
        let client = worker.client();
        let first = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let pending = client.pending(1, 4000).unwrap();
        release.send(()).unwrap();
        worker.shutdown().unwrap();
        assert!(first.wait(Duration::from_secs(1)).is_ok());
        assert_eq!(pending.wait(Duration::from_secs(1)).unwrap().len(), 1);
        assert!(matches!(
            client.append(&report()),
            Err(JournalWorkerError::Stopped)
        ));
    }

    #[test]
    fn repository_failure_has_no_success_fallback() {
        let (worker, entered, release) = worker(JournalWorkerLimits::new(4, 10_000, 5000).unwrap());
        let client = worker.client();
        let ticket = client.append(&report()).unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        drop(release);
        assert_eq!(
            ticket.wait(Duration::from_secs(1)),
            Err(JournalWorkerError::Repository(JournalError::Unavailable))
        );
        assert!(
            client
                .pending(1, 4000)
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
                .is_empty()
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn known_report_floor_is_bounded_and_unsupported_adapters_cannot_fall_back_to_plain_admission()
    {
        let record = ExecutionRecord::restore(ExecutionSnapshot {
            final_report_key: report().key,
            nonce_digest: ReportDigest([2; 32]),
            envelope_digest: ReportDigest([3; 32]),
            phase: ExecutionPhase::Admitted,
            admitted_at_ms: 1,
            final_max_bytes: 1000,
            stdout_chunks: 0,
            stderr_chunks: 0,
        })
        .unwrap();
        let encoded = record.accounted_bytes() + std::mem::size_of::<JournalUsage>() as u64;
        for request in [encoded - 1, encoded, encoded + 1] {
            let (worker, _, _) = worker(JournalWorkerLimits::new(4, 10_000, request).unwrap());
            let result = worker.client().admit_with_report_floor(
                &record,
                JournalUsage {
                    reports: 3,
                    bytes: 500,
                },
            );
            if request < encoded {
                assert!(matches!(result, Err(JournalWorkerError::RequestTooLarge)));
            } else {
                assert_eq!(
                    result.unwrap().wait(Duration::from_secs(1)),
                    Err(JournalWorkerError::Repository(
                        JournalError::UnsupportedVersion
                    ))
                );
            }
            worker.shutdown().unwrap();
        }
        let (worker, _, _) = worker(JournalWorkerLimits::new(4, 10_000, 5_000).unwrap());
        let client = worker.client();
        assert_eq!(
            client
                .admit_with_report_floor(
                    &record,
                    JournalUsage {
                        reports: 3,
                        bytes: 500
                    }
                )
                .unwrap()
                .wait(Duration::from_secs(1)),
            Err(JournalWorkerError::Repository(
                JournalError::UnsupportedVersion
            ))
        );
        assert!(
            client
                .interrupted()
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
                .is_none()
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn execution_and_receipt_commands_use_the_same_serial_owner() {
        let (worker, _, release) = worker(JournalWorkerLimits::new(4, 10_000, 5000).unwrap());
        let client = worker.client();
        let record = ExecutionRecord::restore(ExecutionSnapshot {
            final_report_key: report().key,
            nonce_digest: ReportDigest([2; 32]),
            envelope_digest: ReportDigest([3; 32]),
            phase: ExecutionPhase::Admitted,
            admitted_at_ms: 1,
            final_max_bytes: 1000,
            stdout_chunks: 0,
            stderr_chunks: 0,
        })
        .unwrap();
        assert_eq!(
            client.admit(&record).unwrap().wait(Duration::from_secs(1)),
            Ok(ExecutionAdmission::New)
        );
        client
            .start(&record.snapshot().final_report_key)
            .unwrap()
            .wait(Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            client
                .interrupted()
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
                .unwrap()
                .snapshot()
                .phase,
            ExecutionPhase::StartIntent
        );
        release.send(()).unwrap();
        client
            .append(&report())
            .unwrap()
            .wait(Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            client
                .acknowledge(&report().key, ReportDigest([0; 32]))
                .unwrap()
                .wait(Duration::from_secs(1)),
            Err(JournalWorkerError::Repository(JournalError::InvalidReceipt))
        );
        assert!(
            client
                .acknowledge(&report().key, ReportDigest([1; 32]))
                .unwrap()
                .wait(Duration::from_secs(1))
                .unwrap()
        );
        worker.shutdown().unwrap();
    }

    #[test]
    fn invalid_limits_are_rejected_before_allocating_a_channel() {
        for (count, total, request) in [
            (0, 100, 10),
            (4097, 100, 10),
            (1, 0, 1),
            (1, 100, 0),
            (1, 100, 101),
        ] {
            assert!(matches!(
                JournalWorkerLimits::new(count, total, request),
                Err(JournalWorkerError::InvalidLimits)
            ));
        }
    }

    #[test]
    fn worker_panic_is_observed_and_joined_without_fake_completion() {
        let (entered, _) = mpsc::sync_channel(1);
        let (_, release) = mpsc::sync_channel(1);
        let worker = JournalWorker::spawn(
            FakeRepository {
                entered,
                release,
                reports: vec![],
                execution: None,
                parents: Vec::new(),
                caller: thread::current().id(),
                panic_on_pending: true,
            },
            capacity(),
            JournalWorkerLimits::new(2, 10_000, 5000).unwrap(),
        )
        .unwrap();
        let ticket = worker.client().pending(1, 1000).unwrap();
        assert_eq!(
            ticket.wait(Duration::from_secs(1)),
            Err(JournalWorkerError::Stopped)
        );
        assert_eq!(worker.shutdown(), Err(JournalWorkerError::Panicked));
    }
}
