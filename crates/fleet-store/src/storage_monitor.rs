//! Owned physical-storage observation worker. Cache reads and bounded admission
//! requests never execute filesystem work on the caller or under a store lock.

use fleet_application::storage_observation::{
    STORAGE_CAPACITY_DEADLINE, STORAGE_METADATA_DEADLINE, STORAGE_SAMPLE_DEADLINE,
    STORAGE_SAMPLE_INTERVAL, StorageCapacityObservation, StorageCapacityPort,
    StorageObservationError, StorageObservationSnapshot, StorageUsageObservation, StorageUsagePort,
};
use fleet_domain::storage_pressure::ObservationCompleteness;
use std::fmt::{Display, Formatter};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageMonitorError {
    Busy,
    Stopped,
    TimedOut,
    Panicked,
}

impl Display for StorageMonitorError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Busy => "storage observer request budget exhausted",
            Self::Stopped => "storage observer stopped",
            Self::TimedOut => "storage observer request timed out",
            Self::Panicked => "storage observer worker panicked",
        })
    }
}
impl std::error::Error for StorageMonitorError {}

struct Gate {
    sender: Option<mpsc::SyncSender<Request>>,
    latest: Option<Arc<StorageObservationSnapshot>>,
    outstanding: usize,
    refreshing: bool,
}
struct Shared {
    gate: Mutex<Gate>,
    stopped: AtomicBool,
}

struct Permit {
    shared: Weak<Shared>,
}
impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.upgrade() {
            let mut gate = shared
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gate.outstanding -= 1;
        }
    }
}

struct CapacityRequest {
    queued_at: Instant,
    cancelled: Arc<AtomicBool>,
    reply: mpsc::SyncSender<Result<StorageCapacityObservation, StorageMonitorError>>,
    _permit: Arc<Permit>,
}
enum Request {
    Capacity(CapacityRequest),
    Refresh,
}

/// One joined I/O owner. OS-blocked operations cannot be safely detached;
/// shutdown rejects submissions immediately and joins after that operation returns.
pub struct StorageMonitor {
    client: StorageMonitorClient,
    join: Option<JoinHandle<()>>,
}

impl StorageMonitor {
    pub fn spawn<S>(source: S) -> Result<Self, StorageMonitorError>
    where
        S: StorageCapacityPort + StorageUsagePort + Send + 'static,
    {
        spawn_with_interval(source, STORAGE_SAMPLE_INTERVAL)
    }
    pub fn client(&self) -> StorageMonitorClient {
        self.client.clone()
    }
    pub fn shutdown(mut self) -> Result<(), StorageMonitorError> {
        self.stop()
    }
    fn stop(&mut self) -> Result<(), StorageMonitorError> {
        close(&self.client.shared);
        if let Some(join) = self.join.take() {
            join.join().map_err(|_| StorageMonitorError::Panicked)?;
        }
        Ok(())
    }
}
impl Drop for StorageMonitor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Clones retain read/request handles, never ownership of an unjoined worker.
#[derive(Clone)]
pub struct StorageMonitorClient {
    shared: Arc<Shared>,
}

impl StorageMonitorClient {
    /// A short cache lock only. No I/O or implicit refresh runs on this path.
    pub fn latest(&self) -> Result<Option<Arc<StorageObservationSnapshot>>, StorageMonitorError> {
        let gate = self
            .shared
            .gate
            .lock()
            .map_err(|_| StorageMonitorError::Stopped)?;
        if self.shared.stopped.load(Ordering::Acquire) {
            return Err(StorageMonitorError::Stopped);
        }
        Ok(gate.latest.clone())
    }

    /// Coalesces a queued/in-flight display refresh; Busy means not submitted.
    pub fn refresh(&self) -> Result<bool, StorageMonitorError> {
        let sender = {
            let mut gate = self
                .shared
                .gate
                .lock()
                .map_err(|_| StorageMonitorError::Stopped)?;
            if self.shared.stopped.load(Ordering::Acquire) {
                return Err(StorageMonitorError::Stopped);
            }
            if gate.refreshing {
                return Ok(false);
            }
            let sender = gate.sender.clone().ok_or(StorageMonitorError::Stopped)?;
            gate.refreshing = true;
            sender
        };
        match sender.try_send(Request::Refresh) {
            Ok(()) => Ok(true),
            Err(error) => {
                if let Ok(mut gate) = self.shared.gate.lock() {
                    gate.refreshing = false;
                }
                Err(match error {
                    mpsc::TrySendError::Full(_) => StorageMonitorError::Busy,
                    mpsc::TrySendError::Disconnected(_) => StorageMonitorError::Stopped,
                })
            }
        }
    }

    /// At most one active and one pending request, including unconsumed replies.
    /// Queue wait consumes the same fixed deadline as the physical probe.
    pub fn request_capacity(&self) -> Result<StorageCapacityTicket, StorageMonitorError> {
        let queued_at = Instant::now();
        let (sender, permit) = {
            let mut gate = self
                .shared
                .gate
                .lock()
                .map_err(|_| StorageMonitorError::Stopped)?;
            if self.shared.stopped.load(Ordering::Acquire) {
                return Err(StorageMonitorError::Stopped);
            }
            if gate.outstanding >= 2 {
                return Err(StorageMonitorError::Busy);
            }
            let sender = gate.sender.clone().ok_or(StorageMonitorError::Stopped)?;
            gate.outstanding += 1;
            (
                sender,
                Arc::new(Permit {
                    shared: Arc::downgrade(&self.shared),
                }),
            )
        };
        let (reply, receiver) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let request = Request::Capacity(CapacityRequest {
            queued_at,
            cancelled: Arc::clone(&cancelled),
            reply,
            _permit: Arc::clone(&permit),
        });
        match sender.try_send(request) {
            Ok(()) => Ok(StorageCapacityTicket {
                queued_at,
                cancelled,
                receiver,
                _permit: permit,
            }),
            Err(mpsc::TrySendError::Full(_)) => Err(StorageMonitorError::Busy),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(StorageMonitorError::Stopped),
        }
    }
}

/// Dropping or timing out does not release capacity while queued I/O still owns it.
pub struct StorageCapacityTicket {
    queued_at: Instant,
    cancelled: Arc<AtomicBool>,
    receiver: mpsc::Receiver<Result<StorageCapacityObservation, StorageMonitorError>>,
    _permit: Arc<Permit>,
}
impl StorageCapacityTicket {
    pub fn wait(
        self,
        timeout: Duration,
    ) -> Result<StorageCapacityObservation, StorageMonitorError> {
        let remaining = STORAGE_CAPACITY_DEADLINE
            .saturating_sub(self.queued_at.elapsed())
            .min(timeout);
        let result = self
            .receiver
            .recv_timeout(remaining)
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => StorageMonitorError::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => StorageMonitorError::Stopped,
            })?;
        if self.queued_at.elapsed() > STORAGE_CAPACITY_DEADLINE {
            return Err(StorageMonitorError::TimedOut);
        }
        result
    }
}
impl Drop for StorageCapacityTicket {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

fn close(shared: &Shared) {
    shared.stopped.store(true, Ordering::Release);
    let sender = shared
        .gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .sender
        .take();
    drop(sender);
}
struct CloseOnExit(Arc<Shared>);
impl Drop for CloseOnExit {
    fn drop(&mut self) {
        close(&self.0);
    }
}

fn spawn_with_interval<S>(
    source: S,
    interval: Duration,
) -> Result<StorageMonitor, StorageMonitorError>
where
    S: StorageCapacityPort + StorageUsagePort + Send + 'static,
{
    if interval.is_zero() {
        return Err(StorageMonitorError::Stopped);
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    let shared = Arc::new(Shared {
        gate: Mutex::new(Gate {
            sender: Some(sender),
            latest: None,
            outstanding: 0,
            refreshing: true,
        }),
        stopped: AtomicBool::new(false),
    });
    let worker_shared = Arc::clone(&shared);
    let join = thread::Builder::new()
        .name("fleet-storage-observer".to_owned())
        .spawn(move || {
            let _close = CloseOnExit(Arc::clone(&worker_shared));
            run(source, receiver, &worker_shared, interval);
        })
        .map_err(|_| StorageMonitorError::Stopped)?;
    Ok(StorageMonitor {
        client: StorageMonitorClient { shared },
        join: Some(join),
    })
}

fn invalidate_capacity(observation: &mut StorageCapacityObservation) {
    observation.volumes.clear();
    for location in &mut observation.locations {
        location.volume = Err(StorageObservationError::TimedOut);
    }
}
fn invalidate_usage(observation: &mut StorageUsageObservation) {
    for component in &mut observation.components {
        if let Ok(usage) = &mut component.measurement {
            usage.logical_bytes = None;
            usage.allocated_bytes = None;
            usage.completeness = ObservationCompleteness::Partial;
            usage.issue = Some(StorageObservationError::TimedOut);
        }
    }
}

fn publish_sample<S: StorageCapacityPort + StorageUsagePort>(
    source: &S,
    shared: &Shared,
    previous: &mut Option<StorageUsageObservation>,
) -> bool {
    let started = Instant::now();
    let mut capacity = source.observe_capacity();
    capacity.elapsed = capacity.elapsed.max(started.elapsed());
    if capacity.elapsed > STORAGE_CAPACITY_DEADLINE {
        invalidate_capacity(&mut capacity);
    }
    if shared.stopped.load(Ordering::Acquire) {
        return false;
    }
    let usage_started = Instant::now();
    let mut usage = source.observe_usage();
    usage.elapsed = usage.elapsed.max(usage_started.elapsed());
    if usage.elapsed > STORAGE_METADATA_DEADLINE {
        invalidate_usage(&mut usage);
    }
    if shared.stopped.load(Ordering::Acquire) {
        return false;
    }
    let journal_started = Instant::now();
    let mut logical_journal = source.observe_journal_usage();
    if journal_started.elapsed() > STORAGE_CAPACITY_DEADLINE
        && let Some(journal) = &mut logical_journal
    {
        journal.usage = Err(StorageObservationError::TimedOut);
    }
    if started.elapsed() > STORAGE_SAMPLE_DEADLINE {
        invalidate_capacity(&mut capacity);
        invalidate_usage(&mut usage);
        if let Some(journal) = &mut logical_journal {
            journal.usage = Err(StorageObservationError::TimedOut);
        }
    }
    if shared.stopped.load(Ordering::Acquire) {
        return false;
    }
    let growth = usage.growth_since(previous.as_ref());
    let Ok(mut gate) = shared.gate.lock() else {
        return false;
    };
    let old_sequence = gate.latest.as_ref().map_or(0, |snapshot| snapshot.sequence);
    let Some(sequence) = old_sequence.checked_add(1) else {
        return false;
    };
    *previous = Some(usage.clone());
    gate.latest = Some(Arc::new(StorageObservationSnapshot {
        sequence,
        capacity,
        usage,
        growth,
        logical_journal,
    }));
    gate.refreshing = false;
    true
}

fn run<S: StorageCapacityPort + StorageUsagePort>(
    source: S,
    receiver: mpsc::Receiver<Request>,
    shared: &Shared,
    interval: Duration,
) {
    let mut previous = None;
    if shared.stopped.load(Ordering::Acquire) {
        return;
    }
    if !publish_sample(&source, shared, &mut previous) {
        return;
    }
    let Some(mut next_sample) = Instant::now().checked_add(interval) else {
        return;
    };
    while !shared.stopped.load(Ordering::Acquire) {
        if Instant::now() >= next_sample {
            if let Ok(mut gate) = shared.gate.lock() {
                gate.refreshing = true;
            }
            if !publish_sample(&source, shared, &mut previous) {
                return;
            }
            let Some(next) = Instant::now().checked_add(interval) else {
                return;
            };
            next_sample = next;
        }
        match receiver.recv_timeout(next_sample.saturating_duration_since(Instant::now())) {
            Ok(Request::Capacity(request)) => {
                if request.cancelled.load(Ordering::Acquire) {
                    continue;
                }
                if request.queued_at.elapsed() > STORAGE_CAPACITY_DEADLINE {
                    let _ = request.reply.try_send(Err(StorageMonitorError::TimedOut));
                    continue;
                }
                let observation = source.observe_capacity();
                if !request.cancelled.load(Ordering::Acquire)
                    && !shared.stopped.load(Ordering::Acquire)
                {
                    let result = if request.queued_at.elapsed() > STORAGE_CAPACITY_DEADLINE {
                        Err(StorageMonitorError::TimedOut)
                    } else {
                        Ok(observation)
                    };
                    let _ = request.reply.try_send(result);
                }
            }
            Ok(Request::Refresh) => {
                if shared.stopped.load(Ordering::Acquire) {
                    return;
                }
                if let Ok(mut gate) = shared.gate.lock() {
                    gate.refreshing = true;
                }
                if !publish_sample(&source, shared, &mut previous) {
                    return;
                }
                let Some(next) = Instant::now().checked_add(interval) else {
                    return;
                };
                next_sample = next;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_application::storage_observation::{
        StorageLocation, StorageLocationCapacity, StorageVolumeCapacity,
    };
    use fleet_domain::storage_pressure::CapacitySample;
    use std::sync::atomic::AtomicUsize;
    use std::time::SystemTime;

    struct Block {
        ordinal: usize,
        entered: mpsc::SyncSender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    struct Release(Option<mpsc::SyncSender<()>>);
    impl Drop for Release {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }
    impl Release {
        fn now(mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    struct Source {
        calls: Arc<AtomicUsize>,
        usage_calls: Arc<AtomicUsize>,
        block: Option<Block>,
        delay: Duration,
    }
    impl Source {
        fn fast() -> Self {
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
                usage_calls: Arc::new(AtomicUsize::new(0)),
                block: None,
                delay: Duration::ZERO,
            }
        }
        fn blocking(ordinal: usize) -> (Self, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
            let (entered, received) = mpsc::sync_channel(1);
            let (release, wait) = mpsc::sync_channel(1);
            (
                Self {
                    block: Some(Block {
                        ordinal,
                        entered,
                        release: Mutex::new(wait),
                    }),
                    ..Self::fast()
                },
                received,
                release,
            )
        }
    }
    impl StorageCapacityPort for Source {
        fn observe_capacity(&self) -> StorageCapacityObservation {
            let ordinal = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(block) = &self.block
                && ordinal == block.ordinal
            {
                block.entered.send(()).unwrap();
                block.release.lock().unwrap().recv().unwrap();
            }
            std::thread::sleep(self.delay);
            let now = SystemTime::now();
            StorageCapacityObservation {
                observed_at: now,
                elapsed: Duration::ZERO,
                volumes: vec![StorageVolumeCapacity {
                    volume_id: 1,
                    capacity: CapacitySample::new(1_000, 900, now).unwrap(),
                }],
                locations: vec![StorageLocationCapacity {
                    location: StorageLocation::ControllerDatabase,
                    volume: Ok(1),
                }],
            }
        }
    }
    impl StorageUsagePort for Source {
        fn observe_usage(&self) -> StorageUsageObservation {
            self.usage_calls.fetch_add(1, Ordering::SeqCst);
            StorageUsageObservation {
                observed_at: SystemTime::now(),
                elapsed: Duration::ZERO,
                components: vec![],
            }
        }
    }

    fn snapshot_after(
        client: &StorageMonitorClient,
        sequence: u64,
    ) -> Arc<StorageObservationSnapshot> {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(snapshot) = client.latest().unwrap()
                && snapshot.sequence > sequence
            {
                return snapshot;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("storage snapshot did not complete");
    }

    #[test]
    fn cold_cache_is_unknown_and_cloned_clients_stop_with_the_owner() {
        let (source, entered, sender) = Source::blocking(1);
        let worker = StorageMonitor::spawn(source).unwrap();
        let release = Release(Some(sender));
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let client = worker.client();
        assert!(client.latest().unwrap().is_none());
        release.now();
        assert_eq!(snapshot_after(&client, 0).sequence, 1);
        worker.shutdown().unwrap();
        assert!(matches!(client.latest(), Err(StorageMonitorError::Stopped)));
        assert!(matches!(
            client.request_capacity(),
            Err(StorageMonitorError::Stopped)
        ));
    }

    #[test]
    fn refreshes_coalesce_while_a_single_sample_is_in_flight() {
        let (source, entered, sender) = Source::blocking(2);
        let worker = StorageMonitor::spawn(source).unwrap();
        let release = Release(Some(sender));
        let client = worker.client();
        snapshot_after(&client, 0);
        assert!(client.refresh().unwrap());
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(!client.refresh().unwrap());
        release.now();
        assert_eq!(snapshot_after(&client, 1).sequence, 2);
        worker.shutdown().unwrap();
    }

    #[test]
    fn a_cancelled_queued_probe_retains_its_permit_until_the_worker_releases_it() {
        let (source, entered, sender) = Source::blocking(1);
        let calls = Arc::clone(&source.calls);
        let worker = StorageMonitor::spawn(source).unwrap();
        let release = Release(Some(sender));
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let client = worker.client();
        let ticket = client.request_capacity().unwrap();
        assert!(matches!(
            client.request_capacity(),
            Err(StorageMonitorError::Busy)
        ));
        assert!(matches!(
            ticket.wait(Duration::from_millis(5)),
            Err(StorageMonitorError::TimedOut)
        ));
        assert_eq!(client.shared.gate.lock().unwrap().outstanding, 1);
        release.now();
        snapshot_after(&client, 0);
        worker.shutdown().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(client.shared.gate.lock().unwrap().outstanding, 0);
    }

    #[test]
    fn shutdown_refuses_new_reads_but_does_not_pretend_blocked_io_has_joined() {
        let (source, entered, sender) = Source::blocking(1);
        let usage_calls = Arc::clone(&source.usage_calls);
        let worker = StorageMonitor::spawn(source).unwrap();
        let release = Release(Some(sender));
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let client = worker.client();
        let finished = Arc::new(AtomicBool::new(false));
        let complete = Arc::clone(&finished);
        let shutdown = std::thread::spawn(move || {
            worker.shutdown().unwrap();
            complete.store(true, Ordering::SeqCst);
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while !matches!(client.latest(), Err(StorageMonitorError::Stopped))
            && Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        assert!(matches!(
            client.request_capacity(),
            Err(StorageMonitorError::Stopped)
        ));
        assert!(!finished.load(Ordering::SeqCst));
        release.now();
        shutdown.join().unwrap();
        assert!(finished.load(Ordering::SeqCst));
        assert_eq!(usage_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn late_capacity_is_never_published_as_healthy_or_returned_as_fresh() {
        let source = Source {
            delay: Duration::from_millis(140),
            ..Source::fast()
        };
        let worker = StorageMonitor::spawn(source).unwrap();
        let client = worker.client();
        let snapshot = snapshot_after(&client, 0);
        assert!(snapshot.capacity.volumes.is_empty());
        assert!(
            snapshot
                .capacity
                .locations
                .iter()
                .all(|location| location.volume == Err(StorageObservationError::TimedOut))
        );
        assert!(matches!(
            client
                .request_capacity()
                .unwrap()
                .wait(Duration::from_secs(1)),
            Err(StorageMonitorError::TimedOut)
        ));
        worker.shutdown().unwrap();
    }

    #[test]
    fn the_periodic_owner_keeps_only_the_latest_generation_and_wakes_on_shutdown() {
        let worker = spawn_with_interval(Source::fast(), Duration::from_millis(10)).unwrap();
        let client = worker.client();
        let first = snapshot_after(&client, 0);
        let second = snapshot_after(&client, first.sequence);
        assert!(second.sequence > first.sequence);
        assert!(client.latest().unwrap().unwrap().sequence >= second.sequence);
        worker.shutdown().unwrap();
    }

    #[test]
    fn queued_capacity_requests_cannot_starve_an_overdue_periodic_sample() {
        struct PrioritySource {
            inner: Source,
            usage_calls: Arc<AtomicUsize>,
        }
        impl StorageCapacityPort for PrioritySource {
            fn observe_capacity(&self) -> StorageCapacityObservation {
                let mut value = self.inner.observe_capacity();
                value.volumes[0].capacity = CapacitySample::new(
                    1_000,
                    self.usage_calls.load(Ordering::SeqCst) as u64,
                    value.observed_at,
                )
                .unwrap();
                value
            }
        }
        impl StorageUsagePort for PrioritySource {
            fn observe_usage(&self) -> StorageUsageObservation {
                self.usage_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.observe_usage()
            }
        }
        let (inner, entered, sender) = Source::blocking(2);
        let source = PrioritySource {
            inner,
            usage_calls: Arc::new(AtomicUsize::new(0)),
        };
        let worker = spawn_with_interval(source, Duration::from_millis(10)).unwrap();
        let release = Release(Some(sender));
        let client = worker.client();
        snapshot_after(&client, 0);
        let first = client.request_capacity().unwrap();
        entered.recv_timeout(Duration::from_secs(1)).unwrap();
        let second = client.request_capacity().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        release.now();
        first.wait(Duration::from_secs(1)).unwrap();
        let observation = second.wait(Duration::from_secs(1)).unwrap();
        assert!(observation.volumes[0].capacity.available_bytes() >= 2);
        worker.shutdown().unwrap();
    }

    #[test]
    fn a_panicked_probe_closes_cloned_clients_and_is_reported_on_join() {
        struct Panics(mpsc::SyncSender<()>);
        impl StorageCapacityPort for Panics {
            fn observe_capacity(&self) -> StorageCapacityObservation {
                self.0.send(()).unwrap();
                panic!("synthetic storage probe failure");
            }
        }
        impl StorageUsagePort for Panics {
            fn observe_usage(&self) -> StorageUsageObservation {
                unreachable!()
            }
        }
        let (entered, received) = mpsc::sync_channel(1);
        let worker = StorageMonitor::spawn(Panics(entered)).unwrap();
        let client = worker.client();
        received.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(worker.shutdown(), Err(StorageMonitorError::Panicked));
        assert!(matches!(client.latest(), Err(StorageMonitorError::Stopped)));
        assert!(matches!(
            client.request_capacity(),
            Err(StorageMonitorError::Stopped)
        ));
    }

    #[test]
    fn periodic_logical_usage_is_reported_but_fresh_capacity_never_queries_it() {
        use fleet_application::storage_observation::LogicalJournalObservation;
        use fleet_domain::delivery::JournalUsage;
        struct LogicalSource {
            inner: Source,
            logical_calls: Arc<AtomicUsize>,
        }
        impl StorageCapacityPort for LogicalSource {
            fn observe_capacity(&self) -> StorageCapacityObservation {
                self.inner.observe_capacity()
            }
        }
        impl StorageUsagePort for LogicalSource {
            fn observe_usage(&self) -> StorageUsageObservation {
                self.inner.observe_usage()
            }
            fn observe_journal_usage(&self) -> Option<LogicalJournalObservation> {
                self.logical_calls.fetch_add(1, Ordering::SeqCst);
                Some(LogicalJournalObservation {
                    observed_at: SystemTime::now(),
                    usage: Ok(JournalUsage {
                        reports: 1,
                        bytes: 80,
                    }),
                    limit: JournalUsage {
                        reports: 4_096,
                        bytes: 67_108_864,
                    },
                    final_reserve: JournalUsage {
                        reports: 4,
                        bytes: 4_194_304,
                    },
                })
            }
        }
        let logical_calls = Arc::new(AtomicUsize::new(0));
        let source = LogicalSource {
            inner: Source::fast(),
            logical_calls: Arc::clone(&logical_calls),
        };
        let metadata_calls = Arc::clone(&source.inner.usage_calls);
        let worker = StorageMonitor::spawn(source).unwrap();
        let client = worker.client();
        let snapshot = snapshot_after(&client, 0);
        assert_eq!(
            snapshot.logical_journal.as_ref().unwrap().usage,
            Ok(JournalUsage {
                reports: 1,
                bytes: 80
            })
        );
        client
            .request_capacity()
            .unwrap()
            .wait(Duration::from_secs(1))
            .unwrap();
        assert_eq!(logical_calls.load(Ordering::SeqCst), 1);
        assert_eq!(metadata_calls.load(Ordering::SeqCst), 1);
        worker.shutdown().unwrap();
    }
}
