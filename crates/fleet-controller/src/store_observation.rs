//! Numeric store lock observations, emitted only after releasing the guard.

use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

// Rust drops fields in declaration order: release the store BEFORE the timing
// writer runs. Observation must never extend the store's critical section.
pub(crate) struct ObservedGuard<'a, T> {
    guard: MutexGuard<'a, T>,
    _timing: Option<Timing>,
}

struct Timing {
    wait_us: u64,
    acquired: Instant,
}

impl Drop for Timing {
    fn drop(&mut self) {
        let hold_us = self
            .acquired
            .elapsed()
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        tracing::debug!(target: "fleet::load", wait_us = self.wait_us, hold_us,
                        "controller_store_timing");
    }
}

impl<T> Deref for ObservedGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}
impl<T> DerefMut for ObservedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

/// Same poison and guard ownership boundary, with no clock/logging in Product.
/// The guard remains non-Send; instrumentation does not enable await under lock.
pub(crate) fn lock<T>(store: &Mutex<T>) -> Result<ObservedGuard<'_, T>, ()> {
    let waiting =
        tracing::enabled!(target: "fleet::load", tracing::Level::DEBUG).then(Instant::now);
    let guard = store.lock().map_err(|_| ())?;
    let timing = waiting.map(|start| Timing {
        wait_us: start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
        acquired: Instant::now(),
    });
    Ok(ObservedGuard {
        guard,
        _timing: timing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Writer {
        bytes: Arc<Mutex<Vec<u8>>>,
        store: Arc<Mutex<usize>>,
        released: Arc<AtomicBool>,
    }
    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.released
                .store(self.store.try_lock().is_ok(), Ordering::SeqCst);
            self.bytes.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn debug_timing_releases_the_store_before_calling_the_writer() {
        let store = Arc::new(Mutex::new(0));
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let released = Arc::new(AtomicBool::new(false));
        let writer = Writer {
            bytes: bytes.clone(),
            store: store.clone(),
            released: released.clone(),
        };
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let mut guard = lock(&store).unwrap();
            *guard += 1;
            assert!(guard._timing.is_some());
            assert!(store.try_lock().is_err());
            drop(guard);
        });
        assert_eq!(*store.lock().unwrap(), 1);
        assert!(released.load(Ordering::SeqCst));
        let text = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        assert!(text.contains("controller_store_timing"));
        assert!(text.contains("wait_us=") && text.contains("hold_us="));
        assert!(!text.contains("payload") && !text.contains("path") && !text.contains("token"));
    }

    #[test]
    fn product_level_has_no_timing_or_output_and_poison_still_fails() {
        let store = Mutex::new(0);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer(io::sink)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            assert!(lock(&store).unwrap()._timing.is_none());
        });
        let _ = std::panic::catch_unwind(|| {
            let _guard = store.lock().unwrap();
            panic!("fixture");
        });
        assert!(lock(&store).is_err());
    }
}
