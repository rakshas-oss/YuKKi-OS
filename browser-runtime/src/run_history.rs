//! Fixed-size, non-blocking diagnostics for the native crawler browser.
//!
//! Producers never allocate, format strings, or wait for the browser event loop.
//! Executable callbacks and closure captures are deliberately not retained;
//! only compact fault metadata crosses this boundary.

use std::{
    cell::UnsafeCell,
    mem::MaybeUninit,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Instant,
};

use serde::Serialize;

pub const CRITICAL_CAPACITY: usize = 32;
pub const NORMAL_CAPACITY: usize = 256;
pub const MAX_DRAIN_BATCH: usize = 64;
const MAX_QUEUE_RETRIES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    RunStarted,
    RunCompleted,
    RunFailed,
    PageFailed,
    WasmTrap,
    NativePanic,
    InputRejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RunDiagnostic {
    pub run_id: u64,
    pub sequence: u64,
    pub elapsed_micros: u64,
    pub kind: DiagnosticKind,
    pub code: u16,
}

struct Slot {
    sequence: AtomicUsize,
    value: UnsafeCell<MaybeUninit<RunDiagnostic>>,
}

impl Slot {
    fn new(sequence: usize) -> Self {
        Self {
            sequence: AtomicUsize::new(sequence),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }
}

/// Bounded MPMC ring using per-slot sequence numbers (Vyukov queue pattern).
/// Each operation makes at most MAX_QUEUE_RETRIES CAS attempts; producers fail
/// closed under contention rather than spinning indefinitely. The only stored
/// type is Copy, so there is no heap-backed destructor state.
struct BoundedQueue<const N: usize> {
    enqueue: AtomicUsize,
    dequeue: AtomicUsize,
    slots: [Slot; N],
}

// SAFETY: moving the queue does not move its slots after publication; all
// slot accesses are coordinated by the per-slot sequence atomics below.
unsafe impl<const N: usize> Send for BoundedQueue<N> {}
// SAFETY: producers/consumers must reserve unique positions with the atomic
// enqueue/dequeue counters before accessing UnsafeCell; release/acquire on each
// slot sequence publishes writes and prevents overlapping reads/writes.
unsafe impl<const N: usize> Sync for BoundedQueue<N> {}

impl<const N: usize> BoundedQueue<N> {
    fn new() -> Self {
        assert!(N > 0, "bounded queue capacity must be non-zero");
        Self {
            enqueue: AtomicUsize::new(0),
            dequeue: AtomicUsize::new(0),
            slots: std::array::from_fn(Slot::new),
        }
    }

    fn try_push(&self, value: RunDiagnostic) -> Result<(), RunDiagnostic> {
        for _ in 0..MAX_QUEUE_RETRIES {
            let position = self.enqueue.load(Ordering::Relaxed);
            let slot = &self.slots[position % N];
            let sequence = slot.sequence.load(Ordering::Acquire);
            let difference = sequence.wrapping_sub(position) as isize;

            if difference == 0
                && self
                    .enqueue
                    .compare_exchange_weak(
                        position,
                        position.wrapping_add(1),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                // SAFETY: this producer exclusively reserved this slot.
                unsafe {
                    (*slot.value.get()).write(value);
                }
                slot.sequence
                    .store(position.wrapping_add(1), Ordering::Release);
                return Ok(());
            }
            if difference < 0 {
                return Err(value);
            }
            std::hint::spin_loop();
        }
        // The producer path is bounded even under contention. The caller
        // records this failed reservation in the selected lane's drop counter.
        Err(value)
    }

    fn try_pop(&self) -> Option<RunDiagnostic> {
        for _ in 0..MAX_QUEUE_RETRIES {
            let position = self.dequeue.load(Ordering::Relaxed);
            let slot = &self.slots[position % N];
            let sequence = slot.sequence.load(Ordering::Acquire);
            let difference = sequence.wrapping_sub(position.wrapping_add(1)) as isize;

            if difference == 0
                && self
                    .dequeue
                    .compare_exchange_weak(
                        position,
                        position.wrapping_add(1),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                // SAFETY: this consumer exclusively owns the initialized slot.
                let value = unsafe { (*slot.value.get()).assume_init_read() };
                slot.sequence
                    .store(position.wrapping_add(N), Ordering::Release);
                return Some(value);
            }
            if difference < 0 {
                return None;
            }
            std::hint::spin_loop();
        }
        None
    }
}

/// Two independent bounded queues reserve capacity for critical faults, so a
/// flood of ordinary events cannot evict panic or WASM-trap records.
pub struct RunHistory {
    critical: BoundedQueue<CRITICAL_CAPACITY>,
    normal: BoundedQueue<NORMAL_CAPACITY>,
    sequence: AtomicU64,
    dropped_critical: AtomicU64,
    dropped_normal: AtomicU64,
    started: Instant,
}

impl Default for RunHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl RunHistory {
    pub fn new() -> Self {
        Self {
            critical: BoundedQueue::new(),
            normal: BoundedQueue::new(),
            sequence: AtomicU64::new(1),
            dropped_critical: AtomicU64::new(0),
            dropped_normal: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    /// Records fixed-size metadata. Returns false when the selected lane is full.
    /// This path performs no formatting, allocation, or blocking synchronization.
    pub fn record(
        &self,
        run_id: u64,
        kind: DiagnosticKind,
        code: u16,
        critical: bool,
    ) -> bool {
        let entry = RunDiagnostic {
            run_id,
            sequence: self.sequence.fetch_add(1, Ordering::Relaxed),
            elapsed_micros: self.started.elapsed().as_micros().min(u64::MAX as u128) as u64,
            kind,
            code,
        };
        let (queue, dropped) = if critical {
            (&self.critical, &self.dropped_critical)
        } else {
            (&self.normal, &self.dropped_normal)
        };
        if queue.try_push(entry).is_err() {
            dropped.fetch_add(1, Ordering::Relaxed);
            false
        } else {
            true
        }
    }

    /// Drains records on the UI/consumer side. Critical entries are checked
    /// first, and the returned batch is sequence-sorted for display.
    pub fn drain(&self, limit: usize) -> Vec<RunDiagnostic> {
        let limit = limit.min(MAX_DRAIN_BATCH);
        let mut entries = Vec::with_capacity(limit);
        while entries.len() < limit {
            let next = self.critical.try_pop().or_else(|| self.normal.try_pop());
            match next {
                Some(entry) => entries.push(entry),
                None => break,
            }
        }
        entries.sort_unstable_by_key(|entry| entry.sequence);
        entries
    }

    pub fn dropped_counts(&self) -> (u64, u64) {
        (
            self.dropped_critical.load(Ordering::Relaxed),
            self.dropped_normal.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, sync::Arc, thread};

    #[test]
    fn normal_flood_cannot_consume_reserved_critical_capacity() {
        let history = RunHistory::new();
        for index in 0..(NORMAL_CAPACITY as u64 + 20) {
            history.record(index, DiagnosticKind::PageFailed, 0, false);
        }
        assert!(history.record(900, DiagnosticKind::WasmTrap, 7, true));

        let entries = history.drain(MAX_DRAIN_BATCH);
        assert!(entries.iter().any(|entry| entry.kind == DiagnosticKind::WasmTrap));
        assert_eq!(history.dropped_counts().1, 20);
    }

    #[test]
    fn drain_is_bounded_and_sequence_ordered() {
        let history = RunHistory::new();
        for index in 0..100 {
            history.record(index, DiagnosticKind::RunStarted, 0, false);
        }
        let entries = history.drain(usize::MAX);
        assert_eq!(entries.len(), MAX_DRAIN_BATCH);
        assert!(entries.windows(2).all(|pair| pair[0].sequence < pair[1].sequence));
    }

    #[test]
    fn mpmc_queue_roundtrips_under_concurrent_producers_and_consumers() {
        const PRODUCERS: usize = 4;
        const CONSUMERS: usize = 3;
        const ITEMS_PER_PRODUCER: usize = 400;
        const TOTAL: usize = PRODUCERS * ITEMS_PER_PRODUCER;

        let queue = Arc::new(BoundedQueue::<64>::new());
        let barrier = Arc::new(std::sync::Barrier::new(PRODUCERS + CONSUMERS));
        let consumed = Arc::new(AtomicUsize::new(0));
        let duplicates = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let mut workers = Vec::new();

        for producer in 0..PRODUCERS {
            let queue = Arc::clone(&queue);
            let barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                barrier.wait();
                for index in 0..ITEMS_PER_PRODUCER {
                    let entry = RunDiagnostic {
                        run_id: producer as u64,
                        sequence: (producer * ITEMS_PER_PRODUCER + index) as u64,
                        elapsed_micros: 0,
                        kind: DiagnosticKind::RunStarted,
                        code: 0,
                    };
                    loop {
                        if queue.try_push(entry).is_ok() {
                            break;
                        }
                        thread::yield_now();
                    }
                }
            }));
        }

        for _ in 0..CONSUMERS {
            let queue = Arc::clone(&queue);
            let barrier = Arc::clone(&barrier);
            let consumed = Arc::clone(&consumed);
            let duplicates = Arc::clone(&duplicates);
            let seen = Arc::clone(&seen);
            workers.push(thread::spawn(move || {
                barrier.wait();
                while consumed.load(Ordering::Acquire) < TOTAL {
                    if let Some(entry) = queue.try_pop() {
                        let inserted = seen
                            .lock()
                            .expect("test sequence set lock must not be poisoned")
                            .insert(entry.sequence);
                        if !inserted {
                            duplicates.fetch_add(1, Ordering::Relaxed);
                        }
                        consumed.fetch_add(1, Ordering::Release);
                    } else {
                        thread::yield_now();
                    }
                }
            }));
        }

        for worker in workers {
            worker.join().expect("MPMC test worker must finish");
        }
        assert_eq!(consumed.load(Ordering::Acquire), TOTAL);
        assert_eq!(duplicates.load(Ordering::Relaxed), 0);
        assert_eq!(seen.lock().expect("test sequence set lock must not be poisoned").len(), TOTAL);
    }

    #[test]
    fn concurrent_producers_do_not_publish_duplicate_sequences() {
        let history = Arc::new(RunHistory::new());
        let workers: Vec<_> = (0..4)
            .map(|worker| {
                let history = Arc::clone(&history);
                thread::spawn(move || {
                    for index in 0..40 {
                        history.record(worker * 100 + index, DiagnosticKind::RunStarted, 0, false);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("producer thread must finish");
        }
        let mut sequences = HashSet::new();
        for entry in history.drain(MAX_DRAIN_BATCH) {
            assert!(sequences.insert(entry.sequence));
        }
        assert!(!sequences.is_empty());
    }
}
