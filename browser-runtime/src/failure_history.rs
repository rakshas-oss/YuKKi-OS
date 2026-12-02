//! Sharded, fixed-capacity crawler diagnostics.
//!
//! Producers are mapped to one of 16 independent lanes. Each lane has
//! separate critical and ordinary slots, reducing contention between workers.
//! Publication makes one CAS attempt and drops on contention; it never spins.
//! Only numeric metadata is retained. Collection and sorting happen on the
//! consumer side, outside producer paths.

use std::{
    cell::Cell,
    hash::{Hash, Hasher},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::Serialize;

pub const CRITICAL_CAPACITY: usize = 32;
pub const NORMAL_CAPACITY: usize = 256;
pub const MAX_HISTORY_BATCH: usize = 64;
const PRODUCER_LANES: usize = 16;
const CRITICAL_PER_LANE: usize = CRITICAL_CAPACITY / PRODUCER_LANES;
const NORMAL_PER_LANE: usize = NORMAL_CAPACITY / PRODUCER_LANES;

thread_local! {
    // Hash the OS thread identifier once, not on every event publication.
    static PRODUCER_LANE: Cell<usize> = {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::thread::current().id().hash(&mut hasher);
        Cell::new(hasher.finish() as usize % PRODUCER_LANES)
    };
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    RunStarted = 1,
    RunCompleted = 2,
    RunFailed = 3,
    PageFailed = 4,
    Panic = 5,
    WasmTrap = 6,
    CallbackRejected = 7,
    MessageRejected = 8,
    Timeout = 9,
    QueueOverflow = 10,
    BoundsViolation = 11,
}

impl FailureKind {
    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::RunStarted,
            2 => Self::RunCompleted,
            3 => Self::RunFailed,
            4 => Self::PageFailed,
            5 => Self::Panic,
            6 => Self::WasmTrap,
            7 => Self::CallbackRejected,
            8 => Self::MessageRejected,
            9 => Self::Timeout,
            10 => Self::QueueOverflow,
            11 => Self::BoundsViolation,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FailureRecord {
    pub sequence: u64,
    pub run_id: u64,
    pub kind: FailureKind,
    pub code: u16,
    pub critical: bool,
}

struct Slot {
    generation: AtomicU64,
    sequence: AtomicU64,
    run_id: AtomicU64,
    metadata: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            sequence: AtomicU64::new(0),
            run_id: AtomicU64::new(0),
            metadata: AtomicU64::new(0),
        }
    }

    fn publish(
        &self,
        generation: u64,
        sequence: u64,
        run_id: u64,
        kind: FailureKind,
        code: u16,
    ) -> bool {
        let tag = generation.wrapping_add(1);
        let committed = tag.wrapping_shl(1);
        let writing = committed | 1;
        let observed = self.generation.load(Ordering::Acquire);
        if observed & 1 != 0 || observed >> 1 >= tag {
            return false;
        }
        if self
            .generation
            .compare_exchange(observed, writing, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }

        self.sequence.store(sequence, Ordering::Relaxed);
        self.run_id.store(run_id, Ordering::Relaxed);
        self.metadata
            .store(((kind as u64) << 16) | u64::from(code), Ordering::Relaxed);
        self.generation.store(committed, Ordering::Release);
        true
    }

    fn snapshot(&self, critical: bool) -> Option<FailureRecord> {
        let before = self.generation.load(Ordering::Acquire);
        if before == 0 || before & 1 != 0 {
            return None;
        }
        let sequence = self.sequence.load(Ordering::Relaxed);
        let run_id = self.run_id.load(Ordering::Relaxed);
        let metadata = self.metadata.load(Ordering::Relaxed);
        if self.generation.load(Ordering::Acquire) != before {
            return None;
        }
        Some(FailureRecord {
            sequence,
            run_id,
            kind: FailureKind::from_u8((metadata >> 16) as u8)?,
            code: (metadata & 0xffff) as u16,
            critical,
        })
    }
}

struct ProducerLane {
    next_sequence: AtomicU64,
    next_critical_generation: AtomicU64,
    next_normal_generation: AtomicU64,
    dropped_critical: AtomicU64,
    dropped_normal: AtomicU64,
    critical: [Slot; CRITICAL_PER_LANE],
    normal: [Slot; NORMAL_PER_LANE],
}

impl ProducerLane {
    const fn new() -> Self {
        Self {
            next_sequence: AtomicU64::new(0),
            next_critical_generation: AtomicU64::new(0),
            next_normal_generation: AtomicU64::new(0),
            dropped_critical: AtomicU64::new(0),
            dropped_normal: AtomicU64::new(0),
            critical: [const { Slot::new() }; CRITICAL_PER_LANE],
            normal: [const { Slot::new() }; NORMAL_PER_LANE],
        }
    }

    fn record(
        &self,
        lane_id: usize,
        run_id: u64,
        kind: FailureKind,
        code: u16,
        critical: bool,
    ) -> u64 {
        let local_sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed);
        let sequence = local_sequence.wrapping_shl(4).wrapping_add(lane_id as u64);

        let (counter, slots, dropped): (&AtomicU64, &[Slot], &AtomicU64) = if critical {
            (
                &self.next_critical_generation,
                &self.critical,
                &self.dropped_critical,
            )
        } else {
            (
                &self.next_normal_generation,
                &self.normal,
                &self.dropped_normal,
            )
        };
        let generation = counter.fetch_add(1, Ordering::Relaxed);
        let slot = &slots[generation as usize % slots.len()];
        if !slot.publish(generation, sequence, run_id, kind, code) {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        sequence
    }
}

pub struct FailureHistory {
    lanes: [ProducerLane; PRODUCER_LANES],
}

impl Default for FailureHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl FailureHistory {
    pub const fn new() -> Self {
        Self {
            lanes: [const { ProducerLane::new() }; PRODUCER_LANES],
        }
    }

    fn producer_lane(&self) -> usize {
        PRODUCER_LANE.with(Cell::get)
    }

    pub fn record(&self, kind: FailureKind, code: u16) -> u64 {
        self.record_for_run(0, kind, code, false)
    }

    pub fn record_for_run(&self, run_id: u64, kind: FailureKind, code: u16, critical: bool) -> u64 {
        let lane_id = self.producer_lane();
        self.lanes[lane_id].record(lane_id, run_id, kind, code, critical)
    }

    pub fn snapshot(&self) -> Vec<FailureRecord> {
        let mut records = Vec::with_capacity(self.capacity());
        for lane in &self.lanes {
            records.extend(lane.critical.iter().filter_map(|slot| slot.snapshot(true)));
            records.extend(lane.normal.iter().filter_map(|slot| slot.snapshot(false)));
        }
        records.sort_unstable_by_key(|record| record.sequence);
        records
    }

    pub fn snapshot_latest(&self, limit: usize) -> Vec<FailureRecord> {
        let mut critical = Vec::with_capacity(CRITICAL_CAPACITY);
        let mut ordinary = Vec::with_capacity(NORMAL_CAPACITY);
        for lane in &self.lanes {
            critical.extend(lane.critical.iter().filter_map(|slot| slot.snapshot(true)));
            ordinary.extend(lane.normal.iter().filter_map(|slot| slot.snapshot(false)));
        }
        critical.sort_unstable_by_key(|record| record.sequence);
        ordinary.sort_unstable_by_key(|record| record.sequence);

        if critical.len() > limit {
            let discard = critical.len() - limit;
            critical.drain(..discard);
        }
        let ordinary_limit = limit.saturating_sub(critical.len());
        if ordinary.len() > ordinary_limit {
            let discard = ordinary.len() - ordinary_limit;
            ordinary.drain(..discard);
        }
        critical.extend(ordinary);
        critical.sort_unstable_by_key(|record| record.sequence);
        critical
    }

    pub fn dropped_counts(&self) -> (u64, u64) {
        self.lanes.iter().fold((0, 0), |(critical, normal), lane| {
            (
                critical + lane.dropped_critical.load(Ordering::Relaxed),
                normal + lane.dropped_normal.load(Ordering::Relaxed),
            )
        })
    }

    pub const fn capacity(&self) -> usize {
        CRITICAL_CAPACITY + NORMAL_CAPACITY
    }
}

#[cfg(test)]
#[allow(unused_imports)]
mod tests {
    use super::*;
    use std::{
        collections::HashSet,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread,
    };

    #[test]
    fn ordinary_history_cannot_consume_reserved_critical_slots() {
        let history = FailureHistory::new();
        for code in 0..600 {
            history.record(FailureKind::MessageRejected, code);
        }
        let critical_sequence = history.record_for_run(77, FailureKind::WasmTrap, 9, true);
        let records = history.snapshot();
        assert!(records.len() <= history.capacity());
        assert!(records.iter().any(|record| {
            record.sequence == critical_sequence
                && record.run_id == 77
                && record.kind == FailureKind::WasmTrap
                && record.critical
        }));
        assert!(records.iter().filter(|record| !record.critical).count() <= NORMAL_CAPACITY);
        assert!(records.iter().filter(|record| record.critical).count() <= CRITICAL_CAPACITY);
    }

    #[test]
    fn latest_batch_prioritizes_reserved_critical_faults() {
        let history = FailureHistory::new();
        history.record_for_run(5, FailureKind::WasmTrap, 9, true);
        for run in 0..200 {
            history.record_for_run(run, FailureKind::PageFailed, 0, false);
        }
        let batch = history.snapshot_latest(MAX_HISTORY_BATCH);
        assert!(batch.len() <= MAX_HISTORY_BATCH);
        assert!(batch.iter().any(|record| {
            record.run_id == 5 && record.kind == FailureKind::WasmTrap && record.critical
        }));
    }

    #[test]
    fn duplicate_generation_cannot_rewrite_a_published_slot() {
        let slot = Slot::new();
        assert!(slot.publish(7, 70, 7, FailureKind::WasmTrap, 1));
        assert!(!slot.publish(7, 71, 8, FailureKind::Panic, 2));
        assert_eq!(slot.snapshot(true).unwrap().sequence, 70);
    }

    #[test]
    fn delayed_writer_cannot_overwrite_newer_generation() {
        let slot = Slot::new();
        assert!(slot.publish(256, 900, 88, FailureKind::WasmTrap, 7));
        assert!(!slot.publish(0, 1, 11, FailureKind::Panic, 2));
        assert_eq!(slot.snapshot(true).unwrap().sequence, 900);
    }

    #[test]
    fn concurrent_producers_publish_consistent_bounded_records() {
        let history = Arc::new(FailureHistory::new());
        let workers: Vec<_> = (0..8)
            .map(|worker| {
                let history = Arc::clone(&history);
                thread::spawn(move || {
                    for index in 0..1000 {
                        history.record_for_run(
                            worker + 1,
                            FailureKind::CallbackRejected,
                            index as u16,
                            false,
                        );
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let records = history.snapshot();
        let mut sequences = HashSet::new();
        assert!(records.len() <= NORMAL_CAPACITY);
        assert!(records.iter().all(|record| {
            record.run_id > 0 && record.kind == FailureKind::CallbackRejected && !record.critical
        }));
        for record in records {
            assert!(sequences.insert(record.sequence));
        }
    }

    #[test]
    fn high_contention_producers_and_snapshots_remain_bounded_and_consistent() {
        const PRODUCERS: usize = 64;
        const EVENTS_PER_PRODUCER: usize = 20_000;

        let history = Arc::new(FailureHistory::new());
        let finished = Arc::new(AtomicBool::new(false));

        let reader_history = Arc::clone(&history);
        let reader_finished = Arc::clone(&finished);
        let reader = thread::spawn(move || {
            while !reader_finished.load(Ordering::Acquire) {
                let records = reader_history.snapshot_latest(MAX_HISTORY_BATCH);
                assert!(records.len() <= MAX_HISTORY_BATCH);

                let mut sequences = HashSet::new();
                for record in records {
                    assert!(sequences.insert(record.sequence));
                    assert!((1..=PRODUCERS as u64).contains(&record.run_id));
                    assert_eq!(record.code, (record.run_id - 1) as u16);

                    let expected_kind = if record.run_id % 2 == 0 {
                        FailureKind::CallbackRejected
                    } else {
                        FailureKind::MessageRejected
                    };
                    assert_eq!(record.kind, expected_kind);
                }
                thread::yield_now();
            }
        });

        let producers: Vec<_> = (0..PRODUCERS)
            .map(|worker| {
                let history = Arc::clone(&history);
                thread::spawn(move || {
                    let run_id = worker as u64 + 1;
                    let kind = if run_id % 2 == 0 {
                        FailureKind::CallbackRejected
                    } else {
                        FailureKind::MessageRejected
                    };
                    let critical = worker % 8 == 0;
                    for _ in 0..EVENTS_PER_PRODUCER {
                        history.record_for_run(run_id, kind, worker as u16, critical);
                    }
                })
            })
            .collect();

        for producer in producers {
            producer.join().unwrap();
        }
        finished.store(true, Ordering::Release);
        reader.join().unwrap();

        let records = history.snapshot();
        assert!(!records.is_empty());
        assert!(records.len() <= history.capacity());
        for record in records {
            assert!((1..=PRODUCERS as u64).contains(&record.run_id));
            assert_eq!(record.code, (record.run_id - 1) as u16);
            assert_eq!(
                record.kind,
                if record.run_id % 2 == 0 {
                    FailureKind::CallbackRejected
                } else {
                    FailureKind::MessageRejected
                }
            );
        }
    }

    #[test]
    fn stale_publication_is_counted_as_dropped() {
        let lane = ProducerLane::new();

        // Simulate a delayed producer whose target slot has already advanced
        // beyond its generation. The publication must be rejected and counted.
        assert!(lane.normal[0].publish(100, 100, 1, FailureKind::MessageRejected, 0));

        lane.record(0, 2, FailureKind::MessageRejected, 1, false);

        let dropped = lane.dropped_normal.load(Ordering::Relaxed);
        assert_eq!(dropped, 1);
        assert_eq!(lane.normal[0].snapshot(false).unwrap().sequence, 100);
    }
}
