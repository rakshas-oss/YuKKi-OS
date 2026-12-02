//! Fixed-size, non-blocking crawler diagnostics.
//!
//! The bounded rings retain numeric metadata only. They never retain callback
//! closures, pointers, strings, page content, URLs, credentials, or captures.
//! Each slot uses atomic fields plus a generation tag so concurrent snapshots
//! cannot observe a partially published record and delayed writers cannot
//! replace newer generations.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

pub const CRITICAL_CAPACITY: usize = 32;
pub const NORMAL_CAPACITY: usize = 256;
pub const MAX_HISTORY_BATCH: usize = 64;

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

    /// One-CAS, fail-closed publication. A contended or stale producer drops
    /// its record rather than spinning or overwriting a newer generation.
    fn publish(
        &self,
        generation: u64,
        sequence: u64,
        run_id: u64,
        kind: FailureKind,
        code: u16,
    ) -> bool {
        let generation_tag = generation.wrapping_add(1);
        let committed_tag = generation_tag.wrapping_shl(1);
        let writing_tag = committed_tag | 1;
        let observed = self.generation.load(Ordering::Acquire);

        if observed & 1 != 0 || observed >> 1 >= generation_tag {
            return false;
        }
        if self
            .generation
            .compare_exchange(
                observed,
                writing_tag,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }

        self.sequence.store(sequence, Ordering::Relaxed);
        self.run_id.store(run_id, Ordering::Relaxed);
        let metadata = ((kind as u64) << 16) | u64::from(code);
        self.metadata.store(metadata, Ordering::Relaxed);
        self.generation.store(committed_tag, Ordering::Release);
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
        let after = self.generation.load(Ordering::Acquire);
        if before != after {
            return None;
        }

        let kind = FailureKind::from_u8((metadata >> 16) as u8)?;
        Some(FailureRecord {
            sequence,
            run_id,
            kind,
            code: (metadata & 0xffff) as u16,
            critical,
        })
    }
}

pub struct FailureHistory {
    next_sequence: AtomicU64,
    critical_generation: AtomicU64,
    normal_generation: AtomicU64,
    dropped_critical: AtomicU64,
    dropped_normal: AtomicU64,
    critical: [Slot; CRITICAL_CAPACITY],
    normal: [Slot; NORMAL_CAPACITY],
}

impl Default for FailureHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl FailureHistory {
    pub const fn new() -> Self {
        Self {
            next_sequence: AtomicU64::new(0),
            critical_generation: AtomicU64::new(0),
            normal_generation: AtomicU64::new(0),
            dropped_critical: AtomicU64::new(0),
            dropped_normal: AtomicU64::new(0),
            critical: [const { Slot::new() }; CRITICAL_CAPACITY],
            normal: [const { Slot::new() }; NORMAL_CAPACITY],
        }
    }

    /// Records a process-level event in the ordinary lane (run_id = 0).
    pub fn record(&self, kind: FailureKind, code: u16) -> u64 {
        self.record_for_run(0, kind, code, false)
    }

    /// Records a compact run-scoped event. Critical faults have their own
    /// reserved 32-slot lane and cannot be displaced by ordinary event floods.
    /// Publication performs one compare-exchange and never waits for a slot.
    pub fn record_for_run(
        &self,
        run_id: u64,
        kind: FailureKind,
        code: u16,
        critical: bool,
    ) -> u64 {
        let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed);
        let (generation, slots, dropped): (u64, &[Slot], &AtomicU64) = if critical {
            (
                self.critical_generation.fetch_add(1, Ordering::Relaxed),
                &self.critical[..],
                &self.dropped_critical,
            )
        } else {
            (
                self.normal_generation.fetch_add(1, Ordering::Relaxed),
                &self.normal[..],
                &self.dropped_normal,
            )
        };
        let slot = &slots[generation as usize % slots.len()];
        if !slot.publish(generation, sequence, run_id, kind, code) {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        sequence
    }

    /// Copies the newest bounded records on the consumer/UI side.
    pub fn snapshot(&self) -> Vec<FailureRecord> {
        let mut records = Vec::with_capacity(CRITICAL_CAPACITY + NORMAL_CAPACITY);
        records.extend(self.critical.iter().filter_map(|slot| slot.snapshot(true)));
        records.extend(self.normal.iter().filter_map(|slot| slot.snapshot(false)));
        records.sort_unstable_by_key(|record| record.sequence);
        records
    }

    /// Returns the newest bounded records. The UI de-duplicates by sequence;
    /// this avoids advancing a cursor past a producer that reserved its sequence
    /// but has not finished publishing its slot yet.
    pub fn snapshot_latest(&self, limit: usize) -> Vec<FailureRecord> {
        let mut critical = Vec::new();
        let mut ordinary = Vec::new();
        for record in self.snapshot() {
            if record.critical {
                critical.push(record);
            } else {
                ordinary.push(record);
            }
        }

        if critical.len() > limit {
            let discard = critical.len() - limit;
            critical.drain(..discard).for_each(drop);
        }
        let ordinary_limit = limit.saturating_sub(critical.len());
        if ordinary.len() > ordinary_limit {
            let discard = ordinary.len() - ordinary_limit;
            ordinary.drain(..discard).for_each(drop);
        }
        critical.extend(ordinary);
        critical.sort_unstable_by_key(|record| record.sequence);
        critical
    }

    pub fn dropped_counts(&self) -> (u64, u64) {
        (
            self.dropped_critical.load(Ordering::Relaxed),
            self.dropped_normal.load(Ordering::Relaxed),
        )
    }

    pub const fn capacity(&self) -> usize {
        CRITICAL_CAPACITY + NORMAL_CAPACITY
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, sync::Arc, thread};

    #[test]
    fn ordinary_history_cannot_consume_reserved_critical_slots() {
        let history = FailureHistory::new();
        for code in 0..600 {
            history.record(FailureKind::MessageRejected, code);
        }
        let critical_sequence =
            history.record_for_run(77, FailureKind::WasmTrap, 9, true);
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
        assert_eq!(batch.len(), MAX_HISTORY_BATCH);
        assert!(batch.iter().any(|record| {
            record.run_id == 5 && record.kind == FailureKind::WasmTrap && record.critical
        }));
        assert!(batch.windows(2).all(|pair| pair[0].sequence < pair[1].sequence));
    }

    #[test]
    fn duplicate_generation_cannot_rewrite_a_published_slot() {
        let slot = Slot::new();
        assert!(slot.publish(7, 70, 7, FailureKind::WasmTrap, 1));
        assert!(!slot.publish(7, 71, 8, FailureKind::Panic, 2));
        let record = slot.snapshot(true).expect("original slot record remains");
        assert_eq!(record.sequence, 70);
        assert_eq!(record.run_id, 7);
    }

    #[test]
    fn a_delayed_writer_cannot_overwrite_a_newer_slot_generation() {
        let slot = Slot::new();
        assert!(slot.publish(256, 900, 88, FailureKind::WasmTrap, 7));
        assert!(!slot.publish(0, 1, 11, FailureKind::Panic, 2));
        let record = slot.snapshot(true).expect("new generation remains published");
        assert_eq!(record.sequence, 900);
        assert_eq!(record.run_id, 88);
        assert_eq!(record.kind, FailureKind::WasmTrap);
    }

    #[test]
    fn latest_snapshot_keeps_run_ids_and_sequence_order() {
        let history = FailureHistory::new();
        history.record_for_run(10, FailureKind::RunStarted, 0, false);
        history.record_for_run(10, FailureKind::RunCompleted, 0, false);
        let records = history.snapshot_latest(MAX_HISTORY_BATCH);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].run_id, 10);
        assert_eq!(records[0].kind, FailureKind::RunStarted);
        assert_eq!(records[1].kind, FailureKind::RunCompleted);
        assert!(records[0].sequence < records[1].sequence);
    }

    #[test]
    fn concurrent_producers_publish_only_consistent_bounded_records() {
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
            worker.join().expect("producer thread must finish");
        }

        let records = history.snapshot();
        let mut sequences = HashSet::new();
        assert!(records.len() <= NORMAL_CAPACITY);
        assert!(records.iter().all(|record| {
            record.run_id > 0
                && record.kind == FailureKind::CallbackRejected
                && !record.critical
        }));
        for record in records {
            assert!(sequences.insert(record.sequence));
        }
    }
}
