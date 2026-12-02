//! Fixed-size, allocation-free diagnostic history for browser runtime failures.
//!
//! Producers publish compact numeric records only. Executable closures, pointers,
//! strings, URLs, page contents and captured state are deliberately excluded.
//! Each slot is one AtomicU64, so concurrent producers and readers never race on
//! non-atomic payload memory. A sequence tag detects overwritten/torn snapshots.

use std::sync::atomic::{AtomicU64, Ordering};

pub const HISTORY_CAPACITY: usize = 256;
const KIND_BITS: u64 = 8;
const CODE_BITS: u64 = 16;
const VALUE_MASK: u64 = (1 << CODE_BITS) - 1;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    Panic = 1,
    WasmTrap = 2,
    CallbackRejected = 3,
    MessageRejected = 4,
    Timeout = 5,
    QueueOverflow = 6,
    BoundsViolation = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureRecord {
    pub sequence: u64,
    pub kind: FailureKind,
    pub code: u16,
}

pub struct FailureHistory {
    next: AtomicU64,
    dropped: AtomicU64,
    slots: [AtomicU64; HISTORY_CAPACITY],
}

impl Default for FailureHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl FailureHistory {
    pub const fn new() -> Self {
        Self {
            next: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            slots: [const { AtomicU64::new(0) }; HISTORY_CAPACITY],
        }
    }

    /// Publish a compact record without allocation, locks, or waiting.
    /// Slots contain only scalar metadata; callers must not pass secrets or pointers.
    pub fn record(&self, kind: FailureKind, code: u16) -> u64 {
        let sequence = self.next.fetch_add(1, Ordering::Relaxed);
        let packed = ((sequence + 1) << (KIND_BITS + CODE_BITS))
            | ((kind as u64) << CODE_BITS)
            | (u64::from(code) & VALUE_MASK);
        self.slots[sequence as usize % HISTORY_CAPACITY]
            .store(packed, Ordering::Release);
        sequence
    }

    /// Snapshot the newest records in sequence order. Concurrent overwrite may
    /// omit an entry, but cannot expose partially written data or block a producer.
    pub fn snapshot(&self) -> Vec<FailureRecord> {
        let end = self.next.load(Ordering::Acquire);
        let start = end.saturating_sub(HISTORY_CAPACITY as u64);
        let mut records = Vec::with_capacity((end - start) as usize);
        for sequence in start..end {
            let packed = self.slots[sequence as usize % HISTORY_CAPACITY]
                .load(Ordering::Acquire);
            if packed >> (KIND_BITS + CODE_BITS) != sequence + 1 {
                continue;
            }
            let kind = match ((packed >> CODE_BITS) & 0xff) as u8 {
                1 => FailureKind::Panic,
                2 => FailureKind::WasmTrap,
                3 => FailureKind::CallbackRejected,
                4 => FailureKind::MessageRejected,
                5 => FailureKind::Timeout,
                6 => FailureKind::QueueOverflow,
                7 => FailureKind::BoundsViolation,
                _ => continue,
            };
            records.push(FailureRecord {
                sequence,
                kind,
                code: (packed & VALUE_MASK) as u16,
            });
        }
        records
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn capacity(&self) -> usize {
        HISTORY_CAPACITY
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_only_the_newest_bounded_records() {
        let history = FailureHistory::new();
        for code in 0..(HISTORY_CAPACITY as u16 + 10) {
            history.record(FailureKind::WasmTrap, code);
        }
        let records = history.snapshot();
        assert_eq!(records.len(), HISTORY_CAPACITY);
        assert_eq!(records.first().unwrap().sequence, 10);
        assert_eq!(records.last().unwrap().sequence, 265);
    }

    #[test]
    fn records_are_compact_and_do_not_retain_payloads() {
        let history = FailureHistory::new();
        history.record(FailureKind::MessageRejected, 0x1234);
        assert_eq!(
            history.snapshot(),
            vec![FailureRecord {
                sequence: 0,
                kind: FailureKind::MessageRejected,
                code: 0x1234
            }]
        );
    }

    #[test]
    fn concurrent_producers_do_not_corrupt_slots() {
        let history = std::sync::Arc::new(FailureHistory::new());
        let threads: Vec<_> = (0..8)
            .map(|worker| {
                let history = history.clone();
                std::thread::spawn(move || {
                    for i in 0..1000 {
                        history.record(FailureKind::CallbackRejected, (worker * 1000 + i) as u16);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(history.snapshot().len(), HISTORY_CAPACITY);
    }
}
