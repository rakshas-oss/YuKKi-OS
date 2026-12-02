//! CI acceptance benchmark for sharded crawler failure history.
//!
//! Compares the production sharded implementation with a shared bounded-ring
//! reference using the same record fields and publication protocol.

#[path = "../browser-runtime/src/failure_history.rs"]
mod failure_history;

use failure_history::{FailureHistory, FailureKind};
use std::{
    hint::black_box,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const NORMAL_CAPACITY: usize = 256;
const EVENTS_PER_WORKER: usize = 30_000;
const SAMPLES: usize = 5;
const MAX_REGRESSION_PERCENT: f64 = 15.0;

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

    fn publish(&self, generation: u64, sequence: u64, run_id: u64, metadata: u64) -> bool {
        // Match the production slot's single-CAS publication and reject stale
        // writers so the comparison measures sharding, not weaker safety.
        let tag = generation.wrapping_add(1);
        let committed = tag.wrapping_shl(1);
        let writing = committed | 1;
        let observed = self.generation.load(Ordering::Acquire);
        if observed & 1 != 0 || observed >> 1 >= tag {
            return false;
        }
        if self.generation.compare_exchange(
            observed, writing, Ordering::AcqRel, Ordering::Acquire
        ).is_err() {
            return false;
        }
        self.sequence.store(sequence, Ordering::Relaxed);
        self.run_id.store(run_id, Ordering::Relaxed);
        self.metadata.store(metadata, Ordering::Relaxed);
        self.generation.store(committed, Ordering::Release);
        true
    }
}

struct SharedRing {
    sequence: AtomicU64,
    next_normal_generation: AtomicU64,
    next_critical_generation: AtomicU64,
    normal: [Slot; NORMAL_CAPACITY],
    critical: [Slot; 32],
}

impl SharedRing {
    fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            next_normal_generation: AtomicU64::new(0),
            next_critical_generation: AtomicU64::new(0),
            normal: std::array::from_fn(|_| Slot::new()),
            critical: std::array::from_fn(|_| Slot::new()),
        }
    }

    fn record(&self, run_id: u64, kind: FailureKind, code: u16, critical: bool) {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let (counter, slots): (&AtomicU64, &[Slot]) = if critical {
            (&self.next_critical_generation, &self.critical)
        } else {
            (&self.next_normal_generation, &self.normal)
        };
        let generation = counter.fetch_add(1, Ordering::Relaxed);
        let slot = &slots[generation as usize % slots.len()];
        let metadata = ((kind as u64) << 16) | u64::from(code);
        let _ = slot.publish(generation, sequence, run_id, metadata);
    }
}

fn run_sharded(workers: usize) -> Duration {
    let history = Arc::new(FailureHistory::new());
    let start = Instant::now();
    thread::scope(|scope| {
        for worker in 0..workers {
            let history = Arc::clone(&history);
            scope.spawn(move || {
                for index in 0..EVENTS_PER_WORKER {
                    let critical = index % 16 == 0;
                    history.record_for_run(
                        worker as u64 + 1,
                        if critical { FailureKind::WasmTrap } else { FailureKind::MessageRejected },
                        index as u16,
                        critical,
                    );
                }
            });
        }
    });
    let elapsed = start.elapsed();
    // Consumer-side aggregation is intentionally outside producer timing.
    black_box(history.snapshot_latest(64));
    elapsed
}

fn run_shared(workers: usize) -> Duration {
    let history = Arc::new(SharedRing::new());
    let start = Instant::now();
    thread::scope(|scope| {
        for worker in 0..workers {
            let history = Arc::clone(&history);
            scope.spawn(move || {
                for index in 0..EVENTS_PER_WORKER {
                    let critical = index % 16 == 0;
                    history.record(
                        worker as u64 + 1,
                        if critical { FailureKind::WasmTrap } else { FailureKind::MessageRejected },
                        index as u16,
                        critical,
                    );
                }
            });
        }
    });
    let elapsed = start.elapsed();
    black_box(history.sequence.load(Ordering::Relaxed));
    elapsed
}

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort_unstable();
    values[values.len() / 2]
}

fn main() {
    let mut failed = false;
    let mut previous_delta: Option<f64> = None;
    println!("workers,shared_events_per_sec,sharded_events_per_sec,sharded_delta_percent");
    for workers in [1usize, 2, 4, 8] {
        // Warm both paths before collecting measured samples.
        black_box(run_shared(workers));
        black_box(run_sharded(workers));

        let mut shared = Vec::with_capacity(SAMPLES);
        let mut sharded = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            shared.push(run_shared(workers));
            sharded.push(run_sharded(workers));
        }
        let shared_time = median(shared);
        let sharded_time = median(sharded);
        let events = (workers * EVENTS_PER_WORKER) as f64;
        let shared_rate = events / shared_time.as_secs_f64();
        let sharded_rate = events / sharded_time.as_secs_f64();
        let delta = (sharded_rate / shared_rate - 1.0) * 100.0;
        println!("{workers},{shared_rate:.0},{sharded_rate:.0},{delta:.2}");

        if delta < -MAX_REGRESSION_PERCENT {
            eprintln!(
                "CRITICAL BENCHMARK FAILURE: {workers} worker(s): sharded throughput regressed by {:.2}% (limit: {:.2}%).",
                -delta,
                MAX_REGRESSION_PERCENT
            );
            failed = true;
        }

        // Compare adjacent points on the concurrency curve. A sharp loss in
        // relative advantage indicates contention or lane saturation that a
        // single aggregate throughput number would hide.
        if let Some(previous) = previous_delta {
            let curve_drop = previous - delta;
            if curve_drop > 20.0 {
                eprintln!(
                    "CRITICAL CURVE FAILURE: moving to {workers} workers degraded the sharded-vs-shared margin by {curve_drop:.2} percentage points (limit: 20.00)."
                );
                failed = true;
            }
        }
        previous_delta = Some(delta);
    }

    if failed {
        std::process::exit(1);
    }
    println!("PASS: no workload regressed by more than {MAX_REGRESSION_PERCENT:.0}%.");
}
