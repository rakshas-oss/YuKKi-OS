//! Microbenchmark for the optional classical Lorenz lane tie-breaker.
//! This isolates tie selection overhead; it is not an end-to-end crawler benchmark.

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use yukkios::chaos_scheduler::next_tie_index;

const FOUR_LANES: [usize; 4] = [0, 1, 2, 3];

fn bench_chaos_tie_selection(c: &mut Criterion) {
    c.bench_function("equal_lane_selection_without_chaos_4", |b| {
        b.iter(|| black_box(FOUR_LANES[0]))
    });
    c.bench_function("equal_lane_selection_with_chaos_4", |b| {
        b.iter(|| {
            let index = next_tie_index(black_box(FOUR_LANES.len()));
            black_box(FOUR_LANES[index])
        })
    });
}

criterion_group!(chaos_scheduler_benches, bench_chaos_tie_selection);
criterion_main!(chaos_scheduler_benches);
