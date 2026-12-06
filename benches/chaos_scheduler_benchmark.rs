//! Microbenchmarks for the optional classical Lorenz lane tie-breaker.
//! These isolate scheduler and checkpoint costs; they are not end-to-end crawler claims.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use std::hint::black_box;
use yukkios::chaos_scheduler::{next_tie_index, ChaosSchedulerContext, ChaosSchedulerRestoreError};

fn bench_chaos_tie_selection(c: &mut Criterion) {
    let mut group = c.benchmark_group("chaos_scheduler_tie_selection");

    for candidate_count in [2_usize, 4, 8, 16, 64] {
        group.bench_with_input(
            BenchmarkId::new("round_robin_index_reference", candidate_count),
            &candidate_count,
            |b, &count| {
                let mut cursor = 0_usize;
                b.iter(|| {
                    let index = cursor;
                    cursor = (cursor + 1) % count;
                    black_box(index)
                });
            },
        );
        group.bench_with_input(
            BenchmarkId::new("thread_local_compatibility", candidate_count),
            &candidate_count,
            |b, &count| {
                let _ = next_tie_index(count);
                b.iter(|| black_box(next_tie_index(black_box(count))));
            },
        );
        group.bench_with_input(
            BenchmarkId::new("caller_owned_context", candidate_count),
            &candidate_count,
            |b, &count| {
                let mut context = ChaosSchedulerContext::new(0xC0FFEE);
                b.iter(|| black_box(context.next_tie_index(black_box(count))));
            },
        );
    }
    group.finish();

    c.bench_function("chaos_scheduler_zero_candidate_fast_path", |b| {
        let mut context = ChaosSchedulerContext::new(0xC0FFEE);
        b.iter(|| black_box(context.next_tie_index(0)));
    });
    c.bench_function("chaos_scheduler_single_candidate_fast_path", |b| {
        let mut context = ChaosSchedulerContext::new(0xC0FFEE);
        b.iter(|| black_box(context.next_tie_index(1)));
    });
    c.bench_function("chaos_scheduler_context_create", |b| {
        b.iter(|| black_box(ChaosSchedulerContext::new(0xC0FFEE)));
    });

    let mut context = ChaosSchedulerContext::new(0xC0FFEE);
    for index in 0..257 {
        let _ = context.next_tie_index(2 + index % 7);
    }
    let checkpoint = context.checkpoint();
    c.bench_function("chaos_scheduler_checkpoint_copy", |b| {
        b.iter(|| black_box(context.checkpoint()));
    });
    c.bench_function("chaos_scheduler_checkpoint_restore", |b| {
        b.iter(|| {
            black_box(
                ChaosSchedulerContext::restore(black_box(&checkpoint))
                    .expect("benchmark checkpoint is valid"),
            )
        });
    });
    c.bench_function("chaos_scheduler_checkpoint_json_roundtrip", |b| {
        b.iter(|| {
            let encoded =
                serde_json::to_vec(black_box(&checkpoint)).expect("checkpoint serializes");
            let decoded: yukkios::chaos_scheduler::ChaosSchedulerCheckpoint =
                serde_json::from_slice(black_box(&encoded)).expect("checkpoint deserializes");
            black_box(
                ChaosSchedulerContext::restore(&decoded).expect("decoded checkpoint restores"),
            )
        });
    });

    let mut unsupported_version = checkpoint;
    unsupported_version.version = unsupported_version.version.wrapping_add(1);
    c.bench_function(
        "chaos_scheduler_reject_unsupported_checkpoint_version",
        |b| {
            b.iter(
                || match ChaosSchedulerContext::restore(black_box(&unsupported_version)) {
                    Err(ChaosSchedulerRestoreError::UnsupportedVersion) => black_box(true),
                    _ => panic!("unsupported checkpoint version was not rejected"),
                },
            );
        },
    );

    let mut non_finite_state = checkpoint;
    non_finite_state.state.x = f64::NAN;
    c.bench_function("chaos_scheduler_reject_non_finite_checkpoint_state", |b| {
        b.iter(
            || match ChaosSchedulerContext::restore(black_box(&non_finite_state)) {
                Err(ChaosSchedulerRestoreError::InvalidState) => black_box(true),
                _ => panic!("non-finite checkpoint state was not rejected"),
            },
        );
    });
}

criterion_group!(chaos_scheduler_benches, bench_chaos_tie_selection);
criterion_main!(chaos_scheduler_benches);
