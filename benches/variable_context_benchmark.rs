//! Opt-in VCF microbenchmarks; not end-to-end crawler throughput measurements.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use std::hint::black_box;
use yukkios::chaos_descriptor::AcceleratorPreference;
use yukkios::variable_context::{
    ContextMask, ContextMetadata, ContextOverrides, VariableContextRegistry,
    VARIABLE_CONTEXT_MAX_DEPTH,
};
use yukkios::worker_policy::WorkerClass;

fn metadata() -> ContextMetadata {
    ContextMetadata {
        type_id: 1,
        lineage_id: None,
        mask: ContextMask::MUTABLE.union(ContextMask::SENSITIVE),
        worker_class: WorkerClass::Throughput,
        accelerator: AcceleratorPreference::Auto,
        preferred_numa_node: None,
    }
}

fn bench_variable_context(c: &mut Criterion) {
    let mut group = c.benchmark_group("variable_context");
    let data = metadata();
    group.bench_function("mask_only", |b| {
        b.iter(|| black_box(black_box(data.mask).contains(ContextMask::SENSITIVE)));
    });

    for capacity in [64_usize, 4_096, 65_536] {
        let registry = VariableContextRegistry::new(capacity, 1, 1).unwrap();
        for _ in 1..capacity {
            registry.register(data).unwrap();
        }
        let mut handle = registry.register(data).unwrap();
        let snapshot = registry.snapshot(handle).unwrap();
        group.bench_with_input(
            BenchmarkId::new("snapshot_copy_baseline", capacity),
            &snapshot,
            |b, snapshot| b.iter(|| black_box(*black_box(snapshot))),
        );
        group.bench_function(BenchmarkId::new("lookup_and_mask", capacity), |b| {
            b.iter(|| {
                let snapshot = registry.snapshot(black_box(handle)).unwrap();
                black_box(snapshot.metadata.mask.contains(ContextMask::SENSITIVE))
            });
        });
        group.bench_function(BenchmarkId::new("update", capacity), |b| {
            b.iter(|| {
                handle = registry.update(black_box(handle), black_box(data)).unwrap();
                black_box(handle)
            });
        });
        group.bench_function(BenchmarkId::new("remove_register", capacity), |b| {
            b.iter(|| {
                registry.remove(black_box(handle)).unwrap();
                handle = registry.register(black_box(data)).unwrap();
                black_box(handle)
            });
        });
    }
    group.finish();
}

fn bench_live_dependencies(c: &mut Criterion) {
    let mut group = c.benchmark_group("variable_context_live");
    let registry = VariableContextRegistry::new(64, 1, 1).unwrap();
    let root = registry.register(metadata()).unwrap();
    let mut leaf = root;
    for depth in 1..=VARIABLE_CONTEXT_MAX_DEPTH {
        leaf = registry.derive(leaf, ContextOverrides::default()).unwrap();
        if [1, 8, VARIABLE_CONTEXT_MAX_DEPTH].contains(&depth) {
            group.bench_function(BenchmarkId::new("resolve", depth), |b| {
                b.iter(|| black_box(registry.resolve_live(black_box(leaf)).unwrap()));
            });
        }
    }
    group.finish();
}

criterion_group!(
    variable_context_benches,
    bench_variable_context,
    bench_live_dependencies
);
criterion_main!(variable_context_benches);
