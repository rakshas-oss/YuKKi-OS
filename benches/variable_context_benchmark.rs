//! Opt-in VCF microbenchmarks; not end-to-end crawler throughput measurements.

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use std::hint::black_box;
use yukkios::chaos_descriptor::AcceleratorPreference;
use yukkios::chaos_heuristic_adapter::{CandidateBackend, ChaosPlacementCandidate};
use yukkios::exec_policy::{BackendPolicy, TaskProfile};
use yukkios::hypercompile_boot::BootContext;
use yukkios::numa::{NumaNode, NumaTopology, TopologySource};
use yukkios::variable_context::{
    ContextMask, ContextMetadata, ContextOverrides, VariableContextRegistry,
    VARIABLE_CONTEXT_MAX_DEPTH,
};
use yukkios::variable_context_admission::{
    reconcile, AdmissionObservations, BackendGate, BackendGates, ContextAdmission,
};
use yukkios::variable_context_broker::{BrokerAdmission, ContextBrokerPlan};
use yukkios::variable_context_execution::ContextExecutionLedger;
use yukkios::variable_context_index::ContextPlanIndex;
use yukkios::variable_context_reservation::{ContextPermitLimits, ContextPermitPool};
use yukkios::variable_context_scheduling::ContextSchedulingPlan;
use yukkios::worker_policy::{WorkerClass, WorkerDirective};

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

fn bench_context_changes(c: &mut Criterion) {
    let mut group = c.benchmark_group("variable_context_changes");
    for observed in [false, true] {
        let registry = if observed {
            VariableContextRegistry::new_with_changes(1, 1, 1, 256).unwrap()
        } else {
            VariableContextRegistry::new(1, 1, 1).unwrap()
        };
        let mut handle = registry.register(metadata()).unwrap();
        group.bench_function(BenchmarkId::new("update", observed), |b| {
            b.iter(|| {
                handle = registry.update(black_box(handle), metadata()).unwrap();
                black_box(handle)
            });
        });
    }
    for count in [8_usize, 64, 256] {
        let registry = VariableContextRegistry::new_with_changes(1, 1, 1, count).unwrap();
        let mut handle = registry.register(metadata()).unwrap();
        let start = registry.change_cursor().unwrap();
        for _ in 0..count {
            handle = registry.update(handle, metadata()).unwrap();
        }
        let mut output = vec![None; count];
        group.bench_function(BenchmarkId::new("poll", count), |b| {
            b.iter(|| {
                let mut cursor = black_box(start);
                let n = registry.read_changes(&mut cursor, &mut output).unwrap();
                black_box(&output[..n]);
            });
        });
    }
    group.finish();
}

fn bench_selective_rehydration(c: &mut Criterion) {
    let mut group = c.benchmark_group("variable_context_rehydration");
    let topology = NumaTopology {
        nodes: Vec::new(),
        source: TopologySource::PortableFallback,
        numa_enabled: false,
    };
    let directive = WorkerDirective::throughput();
    for depth in [1_usize, 8, VARIABLE_CONTEXT_MAX_DEPTH as usize] {
        let registry = VariableContextRegistry::new_with_changes(depth + 1, 1, 1, 8).unwrap();
        let mut root = registry.register(metadata()).unwrap();
        let mut leaf = root;
        for _ in 0..depth {
            leaf = registry.derive(leaf, ContextOverrides::default()).unwrap();
        }
        group.bench_function(BenchmarkId::new("refresh_one", depth), |b| {
            b.iter_batched(
                || {
                    let mut index = ContextPlanIndex::new(&registry, 1, depth + 1).unwrap();
                    index
                        .track(1, &registry.resolve_live(leaf).unwrap())
                        .unwrap();
                    root = registry.update(root, metadata()).unwrap();
                    index.poll().unwrap();
                    index
                },
                |mut index| {
                    black_box(
                        index
                            .rehydrate_scheduling(1, &directive, &topology)
                            .unwrap(),
                    );
                    index
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

fn bench_indexed_invalidation(c: &mut Criterion) {
    let mut group = c.benchmark_group("variable_context_index");
    for count in [8_usize, 64, 256] {
        let registry = VariableContextRegistry::new_with_changes(count, 1, 1, 8).unwrap();
        let mut handles: Vec<_> = (0..count)
            .map(|_| registry.register(metadata()).unwrap())
            .collect();
        group.bench_function(BenchmarkId::new("single_affected_poll", count), |b| {
            b.iter_batched(
                || {
                    let mut index = ContextPlanIndex::new(&registry, count, count).unwrap();
                    for (id, &handle) in handles.iter().enumerate() {
                        index
                            .track(id as u64, &registry.resolve_live(handle).unwrap())
                            .unwrap();
                    }
                    handles[0] = registry.update(handles[0], metadata()).unwrap();
                    index
                },
                |mut index| {
                    black_box(index.poll().unwrap());
                    index
                },
                BatchSize::PerIteration,
            );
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

fn bench_context_scheduling(c: &mut Criterion) {
    let mut group = c.benchmark_group("variable_context_scheduling");
    let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
    let root = registry
        .register(ContextMetadata {
            accelerator: AcceleratorPreference::Gpu,
            preferred_numa_node: Some(1),
            ..metadata()
        })
        .unwrap();
    let child = registry.derive(root, ContextOverrides::default()).unwrap();
    let topology = NumaTopology {
        nodes: vec![NumaNode {
            id: 1,
            cpus: vec![0],
            memory_bytes: None,
        }],
        source: TopologySource::LinuxSysfs,
        numa_enabled: true,
    };
    let directive = WorkerDirective::throughput();
    let policy = BackendPolicy::default();
    group.bench_function("prepare_live", |b| {
        b.iter(|| {
            black_box(
                ContextSchedulingPlan::prepare(
                    black_box(&registry),
                    black_box(child),
                    black_box(&directive),
                    black_box(&topology),
                )
                .unwrap(),
            )
        });
    });
    let plan = ContextSchedulingPlan::prepare(&registry, child, &directive, &topology).unwrap();
    let broker_plan =
        ContextBrokerPlan::prepare(&registry, child, &directive, Some(&topology)).unwrap();
    let pool = ContextPermitPool::new(
        &registry,
        ContextPermitLimits {
            cpu: 1,
            gpu: 1,
            npu: 0,
        },
    )
    .unwrap();
    let ledger = ContextExecutionLedger::new(1).unwrap();
    for count in [8_usize, 64, 256] {
        let candidates: Vec<_> = (0..count)
            .map(|index| ChaosPlacementCandidate {
                candidate_id: index as u64,
                eligible: index % 7 != 0,
                baseline_cost: 0.2,
                numa_node: Some((index % 2) as u32),
                backend: if index % 3 == 0 {
                    CandidateBackend::Gpu
                } else {
                    CandidateBackend::Cpu
                },
                memory_bandwidth_capable: true,
                parallel_capable: true,
                latency_cost: 0.5,
                throughput_cost: 0.5,
            })
            .collect();
        group.bench_with_input(
            BenchmarkId::new("scan_ties", count),
            &candidates,
            |b, input| {
                b.iter(|| black_box(plan.ties(black_box(input), black_box(&policy)).unwrap()));
            },
        );
        let profile = TaskProfile {
            is_data_parallel: true,
            estimated_bytes: 1 << 20,
            ..TaskProfile::default()
        };
        let gates = BackendGates {
            cpu: BackendGate::Ready,
            gpu: BackendGate::Ready,
            npu: BackendGate::Unavailable,
        };
        group.bench_with_input(
            BenchmarkId::new("reconcile_admission", count),
            &candidates,
            |b, input| {
                b.iter(|| {
                    black_box(
                        reconcile(
                            &plan,
                            black_box(&registry),
                            ContextAdmission {
                                candidates: black_box(input),
                                profile: black_box(&profile),
                                policy: black_box(&policy),
                                gates,
                                chaos: None,
                            },
                        )
                        .unwrap(),
                    )
                });
            },
        );
        group.bench_with_input(
            BenchmarkId::new("reserve_begin_release", count),
            &candidates,
            |b, input| {
                b.iter(|| {
                    let observations = AdmissionObservations {
                        candidates: black_box(input),
                        profile: black_box(&profile),
                        policy: black_box(&policy),
                        gates,
                    };
                    let fresh = ContextAdmission {
                        candidates: observations.candidates,
                        profile: observations.profile,
                        policy: observations.policy,
                        gates: observations.gates,
                        chaos: None,
                    };
                    let reservation = pool.try_reserve(&plan, fresh).unwrap();
                    let active = reservation.begin(&plan, observations).unwrap();
                    black_box(active.selection());
                    active.finish();
                });
            },
        );
        group.bench_with_input(
            BenchmarkId::new("tracked_reservation_lifecycle", count),
            &candidates,
            |b, input| {
                b.iter(|| {
                    let observations = AdmissionObservations {
                        candidates: black_box(input),
                        profile: black_box(&profile),
                        policy: black_box(&policy),
                        gates,
                    };
                    let reservation = pool
                        .try_reserve(
                            &plan,
                            ContextAdmission {
                                candidates: observations.candidates,
                                profile: observations.profile,
                                policy: observations.policy,
                                gates: observations.gates,
                                chaos: None,
                            },
                        )
                        .unwrap();
                    let active = reservation.begin(&plan, observations).unwrap();
                    let mut tracked = ledger.track(active).unwrap();
                    tracked.mark_attempted().unwrap();
                    tracked.finish_local().unwrap();
                    let mut records = [None; 1];
                    black_box(ledger.drain_terminal(&mut records).unwrap());
                    black_box(records);
                });
            },
        );
        group.bench_with_input(
            BenchmarkId::new("broker_projection", count),
            &candidates,
            |b, input| {
                b.iter(|| {
                    black_box(
                        broker_plan
                            .project(
                                black_box(&registry),
                                BrokerAdmission {
                                    candidates: black_box(input),
                                    policy: black_box(&policy),
                                    chaos: None,
                                },
                            )
                            .unwrap(),
                    )
                });
            },
        );
    }
    group.finish();
}

fn bench_hypercompile_boot(c: &mut Criterion) {
    let mut group = c.benchmark_group("hypercompile_boot");
    for count in [1_usize, 8, 32] {
        let topology = NumaTopology {
            nodes: (0..count)
                .map(|node| NumaNode {
                    id: node as u32,
                    cpus: vec![node],
                    memory_bytes: None,
                })
                .collect(),
            source: TopologySource::LinuxSysfs,
            numa_enabled: count > 1,
        };
        group.bench_with_input(
            BenchmarkId::new("prepare_local_recipes", count),
            &topology,
            |b, topology| {
                b.iter(|| {
                    black_box(
                        BootContext::prepare(
                            black_box(topology),
                            BackendPolicy::default(),
                            None,
                        )
                        .unwrap(),
                    );
                });
            },
        );
    }
    group.finish();
}

criterion_group!(
    variable_context_benches,
    bench_variable_context,
    bench_context_changes,
    bench_indexed_invalidation,
    bench_selective_rehydration,
    bench_live_dependencies,
    bench_context_scheduling,
    bench_hypercompile_boot
);
criterion_main!(variable_context_benches);
