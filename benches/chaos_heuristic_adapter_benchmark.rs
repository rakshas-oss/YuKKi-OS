//! Benchmarks for the opt-in Chaos heuristic candidate adapter.
//! Compares normalized baseline ranking with profile-aware ranking; results
//! are microbenchmarks, not end-to-end scheduler or workload performance.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use std::hint::black_box;
use yukkios::chaos_descriptor::ChaosDescriptor;
use yukkios::chaos_heuristic_adapter::{
    rank_candidates, CandidateBackend, ChaosPlacementCandidate,
};

fn candidates(count: usize) -> Vec<ChaosPlacementCandidate> {
    (0..count)
        .map(|index| ChaosPlacementCandidate {
            candidate_id: index as u64,
            eligible: index % 11 != 0,
            baseline_cost: ((index * 37) % 101) as f64 / 100.0,
            numa_node: Some((index % 4) as u32),
            backend: match index % 3 {
                0 => CandidateBackend::Cpu,
                1 => CandidateBackend::Gpu,
                _ => CandidateBackend::Npu,
            },
            memory_bandwidth_capable: index % 5 != 0,
            parallel_capable: index % 7 != 0,
            latency_cost: ((index * 13) % 101) as f64 / 100.0,
            throughput_cost: ((index * 19) % 101) as f64 / 100.0,
        })
        .collect()
}

fn bench_chaos_heuristic_adapter(c: &mut Criterion) {
    let descriptor = ChaosDescriptor::parse(
        "chaos://v1/eigensolver?matrix=sparse&size=large&locality=prefer-local&accelerator=auto&latency=balanced&confidence=0.92",
    )
    .expect("benchmark descriptor is valid");
    let profile = descriptor.heuristic_profile();
    let mut group = c.benchmark_group("chaos_heuristic_candidate_adapter");

    for count in [8_usize, 32, 128, 256] {
        let input = candidates(count);
        group.bench_with_input(
            BenchmarkId::new("baseline_rank_only", count),
            &input,
            |b, input| {
                b.iter(|| {
                    let mut eligible = input
                        .iter()
                        .enumerate()
                        .filter(|(_, candidate)| candidate.eligible)
                        .collect::<Vec<_>>();
                    eligible.sort_by(|left, right| {
                        left.1.baseline_cost.total_cmp(&right.1.baseline_cost)
                    });
                    black_box(eligible);
                });
            },
        );
        group.bench_with_input(
            BenchmarkId::new("profile_adapter_rank", count),
            &input,
            |b, input| {
                b.iter(|| {
                    black_box(
                        rank_candidates(black_box(&profile), black_box(input), Some(1))
                            .expect("benchmark candidates are valid"),
                    );
                });
            },
        );
    }
    group.finish();
}

criterion_group!(
    chaos_heuristic_adapter_benches,
    bench_chaos_heuristic_adapter
);
criterion_main!(chaos_heuristic_adapter_benches);
