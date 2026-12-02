//! Contention benchmark for bounded multivariate observation ingestion.
//!
//! Each producer writes to a distinct source stream. This isolates contention
//! in the shared ObservationStore from per-source sequence ordering. The
//! benchmark is diagnostic: it records scaling; it does not impose a noisy
//! wall-clock pass/fail threshold in CI.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use std::{hint::black_box, thread};
use yukkios::stream_observation::ObservationStore;

const RECORDS_PER_PRODUCER: usize = 16;
const PRODUCER_COUNTS: [usize; 5] = [1, 2, 4, 8, 16];

fn batch_for(source: &str) -> Vec<u8> {
    let mut batch = Vec::with_capacity(RECORDS_PER_PRODUCER * 160);
    for sequence in 1..=RECORDS_PER_PRODUCER {
        let record = format!(
            "{{\"schema_version\":1,\"source_id\":\"{source}\",\"sequence\":{sequence},\"timestamp_unix_ms\":1730000000000,\"values\":[12.5,null,0.75,4.0,8.0,1.25,3.5,9.0,0.0]}}\n"
        );
        batch.extend_from_slice(record.as_bytes());
    }
    batch
}

fn bench_observation_store_contention(c: &mut Criterion) {
    let mut group = c.benchmark_group("multivariate_observation_store_ingest");
    for producers in PRODUCER_COUNTS {
        let batches = (0..producers)
            .map(|producer| {
                let source = format!("bench-source-{producer}");
                (source.clone(), batch_for(&source))
            })
            .collect::<Vec<_>>();

        group.throughput(Throughput::Elements(
            (producers * RECORDS_PER_PRODUCER) as u64,
        ));
        group.bench_with_input(
            BenchmarkId::new("independent_sources", producers),
            &batches,
            |b, batches| {
                b.iter(|| {
                    let store = ObservationStore::new();
                    thread::scope(|scope| {
                        for (source, bytes) in batches {
                            let store = store.clone();
                            scope.spawn(move || {
                                store
                                    .ingest_ndjson(source, bytes)
                                    .expect("valid benchmark observation batch");
                            });
                        }
                    });
                    black_box(store.list().expect("list benchmark streams"));
                });
            },
        );
    }
    group.finish();
}

criterion_group!(benches, bench_observation_store_contention);
criterion_main!(benches);
