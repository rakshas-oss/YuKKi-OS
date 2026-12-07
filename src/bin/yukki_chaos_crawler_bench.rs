//! Deterministic fixture-to-CSR stage for the end-to-end Chaos Crawler CI benchmark.
//!
//! This executable models already-admitted structured source observations. It
//! does not bypass crawler URL/DNS/robots policy or open network connections.
//! The emitted YCSR1 file is consumed by Overhauled's real CPU Lanczos solver.
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{env, fs, time::Instant};
use yukkios::{
    chaos_scheduler::ChaosSchedulerContext,
    crawler_sparse::build_gram_csr,
    distributed_eigensolver::{DistributedEigenJob, PartitionPlan, WorkerOffer},
};

const MAGIC: &[u8; 8] = b"YCSR1\0\0\0";

#[derive(Debug, Serialize)]
struct Report {
    schema_version: u32,
    workload: &'static str,
    observations: usize,
    features: usize,
    dimension: usize,
    nnz: usize,
    source_digest_sha256: String,
    matrix_digest_sha256: String,
    assigned_lane_counts: [usize; 2],
    chaos_tie_decisions: usize,
    fixture_generation_ms: f64,
    chaos_admission_ms: f64,
    csr_construction_ms: f64,
    csr_serialization_ms: f64,
    partition_planning_ms: f64,
    distributed_partitions: usize,
    planned_workspace_bytes: u64,
}

fn parse_arg(args: &[String], name: &str, default: usize) -> Result<usize, String> {
    match args.iter().position(|arg| arg == name) {
        Some(index) => args
            .get(index + 1)
            .ok_or_else(|| format!("missing value for {name}"))?
            .parse::<usize>()
            .map_err(|_| format!("invalid value for {name}")),
        None => Ok(default),
    }
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn digest_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().collect::<Vec<_>>();
    let output = args.iter().position(|arg| arg == "--output")
        .and_then(|index| args.get(index + 1))
        .ok_or("usage: yukki_chaos_crawler_bench --output PATH [--report PATH] [--observations N] [--features N]")?;
    let report_path = args
        .iter()
        .position(|arg| arg == "--report")
        .and_then(|index| args.get(index + 1));
    let observations = parse_arg(&args, "--observations", 4096)?;
    let features = parse_arg(&args, "--features", 32)?;
    if !(64..=50_000).contains(&observations) || !(4..=256).contains(&features) {
        return Err("observations must be 64..=50000 and features 4..=256".into());
    }

    // Deterministic structured records stand in for policy-admitted feed data.
    // The synthetic source keeps CI hermetic; live HTTP crawling remains covered
    // by the crawler's existing security/integration tests.
    let started = Instant::now();
    let mut ndjson = String::with_capacity(observations * 180);
    for row in 0..observations {
        let a = row % features;
        let b = (a + 1) % features;
        let c = (a + 2) % features;
        let va = 0.25 + ((row % 97) as f64 / 97.0);
        let vb = 0.5 + ((row % 53) as f64 / 53.0);
        let vc = 0.75 + ((row % 29) as f64 / 29.0);
        let source_kind = if row % 2 == 0 {
            "finance"
        } else {
            "environmental"
        };
        ndjson.push_str(&format!(
            "{{\"schema_version\":1,\"source_id\":\"{}-fixture-{}\",\"timestamp_ms\":{},\"features\":[{{\"id\":{},\"value\":{:.12}}},{{\"id\":{},\"value\":{:.12}}},{{\"id\":{},\"value\":{:.12}}}]}}\n",
            source_kind, row % 4, row, a, va, b, vb, c, vc
        ));
    }
    let fixture_generation_ms = started.elapsed().as_secs_f64() * 1000.0;

    // Chaos only chooses between exactly equal admission lanes. A less-loaded
    // lane always wins without consulting Chaos, preserving scheduler policy.
    let started = Instant::now();
    let mut chaos = ChaosSchedulerContext::new(0x4348414f53435241);
    let mut lane_counts = [0usize; 2];
    let mut tie_decisions = 0usize;
    for _ in 0..observations {
        let lane = if lane_counts[0] < lane_counts[1] {
            0
        } else if lane_counts[1] < lane_counts[0] {
            1
        } else {
            tie_decisions += 1;
            chaos.next_tie_index(2)
        };
        lane_counts[lane] += 1;
    }
    let chaos_admission_ms = started.elapsed().as_secs_f64() * 1000.0;

    let started = Instant::now();
    let matrix = build_gram_csr(ndjson.as_bytes())?;
    let csr_construction_ms = started.elapsed().as_secs_f64() * 1000.0;

    // Serialize the exact CSR once. The matrix digest binds distributed job
    // planning to the bytes Overhauled will consume.
    let started = Instant::now();
    let dimension_u64 = u64::try_from(matrix.dimension)?;
    let nnz_u64 = u64::try_from(matrix.nnz())?;
    let mut binary = Vec::with_capacity(
        24 + matrix.row_offsets.len() * 8
            + matrix.column_indices.len() * 4
            + matrix.values.len() * 8,
    );
    binary.extend_from_slice(MAGIC);
    put_u64(&mut binary, dimension_u64);
    put_u64(&mut binary, nnz_u64);
    for value in &matrix.row_offsets {
        put_u64(&mut binary, *value);
    }
    for value in &matrix.column_indices {
        put_u32(&mut binary, *value);
    }
    for value in &matrix.values {
        binary.extend_from_slice(&value.to_le_bytes());
    }
    let matrix_digest_sha256 = digest_hex(&binary);
    fs::write(output, &binary)?;
    let csr_serialization_ms = started.elapsed().as_secs_f64() * 1000.0;

    // Exercise the existing deterministic weighted row planner. This is
    // partition planning only; no remote numerical worker execution is claimed.
    let started = Instant::now();
    let job = DistributedEigenJob {
        job_id: "chaos-crawler-ci-fixture".into(),
        matrix_digest_sha256: matrix_digest_sha256.clone(),
        rows: matrix.dimension,
        nonzeros: nnz_u64,
        symmetric: matrix.symmetric,
        max_iterations: matrix.dimension.min(32),
        tolerance: 1.0e-8,
        seed: 0x4348414f53435241,
        max_workspace_bytes_per_node: 256 * 1024 * 1024,
        max_total_workspace_bytes: 512 * 1024 * 1024,
    };
    let offers = [
        WorkerOffer {
            node_id: "fixture-node-a".into(),
            max_rows: matrix.dimension,
            max_nonzeros: nnz_u64,
            max_workspace_bytes: 256 * 1024 * 1024,
            compute_weight: 1,
        },
        WorkerOffer {
            node_id: "fixture-node-b".into(),
            max_rows: matrix.dimension,
            max_nonzeros: nnz_u64,
            max_workspace_bytes: 256 * 1024 * 1024,
            compute_weight: 1,
        },
    ];
    let plan = PartitionPlan::build(&job, &matrix.row_offsets, &offers)?;
    let partition_planning_ms = started.elapsed().as_secs_f64() * 1000.0;

    let report = Report {
        schema_version: 1,
        workload: "hermetic_admitted_observations_to_sparse_csr",
        observations,
        features,
        dimension: matrix.dimension,
        nnz: matrix.nnz(),
        source_digest_sha256: matrix.source_digest_sha256,
        matrix_digest_sha256,
        assigned_lane_counts: lane_counts,
        chaos_tie_decisions: tie_decisions,
        fixture_generation_ms,
        chaos_admission_ms,
        csr_construction_ms,
        csr_serialization_ms,
        partition_planning_ms,
        distributed_partitions: plan.partitions.len(),
        planned_workspace_bytes: plan.total_workspace_bytes,
    };
    let encoded = serde_json::to_vec_pretty(&report)?;
    if let Some(path) = report_path {
        fs::write(path, &encoded)?;
    }
    println!("{}", String::from_utf8(encoded)?);
    Ok(())
}
