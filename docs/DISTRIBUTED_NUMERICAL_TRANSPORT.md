# Distributed numerical transport and Lanczos reference preview

The native opt-in `numerical_spmv` module connects the existing
`distributed_eigensolver` partition planner to a separate reference execution
service in Overhauled ([worker PR #173](https://github.com/rakshas-oss/overhauled/pull/173)).
SpMV means sparse matrix-vector multiply; CSR means compressed sparse row;
Lanczos approximates extremal eigenpairs of a large symmetric matrix.

**Published release pair (2026-12-25 UTC):** [YuKKi-OS v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) ([`5ec10b38579e`](https://github.com/rakshas-oss/YuKKi-OS/commit/5ec10b38579eb5c47c83b79db16fee99f3a75d2b)) and [Overhauled v1.21.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.21.0) ([`d92e3b8ad937`](https://github.com/rakshas-oss/overhauled/commit/d92e3b8ad9372a7c6b69c9fffee837399e2124ea)) include the opt-in YSP1 CPU numerical reference from [YuKKi-OS #330](https://github.com/rakshas-oss/YuKKi-OS/pull/330) and [Overhauled #173](https://github.com/rakshas-oss/overhauled/pull/173). Earlier paired conformance tested Overhauled revision [`5e2fd392`](https://github.com/rakshas-oss/overhauled/commit/5e2fd3924931812f5bd52981d989809983473ce0); the v6.32.0 workflow pins merged worker revision [`7002c173`](https://github.com/rakshas-oss/overhauled/commit/7002c1738bc007822d36d6f231cc736a7eeeafac). Source publication does not imply full CI or physical multi-host/accelerator qualification.

## What this increment implements

1. **Authenticated numerical wire** — bounded YSP1 binary frames carried inside
   TLS 1.3 mutual-authenticated HTTPS. Per-node configured trust roots, hostname
   validation, client identity, pinned coordinator leaf certificate on the
   worker and explicit node binding. No public root fallback, plaintext, proxy,
   redirects or automatic discovery. Requests echo an attempt UUID, canonical
   YCSR1 matrix digest, round, partition, offsets and sizes; responses include
   a SHA-256 digest of the exact request. Protocol details are in the paired
   [Overhauled worker guide](https://github.com/rakshas-oss/overhauled/blob/5e2fd3924931812f5bd52981d989809983473ce0/docs/NUMERICAL_SPMV_TRANSPORT.md).
2. **Remote SpMV** — Overhauled CPU reference executes each row-local shard.
   YuKKi-OS is the coordinator, not a replacement for Overhauled's accelerator
   execution. The server is stateless; it receives the bounded CSR shard and
   global input vector for each round.
3. **Global vector exchange** — validate the full canonical matrix and rebuild
   the stable partition plan; dispatch one partition at a time and assemble
   complete output in partition order. A failed or mismatched response aborts
   the round; no partial result is published. This is full-vector
   broadcast/gather through the coordinator, not optimized peer halo exchange.
4. **Complete reference Lanczos loop** — normalized seeded start, remote
   matrix-vector products, coordinator-owned global reductions, two-pass full
   reorthogonalization, tridiagonal projected eigensolve using the existing
   bounded symmetric solver, normalized Ritz vector and independent CPU
   evaluation of the original CSR residual. Return the largest algebraic Ritz
   eigenpair only if its residual passes the requested relative/absolute scale.
   Residual verification is not proof that the global extremal eigenvalue was
   reached, especially with malicious but authenticated workers.
5. **Cancellation / recovery** — cancellation is checked before dispatch,
   while awaiting network I/O, during recurrence and final verification; an
   absolute solve deadline bounds waits and prevents late publication. Dropping
   a request does not preempt a CPU operation already admitted by a remote
   worker. No retries of individual operations on ambiguous outcome. Recovery
   is an explicit fresh full solve with a new UUID; no durable checkpoint,
   reassignment or remote device-loss recovery is implemented.

The worker limit is 64, rows 2..4096, full matrix nonzeros at most 1,000,000,
iterations 1..64 (and at most matrix dimension), coordinator workspace estimate
at most 128 MiB, overall 600 seconds, each HTTP request at most 30 seconds.
The existing per-node and aggregate plan budgets are enforced along with a
conservative estimate of coordinator basis, full vectors, frames and worker
decoded buffers. The estimate does not constitute OS allocator or TLS heap
accounting; the operator must configure process memory/network limits.
The caller retains the original CSR outside this solve workspace. No change to
existing wire identities, broker routes, default scheduling, Chaos Engine
tie-breaking, crawler throughput paths or resource policies.

## Use from source

1. Build and run the opt-in `numerical_spmv_httpd` on two or more authorized
   worker hosts. Use unique node IDs, dedicated CA trust, reviewed certificates,
   service-account key permissions and private network reachability. The
   coordinator identity PEM contains its certificate chain and private key;
   never commit it. Configure a server CA trusted specifically for each node.
2. Prepare a canonical symmetric YCSR1 artifact (e.g. the existing
   `yukki_chaos_crawler_bench` example below; no live crawl is launched).
3. Create a local JSON config, replacing paths and HTTPS origins with reviewed
   deployment values. All fields are explicit, and unknown fields rejected.

```json
{
  "job_id": "research-example",
  "max_iterations": 32,
  "tolerance": 1e-8,
  "seed": 7,
  "timeout_seconds": 120,
  "max_workspace_bytes_per_node": 67108864,
  "max_total_workspace_bytes": 201326592,
  "max_coordinator_workspace_bytes": 134217728,
  "workers": [
    {
      "node_id": "node-a",
      "origin": "https://worker-a.example:19455",
      "identity_path": "/secure/coordinator-identity.pem",
      "ca_path": "/secure/worker-a-ca.pem",
      "max_rows": 4096,
      "max_nonzeros": 1000000,
      "max_workspace_bytes": 67108864,
      "compute_weight": 1
    },
    {
      "node_id": "node-b",
      "origin": "https://worker-b.example:19455",
      "identity_path": "/secure/coordinator-identity.pem",
      "ca_path": "/secure/worker-b-ca.pem",
      "max_rows": 4096,
      "max_nonzeros": 1000000,
      "max_workspace_bytes": 67108864,
      "compute_weight": 1
    }
  ]
}
```

```sh
cargo run --locked --bin yukki_chaos_crawler_bench -- --output matrix.ycsr1
cargo run --locked --example distributed_lanczos -- matrix.ycsr1 config.json
```

The example prints an eigenpair only after the independent residual check;
exit failure has no eigenpair stdout. Ctrl-C requests cooperative cancellation.
A shorter Krylov iteration limit may legitimately not converge; increase only
within the stated bounds after reviewing the workload. Do not infer remote
GPU execution from this CPU reference or an authenticated peer.

## Verification and limitations

[Paired numerical CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741293065) passed six Rust numerical unit tests and a real two-worker loopback TLS process test (including authentication/identity negative cases and a known eigenpair). [Rustfmt and Clippy](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292635) passed, as did the [separate fixture-to-CPU-eigenpair benchmark](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292611); macOS jobs were cancelled in the broader workflows. These results are correctness/conformance evidence, not physical multi-host, accelerator, production security or measured distributed throughput qualification.

The unit tests exercise stable ordering, shared wire fixture, malformed or
mismatched responses, false finite worker data, cancellation, deadline, budget
rejection, and fresh attempts. The paired CI pins the Overhauled worker revision,
creates ephemeral test certificates, runs two actual loopback TLS worker
processes and checks a known eigenvalue and residual from the Rust coordinator.
The test is a real networked process-level conformance test, not physical
multi-host qualification. Worker SpMV is CPU-only; CUDA/SYCL/QNN/Ethos-U85
residency, distributed halo exchange, quantitative transport performance,
persistent shard sessions, durable checkpoint/reassignment and independent
production security qualification remain follow-ons.
