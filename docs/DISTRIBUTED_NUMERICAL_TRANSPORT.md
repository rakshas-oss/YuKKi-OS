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
   worker. Failed rounds normally abort the attempt. Development builds
   support [checkpoint recovery](#resume-an-interrupted-solve) and
   [standby worker recovery](#recover-when-a-worker-is-unavailable).
   An authenticated, complete round is required before advancing.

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

## Resume an interrupted solve

This opt-in feature is available in the development source after v6.35.0.
Use it when repeating a long solve costs more than writing a checkpoint after
each complete, nonterminal round. The original command and
`solve_distributed_lanczos` still do no checkpoint I/O.

**Start a new job.** Use a unique `job_id` in the config and a private local
directory dedicated to this solve. Generate a separate random 32-byte key once.
Keep the key outside the checkpoint directory and separate from TLS credentials.

```sh
umask 077
run_dir=$(mktemp -d "$HOME/yukki-lanczos.XXXXXXXX") || exit 1
mkdir "$run_dir/state" || exit 1
openssl rand -out "$run_dir/recovery.key" 32 || exit 1
printf 'Keep this run directory for recovery: %s\n' "$run_dir"
cargo run --locked --example distributed_lanczos -- matrix.ycsr1 config.json \
  --checkpoint "$run_dir/state" "$run_dir/recovery.key"
```

**After an interruption**, set `run_dir` to the path printed above if you are
in a new shell. Use the same matrix, config and key. If `state/lanczos.chk`
exists, continue with the following command.

```sh
cargo run --locked --example distributed_lanczos -- matrix.ycsr1 config.json \
  --resume "$run_dir/state" "$run_dir/recovery.key"
```

A restart discards the unfinished round and repeats all its partitions. For
example, if round 8 completed and only one worker replied in round 9, both
workers repeat round 9. Rounds 1 through 8 are preserved. The coordinator
assigns a new attempt UUID, rebuilds the worker plan, checks current resource
limits and applies a new attempt deadline. It always checks the final residual
against the original matrix before printing an eigenpair.

- **No committed file yet** means there is no progress to resume. Start fresh
  in a new directory. A solve that terminates in the first round saves no file.
- **An incompatible or damaged file** stops the solve before worker dispatch.
  Check the key, job ID, exact matrix digest, seed, tolerance, iteration limit,
  worker IDs and row assignments. Reordering the same offers is allowed.
- **A busy directory** means a coordinator or its last disk write still holds
  the lock. Wait for it to finish. Never unlink a live lock file.
- **After success**, the last resumable boundary remains until you retire the
  directory. Reusing it repeats the final work and verification. Use a fresh
  directory for a different job.

Rust callers can use `solve_distributed_lanczos_with_checkpoint` with the
same arguments plus `LanczosCheckpoint { directory, key, mode }`. Choose
`CheckpointMode::Create` or `CheckpointMode::Resume`. Handle
`NumericalError::Checkpoint` separately from worker and convergence errors.

### Storage and trust limits

The coordinator reserves `lanczos.lock`, `lanczos.pending` and `lanczos.chk`.
A new solve refuses existing data or staging files. A verified resume ignores
and removes stale staging data. The writer syncs the pending file, renames it
within the same directory, and on Unix syncs the directory. Use local storage
supporting exclusive file locks and atomic replacement. A disk operation
already in progress may finish after cancellation or a deadline. No partial
eigenpair is returned.

The versioned YLC1 file preserves the binary64 basis, next input vector and
recurrence coefficients. Its maximum size is 2,098,233 bytes. Allow space for
two such files during replacement. The workspace check counts an additional
job-sized serialization buffer. HMAC-SHA-256 authenticates the snapshot with
the supplied key. The data remains **plaintext** and an older valid snapshot
of the same job can still be replayed. Protect the directory and key accordingly.
Worker credentials and executable code stay out of the snapshot.

## Recover when a worker is unavailable

Configure additional explicitly trusted CPU reference workers in a
`standby_workers` array in the same JSON file. Each entry has the identical
fields as a primary `workers` entry. For example, add the following
top-level property to the two-primary example above:

```json
"standby_workers": [
  {
    "node_id": "node-c",
    "origin": "https://worker-c.example:19455",
    "identity_path": "/secure/coordinator-identity.pem",
    "ca_path": "/secure/worker-c-ca.pem",
    "max_rows": 4096,
    "max_nonzeros": 1000000,
    "max_workspace_bytes": 67108864,
    "compute_weight": 1
  }
]
```

Start the same stateless YSP1 CPU worker on each designated standby and
configure its own node identity, pinned coordinator certificate and TLS
trust exactly as for a primary. No worker patch or new protocol is required.
No extra command-line flag is needed. Both the ordinary command and
`--checkpoint` / `--resume` use standbys only if configured.

- The initial row plan uses only `workers`. Standby IDs and endpoints must
  be distinct. At most 64 primaries plus standbys combined are permitted.
- Each standby must fit at least one complete partition. Its largest eligible
  partition reservation, including transfer buffers, counts toward the
  aggregate workspace budget **before** dispatch. Increase the configured
  total only when measured capacity warrants it. Standby compute weight is
  validated but does not change the primary partition weights.
- Only a confirmed TCP connection refusal before request dispatch activates
  failover. All other TLS errors, HTTP rejections, invalid response bindings,
  request timeouts and ambiguous disconnects abort the solve.
- The coordinator picks the first unused eligible standby by node ID. The
  unavailable worker is retired for this invocation. Each standby is assigned
  at most once. The entire unfinished round is discarded and repeated against
  the new assignment under a fresh attempt UUID, with its original deadline
  and cancellation token. Completed rounds remain in the Krylov basis.
- If no eligible standby remains, the solve fails without an eigenpair.
  The last authenticated checkpoint can be resumed later if enabled.
- A resumed checkpoint retains the original logical partition plan. Active
  replacements are invocation-local, so each resumed solve rechecks admission
  and begins with its configured primaries. Standbys are validated from the
  current caller's authorization and capacities. This supports changed
  standby endpoints or offers without changing the checkpoint format.

The JSON result includes a `failovers` array when standby mode is configured.
It lists zero-based round and partition identifiers, unavailable and replacement
node IDs, and the new attempt UUID. An empty array means no replacement was
selected. The final eigenpair still passes the independent original-matrix
residual check. This array is invocation-local, not a durable failure log.

For Rust callers use `solve_distributed_lanczos_with_failover` with
`NumericalContinuityOptions { solve, checkpoint, standbys }` and read the
`NumericalContinuityResult`. Custom transports may report
`NumericalError::WorkerUnavailable` only on confirmed pre-request connection
refusal. Other errors must remain terminal.

This is bounded standby replacement for stateless FP64 workers. It does
not implement dynamic discovery, runtime repartitioning, worker preemption,
device migration, general network fault recovery, or a physical multi-host
qualification. The default crawler, broker and Chaos paths are unchanged.

## Heterogeneous continuation (unreleased)

Each configured primary or standby may specify an optional `"backend"`:
`"cpu-fp64"` or `"cuda-fp64"`. Omit it for the legacy CPU peer.
A worker with an explicit profile must return exactly the same profile in
its mutual-TLS-protected response. Older CPU peers without a profile header
remain compatible only when no explicit profile is required. A profile
mismatch or device failure is terminal; only confirmed pre-request TCP
refusal permits the existing authorized standby retry.

For example, explicitly provision a CUDA primary and a CPU standby with the
same shard capacity and separate identities, and set these fields in their
respective entries:

```json
{"backend": "cuda-fp64"}
```

```json
{"backend": "cpu-fp64"}
```

Use the matching Overhauled worker build and append its profile name to
the worker command. The worker probes its selected backend before listening,
never silently falls back, and serves the same bounded YSP1 binary64 format.
The coordinator retains the full matrix, global vectors and FP64 Krylov
basis in host memory. A device-backed shard can be replayed on an authorized
CPU worker without translating accelerator-specific memory or checkpoints.
CPU and CUDA may differ in floating-point rounding; independent full-matrix
residual verification remains mandatory. No bitwise-identical GPU result,
hardware attestation, or performance claim is made.

When CUDA is configured, admission conservatively reserves one additional
decoded CSR/vector/output copy and host result staging for **every** primary
and possible standby, within the existing per-node and total budgets.
This accounting does not guarantee available physical device RAM or bound
vendor runtime context allocations; those remain operator responsibilities.
Checkpoints retain their original logical partition contract, and the
current invocation explicitly authorizes endpoint/backend profiles.
In Rust, call `MtlsNumericalTransport::new_with_backends` with a mapping
from configured node IDs to `NumericalBackend`. No NPU profile is accepted:
the existing quantized NPU adapters require a separate validated numerical
error contract and physical device qualification.

On an actual CUDA host, use the paired worker executable and run:
```sh
python3 -B scripts/test_lanczos_failover.py overhauled-peer/tests \
    peer-build/numerical_spmv_httpd target/debug/examples/distributed_lanczos --cuda-primary
```
The test requires real CUDA startup and checks resumed and fresh recovery
onto a CPU standby. CPU-only CI runs the same explicit-profile contract
using `--backend-profiles`; it cannot substitute for real GPU qualification.

## Environment-titrated Chaos recovery (unreleased)

The optional environmental policy runs **only** after an existing primary or
replacement refuses its initial TCP connection. It ranks the already-admitted,
unused standbys for that logical partition. It cannot discover or authorize
nodes, transfer native device state, bypass a certificate or backend-profile
check, change the partition, grant workspace, retry ambiguous failures, extend
the deadline, or bypass the independent residual. Normal crawler, Chaos
scheduler and successful numerical dispatch paths do not consult this feed.

### Evidence and factors

A trusted coordinator-side collector supplies an observation snapshot for
configured worker IDs. Each snapshot has version 1, a positive increasing
generation, an actual Unix-millisecond observation timestamp, and at most
64 distinct node observations. Each required pressure is an integer in
basis points (0 = low pressure, 10,000 = greatest pressure). Normalize actual
measurements against explicitly chosen operational targets; do not substitute
invented observations for unavailable measurements. Do not send credentials
or infer common NUMA nodes from numeric IDs on different machines.

| Factor | Meaning | Base weight |
| --- | --- | ---: |
| Queue | Current execution queue utilization/pressure | 3 |
| Memory | Required shard reservation divided by measured available workspace | 3 |
| Network | Link congestion/latency pressure against its target | 2 |
| Execution | Workload-specific measured processing cost against the target | 2 |
| Thermal | Thermal constraint/throttling pressure | 2 |
| Power | Power/battery budget pressure | 1 |
| Recent failure | Recent execution or connection failure pressure | 3 |
| Shared failure domain | 10,000 for same domain as failed node, 0 for different, 5,000 if unknown | 2 |

The domain is an optional collector-attested locality/fault-domain label
(e.g. rack or power zone), not a NUMA placement verification. An observation
claiming less available workspace than the shard's already admitted
reservation vetoes that candidate while fresh. Workspace includes the
conservative combined device/host allowance when CUDA is configured.

For each factor, the common effective weight is
`base_weight * (10000 + maximum_pressure_among_scored_candidates)`.
Thus a stressed factor gains up to twice its base importance. A candidate's
score is the weighted sum of its own pressures divided by the shared sum of
weights. The exact integer numerator determines order; rounded display scores
do not decide ties. The existing caller-owned Lorenz Chaos Scheduler stream
(seed = job seed) selects **only among exact minimum-score ties**. No Chaos
state is advanced for one candidate, missing evidence, or stale evidence.

Fresh viable observations take precedence over unobserved standbys. If none
can be scored, the original canonical node order selects an unobserved eligible
candidate, never one vetoed by a current capacity observation. If the feed
is empty, expired, or temporarily unavailable, original canonical selection
applies using the previously admitted capacities, with an explicit audit
reason. If every candidate has a fresh insufficient capacity observation,
recovery exhausts without an eigenpair. This remains advisory evidence,
not independent hardware attestation or enforcement of thermal/power limits;
the worker and operating environment retain their own resource protections.

### Enable it

For the standalone example, add a `recovery_environment` object to the
existing config (alongside primary and standby workers). The following Python
illustrates the shape only; a collector must supply the real measurements
and their actual sample time. Use an observed failure domain for a primary
as well as observations for standbys to support domain-aware selection.

```python
import time

# Illustration, not measured telemetry. Replace with collector measurements.
config["recovery_environment"] = {
    "max_age_seconds": 30,
    "snapshot": {
        "version": 1,
        "generation": 1,
        "observed_at_unix_ms": time.time_ns() // 1_000_000,
        "observations": [{
            "node_id": "node-c",
            "available_workspace_bytes": 2097152,
            "queue_pressure_bps": 1500,
            "network_pressure_bps": 1000,
            "execution_pressure_bps": 1200,
            "thermal_pressure_bps": 500,
            "power_pressure_bps": 1000,
            "recent_failure_pressure_bps": 0,
            "failure_domain": "rack-b"
        }]
    }
}
```

At least one standby is required. The example ingests this one snapshot at
startup. For live telemetry in a Rust application, create a
`RecoveryEnvironmentFeed::new(max_age)` (maximum 300 seconds), call
`publish(snapshot)` from the trusted collector, and pass the feed to
`solve_distributed_lanczos_with_environment`. The ordinary feed owns only the latest
snapshot; `RecoveryEnvironmentSnapshot::parse_json` limits external JSON
to 64 KiB. Future/stale input at publication, duplicate node IDs, invalid
pressure values, replayed generations and regressing timestamps are rejected.
Age continues advancing via the coordinator's monotonic clock. Publication
and recovery use nonblocking lock acquisition; a busy feed never stalls
the solve. No network collector, background task, or autonomous sensor
access is introduced. The default API and CLI do not enable this option.

Admission reserves an additional 40 KiB of invocation-local rank/audit
workspace; the external collector owns its bounded snapshot separately.
A successful failover event includes an optional `environment` object with
snapshot generation and age, scored/admitted candidate counts, insufficient
workspace exclusions, weights, selected pressures and score, exact tie count
and whether Chaos broke the tie. This is invocation-local explanatory data,
not a persistent trust log. On resume the caller supplies current evidence;
the authenticated Lanczos checkpoint format is unchanged.

Verify the paired worker and real TLS process tests using:

```sh
python3 -B scripts/test_lanczos_environment.py overhauled-profile-peer/tests \
  profile-peer-build/numerical_spmv_httpd target/debug/examples/distributed_lanczos
```

The test reverses supplied environmental pressures to exercise different
standby choices while preserving the eigenpair, checks capacity veto and
authentication rejection, and verifies checkpoint continuation. It is a
process-level test with synthetic observations, not measured environmental
or physical accelerator qualification.

## Predictive resource readiness (unreleased)

Predictive mode is a separate opt-in extension of the environmental policy.
It anticipates short-horizon deterioration and prepares an exclusive local
standby assignment from the capacity **already reserved by admission**. It
does not acquire a remote memory lease, warm a GPU, start another worker,
run a speculative SpMV, preempt the active worker, or declare hardware ready.
Only the existing confirmed pre-request TCP refusal can activate recovery.

### Forecast and preparation

A predictive feed retains at most two validated, time-distinct snapshots
(latest and one previous). No history is retained by the ordinary
environmental mode. Both samples must still be within the configured maximum
age and at least 100 milliseconds apart. Repeated same-time generations
replace the latest observation without extending history freshness. A node
must appear in both samples with the same failure-domain label; missing or
changed context is not a trend.

For each of the six reported pressures (queue, network, execution, thermal,
power, recent failure), extrapolate only the **worsening** direction:

```text
projected_pressure = min(10000, current + max(0, current - previous) * t / dt)
projected_workspace = max(0, current - max(0, previous - current) * t / dt)
```

Here `dt` is sample spacing and `t` is total time from the latest sample
to the projected point. Calculations use bounded integer arithmetic.
The forecast adds no speculative improvement or extra capacity. The
lookahead from now is limited by the requested horizon (100 ms–60 seconds),
remaining solve deadline, the remaining freshness of both samples, and
`2 * dt - latest_sample_age`. If the usable lookahead is zero or evidence
is absent, too close together, stale or busy, no readiness plan is made.

At the initial or resumed round boundary and after each completed nonterminal
round, predict each active worker's maximum pressure (including required
workspace divided by projected available workspace). A value at or above
the configured trigger marks an at-risk partition. This is a conservative
stress indicator, not an estimated probability of failure. The planner
orders the at-risk partitions by highest projected pressure first, then
partition ID. For each, it prepares an unused, already eligible standby
whose current and projected workspace cover that exact shard reservation,
whose projected pressure is below the trigger, and whose two samples are
fresh. It ranks eligible candidates by projected maximum pressure plus a
shared-failure-domain penalty (1,000 basis points if same, 500 if unknown,
0 if distinct), then node ID. A standby can appear in only one prepared
assignment. This bounded greedy policy prioritizes the greatest risk;
it does not claim a globally optimal matching.

On an actual refusal, the environment ranker rechecks the prepared
candidate against the current observation generation, time validity,
existing unused/eligible list and fresh observed workspace. The still-valid
prepared assignment is explicitly preferred; otherwise the existing measured
environment/legacy policy selects the standby. Chaos continues to break only
exact ties in measured ranking and is never advanced by speculative planning.
All preparation for the round is invalidated after a real reassignment,
and recalculated at the next safe boundary. Forecasted low workspace can
prevent preparation, but is not itself a hard recovery veto; current
admission and validated observed workspace remain authoritative.

### Enable it

For Rust callers, create `RecoveryEnvironmentFeed::new_predictive(max_age)`,
publish actual timestamped collector samples, and call
`solve_distributed_lanczos_with_prediction` with
`PredictiveRecoveryOptions { environment: &feed, horizon, trigger_pressure_bps }`.
The feed can accept newer generations from a trusted collector while the
application is running. It does not autonomously collect sensor or network
data. The original failover and environmental modes remain available.

For the standalone coordinator, add the `prediction` object inside the
existing `recovery_environment` object:

```python
# previous_snapshot and latest_snapshot are two actual observation envelopes
# from your trusted collector, with their original timestamps and generations.
config["recovery_environment"] = {
    "max_age_seconds": 30,
    "snapshot": latest_snapshot,
    "prediction": {
        "previous_snapshot": previous_snapshot,
        "horizon_seconds": 2,
        "trigger_pressure_bps": 8000
    }
}
```

The example reads the two supplied snapshots only at startup; the live Rust
feed supports ongoing publication. The planner reserves an additional 64 KiB
of coordinator allowance on top of the 40 KiB environmental allowance.
The collector separately owns its two bounded observation snapshots. A
successful invocation includes an optional `predictive_readiness` summary
with planning/usable/unavailable boundary counts, the number of prepared
assignments (including repeats at subsequent boundaries), forecast preferences
rejected at recovery, prepared replacements used, and the last usable plan
with forecastable/at-risk/uncovered partition counts. A failover that actually
uses preparation includes its forecast generation, before-round and assignment
as `prediction`; its environment mode is `prediction_prepared`. The last
plan is historical audit data, not a standing reservation. None of this
changes the durable checkpoint format, deadline, cancellation, authentication,
numerical residual check, or normal crawler/Chaos/broker paths.

Run the real TLS process test against the paired profile worker:

```sh
python3 -B scripts/test_lanczos_prediction.py overhauled-profile-peer/tests \
  profile-peer-build/numerical_spmv_httpd target/debug/examples/distributed_lanczos
```

It verifies preparation before a real refusal, choice of a healthier
projected standby over a currently cheaper but deteriorating one, safe
fallback without a distinct sample pair, certificate rejection, and fresh
and checkpoint-resumed eigenpair parity. The observations are synthetic;
the model is not calibrated against physical failure rates or hardware
resource availability. Real remote leasing/provisioning and forecast
calibration remain separate follow-ons.

## Verification and limitations

[Paired numerical CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741293065) passed six Rust numerical unit tests and a real two-worker loopback TLS process test (including authentication/identity negative cases and a known eigenpair). [Rustfmt and Clippy](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292635) passed, as did the [separate fixture-to-CPU-eigenpair benchmark](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292611); macOS jobs were cancelled in the broader workflows. These results are correctness/conformance evidence, not physical multi-host, accelerator, production security or measured distributed throughput qualification.

The unit tests exercise stable ordering, shared wire fixture, malformed or
mismatched responses, false finite worker data, cancellation, deadline, budget
rejection, and fresh attempts. The paired CI pins the Overhauled worker revision,
creates ephemeral test certificates, runs two actual loopback TLS worker
processes and checks a known eigenvalue and residual from the Rust coordinator.
The test is a real networked process-level conformance test, not physical
multi-host qualification. The published worker SpMV is CPU-only; optional CUDA integration is unreleased,
and CUDA/SYCL/QNN/Ethos-U85 residency qualification, distributed halo exchange, quantitative transport performance,
persistent shard sessions, general repartitioning and device-loss recovery,
and independent production security qualification remain follow-ons.

Run `cargo test --locked --lib numerical_spmv` for recovery, admission, file
validation, cancellation and numerical checks. With the pinned worker checkout
and binaries built as in [numerical interop CI](../.github/workflows/numerical-spmv-interop.yml),
the Linux process test kills a coordinator after a committed round, resumes
against two TLS workers and compares the result with an uninterrupted solve.

```sh
python3 -B scripts/test_lanczos_checkpoint.py overhauled-peer/tests \
  peer-build/numerical_spmv_httpd target/debug/examples/distributed_lanczos
```


The additional Linux failover test starts three real TLS CPU workers. It checks
that a refusal during a fresh solve or checkpoint continuation preserves the
healthy baseline eigenpair, that a rejected client certificate fails closed,
and that a refusal without standbys returns no eigenpair.

```sh
python3 -B scripts/test_lanczos_failover.py overhauled-peer/tests \
  peer-build/numerical_spmv_httpd target/debug/examples/distributed_lanczos
```
