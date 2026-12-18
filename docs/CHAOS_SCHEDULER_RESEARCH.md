# Chaos Scheduler: application domains and research roadmap

**Status:** Research roadmap built on merged YuKKi-OS scheduling capabilities. The current scheduler mechanisms described below are implemented; the application domains and experiments are research directions, not claims of completed integrations or production qualification.

**Purpose:** Explain where deterministic chaos-assisted tie-breaking may be useful beyond its current crawler admission use, and define how those applications should be evaluated without turning the Chaos Engine into a replacement for ordinary scheduling policy.

## 1. Executive summary

YuKKi-OS includes an opt-in Chaos Scheduler path for decisions where multiple candidates are already equivalent under the scheduler's authoritative criteria. A caller-owned context provides explicit seeded state and replayable checkpoints. The classical Chaos Engine has been hardened, and crawler NUMA admission can use optional per-worker chaos tie-breaking when otherwise eligible lanes are tied.

The scheduler is best understood as a **deterministic diversification mechanism for equivalent choices**. The current native API now includes bounded workload descriptors, validated runtime-observation ingestion, and an opt-in live ranking bridge. That bridge ranks candidates; it does not dispatch work or replace the caller's admission decision. It is not a general-purpose load balancer, a substitute for measured queue pressure, a resource allocator, or a guarantee that chaotic choices improve performance.

The research opportunity is to test whether controlled, reproducible diversification can reduce repeated preference patterns, expose otherwise under-tested execution paths, and improve the quality of experiments in distributed and heterogeneous systems.

## 2. Implemented foundation and source of truth

The following merged YuKKi-OS changes establish the current foundation:

- [PR #256 — opt-in per-worker chaos tie-breaking for crawler NUMA lanes](https://github.com/rakshas-oss/YuKKi-OS/pull/256): adds an optional chaos-assisted tie-break path for equivalent crawler NUMA admission lanes.
- [PR #257 — classical Chaos Engine hardening](https://github.com/rakshas-oss/YuKKi-OS/pull/257): hardens the underlying classical engine and its state handling.
- [PR #259 — replayable caller-owned Chaos Scheduler contexts](https://github.com/rakshas-oss/YuKKi-OS/pull/259): adds caller-owned scheduler context and versioned checkpoint/replay semantics.
- [PR #298 — bounded Chaos descriptors and heuristic ranking](https://github.com/rakshas-oss/YuKKi-OS/pull/298): adds the `chaos://v1/` descriptor parser and an opt-in pure candidate-ranking adapter with bounded candidate count and advisory preferences.
- [PR #299 — runtime observation interchange](https://github.com/rakshas-oss/YuKKi-OS/pull/299): adds bounded validation of the shared `chaos-runtime-observation/v1` contract; caller eligibility remains separate from telemetry.
- [PR #300 — live Chaos ranking bridge](https://github.com/rakshas-oss/YuKKi-OS/pull/300): connects validated completed-execution observations to heuristic ranking and uses caller-owned Chaos state only for exact adjusted-cost ties.

The published v6.28.0 feature notes describe the caller-owned context, explicit 64-bit rotation seed, versioned field-based checkpoint, deterministic admission replay, and adversarial restore validation. The ordinary crawler path remains unchanged and the feature remains opt-in.

### Current decision boundary

The scheduler must only diversify among candidates that have already passed the ordinary eligibility and policy checks.

The following remain authoritative and must not be overridden by chaos-assisted tie-breaking:

- resource and worker eligibility;
- measured load, queue pressure and capacity;
- deadlines, priorities and explicit caller constraints;
- explicit affinity and placement requirements;
- hardware/backend capability checks and verified execution outcomes.

If there is no genuine tie, the ordinary decision path remains authoritative. Zero- and one-candidate requests retain their established behavior and do not advance the attractor state. A failed checkpoint restore must not corrupt a live context.

A replay is meaningful only when the caller preserves the relevant seed, checkpoint/version, candidate ordering and decision sequence. A replayed scheduling decision does not, by itself, reproduce wall-clock timing, network conditions, device behavior or a numerical result.

### Current descriptor and runtime-observation bridge

The native `chaos_descriptor` parser accepts bounded `chaos://v1/` workload descriptors. The heuristic adapter applies advisory preferences to a bounded candidate set while retaining baseline cost and caller-provided hard eligibility. `chaos_runtime_telemetry` validates versioned Overhauled observations (including actual reported backend, execution outcome, normalized costs and placement evidence). `chaos_live_scheduler` composes these pieces and applies caller-owned Lorenz state only within exact adjusted-cost tie groups. Candidate batches are capped at 256 and duplicate IDs or malformed completed observations are rejected.

This is an opt-in ranking API, not an activated global scheduler. YuKKi-OS still supplies eligibility and authoritative topology, and the caller still admits/places the selected worker. The shared schema and fixture establish consumer-side interoperability; a production Overhauled telemetry emitter and a concrete production admission call-site remain separate integration work. No automatic accelerator dispatch or measured workload benefit should be claimed until those stages and end-to-end benchmarks exist.

## 3. Where the scheduler fits in the ecosystem

- **YuKKi-OS** owns workload meaning, coordination, crawler policy, caller-facing Chaos Engine semantics and the control-plane decision context.
- **Overhauled** remains the separate broker/execution tier for local worker admission, CPU/NUMA placement and eligible CPU/GPU/NPU execution. The Chaos Scheduler does not replace broker admission or device selection.
- **The NUMA-aware crawler** may use the opt-in tie-break path for equivalent admission lanes. Its ordinary fetching and admission safeguards remain in force.
- **The production network-asset WASM HTTP crawler** remains a separate system with its own fetch, extraction and worker-processing boundaries.
- **Chaos Crawler** remains a separate research/data workflow. It can supply structured observations for experiments, but it is not interchangeable with the NUMA-aware crawler or the production HTTP/WASM crawler.

No raw crawler page, numerical payload or accelerator workload should be routed through a new path merely to exercise the Chaos Scheduler. Any future integration must use existing bounded interfaces and preserve the established ownership boundaries.

## 4. Future application domains

The domains below are hypotheses to investigate. None should be described as an implemented scheduler feature until a concrete integration, validation and measurement exist.

### 4.1 Distributed scientific experiments

**Potential use:** Diversify assignments among equivalent worker groups for independent parameter sweeps, simulation batches, Monte Carlo trials or repeated scientific jobs.

**Research hypothesis:** When multiple workers have equivalent eligibility and capacity, deterministic diversification may reduce persistent assignment bias or synchronized preference patterns without increasing tail latency.

**Evaluation:** Compare ordinary deterministic tie-breaking, round-robin and chaos-assisted tie-breaking using the same worker pool, workload, candidate sequence and resource limits. Measure assignment distribution, queue wait, throughput, tail latency, replay fidelity and scheduling overhead.

**Boundary:** The scheduler must not alter random seeds used by scientific algorithms, numerical initialization, reduction order or solver convergence. Scheduling replay and scientific-result reproducibility are separate concerns.

### 4.2 Heterogeneous CPU/GPU/NPU orchestration

**Potential use:** Where multiple execution lanes are already equivalent under capability, precision, memory and policy constraints, diversify selection among those eligible lanes.

**Research hypothesis:** Tie diversification may reduce repeated selection of the same equivalent lane and expose performance differences that a fixed tie policy would conceal.

**Evaluation:** Record requested and actual backend, queue delay, transfer cost, execution time, memory use, fallback, energy measurement provenance and result correctness. Compare only candidates that satisfy the same numerical and operational contract.

**Boundary:** Chaos must never make an unsupported accelerator eligible, force GPU/NPU execution, ignore data locality or displace a faster measured choice. Overhauled remains authoritative for broker-side backend selection and execution telemetry. CPU remains the correctness baseline where the workload requires it.

### 4.3 Anti-herding and synchronized distributed decisions

**Potential use:** Investigate whether deterministic, independently seeded caller contexts can reduce synchronized selection patterns when many agents make equivalent choices at similar times.

**Research hypothesis:** A controlled tie-break may reduce herd behavior compared with identical deterministic preference rules, while retaining replayability for each caller.

**Evaluation:** Use repeatable synthetic contention scenarios. Measure collision rate, queue concentration, fairness, starvation, tail latency and replay consistency across caller contexts. Vary seed assignment and candidate ordering explicitly.

**Boundary:** A seeded deterministic mechanism is not a substitute for coordination, leases, backpressure, admission limits or distributed consensus. Do not claim global de-synchronization without multi-node evidence.

### 4.4 Resilience engineering and adversarial scheduling tests

**Potential use:** Use replayable tie decisions to reproduce contention patterns, exercise rarely selected but eligible lanes and compare behavior under controlled workload pressure.

**Research hypothesis:** A stable sequence of equivalent-choice decisions can make scheduler stress scenarios easier to reproduce and compare across code changes.

**Evaluation:** Persist the seed, checkpoint version, candidate set/order, topology description and workload trace. Replay under identical conditions, then introduce controlled changes such as worker loss, capacity reduction or latency skew. Report which conditions are held constant and which are intentionally perturbed.

**Boundary:** Chaos-assisted tie-breaking is not a fault injector, security boundary or resilience guarantee. Fault injection must remain an explicit test mechanism with independent safety limits.

### 4.5 Digital twins and operational simulation

**Potential use:** Explore scheduling policies in bounded simulations of industrial systems, energy networks, transport systems or environmental monitoring pipelines where several execution destinations have equivalent eligibility.

**Research hypothesis:** Replayable diversification may help compare policy outcomes across identical simulated scenarios and expose sensitivity to tie policy.

**Evaluation:** Keep the simulator's physical model and input trace fixed while varying only the tie-breaking policy. Compare task completion, queueing, deadline misses, resource utilization and model calibration error.

**Boundary:** Simulation results are not field validation. Modeled power, energy or operational savings must be labeled as modeled, never presented as measured outcomes.

### 4.6 Multi-agent and autonomous experimentation

**Potential use:** Support reproducible exploration among equivalent experiment workers, analysis agents or orchestration lanes while preserving explicit resource and capability policy.

**Research hypothesis:** Independent caller-owned contexts may provide controlled variation between otherwise equivalent experiment assignments and make those assignments replayable.

**Evaluation:** Measure exploration coverage, duplicate work, convergence of the outer experiment process, resource cost and replay accuracy. Compare against fixed, round-robin and randomized baselines.

**Boundary:** The scheduler does not determine agent goals, grant permissions, validate scientific claims or authorize actions. Those remain application-level responsibilities.

### 4.7 NUMA and locality-policy research

**Potential use:** Study whether tie diversification among equivalent NUMA admission lanes reveals stable differences in queue behavior or workload completion.

**Research hypothesis:** Controlled variation can help distinguish a genuinely useful locality preference from an accidental benefit of a fixed tie order.

**Evaluation:** Preserve topology, affinity constraints and memory-placement evidence. Measure queue wait, remote-memory indicators where available, throughput, latency and placement verification. Repeat on the same host and disclose OS/backend limitations.

**Boundary:** A preferred NUMA node or logical affinity hint is not proof of physical placement. Chaos must not override placement constraints or claim locality that the relevant backend did not verify.

### 4.8 Security-analysis workload orchestration (Daybreak)

**Potential use:** Explore whether the ranking bridge can order otherwise-equivalent execution lanes for independent, bounded analysis jobs—for example repository components, isolated test batches, or repeatable scan stages—when the security platform has already established task dependencies, worker eligibility and resource limits.

**Research hypothesis:** Reproducible tie diversification may reduce persistent lane preference or improve coverage of equivalent workers without changing finding discovery, validation, severity, policy or remediation decisions.

**Evaluation:** Compare the existing Daybreak dispatch policy with fixed, round-robin and Chaos-assisted ranking on the same recorded task graph. Measure queue wait, task completion, p95/p99 latency, worker utilization, retries, resource ceilings, scan-result equivalence and replay fidelity. Keep security-tool versions, repository snapshots and scan configuration fixed.

**Boundary:** Daybreak remains the security-analysis and workflow authority. Chaos is, at most, an execution-lane ranking aid for equivalent eligible work; it is not a vulnerability scanner, attack-path analyzer, security orchestrator, trust boundary or decision-maker for findings. It must not reorder dependency-constrained stages, weaken isolation, alter scan coverage, or authorize actions. This is a proposed integration, not a current Daybreak feature.

### 4.9 Multivariate finance and environmental data experiments

**Potential use:** Use the separate Chaos Crawler data workflow to turn explicitly admitted, provenance-bearing financial, environmental or other time-series observations into bounded feature matrices and sparse numerical workloads. Examples include correlation/regime exploration, environmental sensor relationships, and cross-domain anomaly research.

**Research hypothesis:** The value to test is whether controlled, replayable assignment of equivalent preprocessing or solver workers improves experiment coverage or operational efficiency; the Chaos Engine does not itself discover causal relationships or establish that a signal is predictive.

**Evaluation:** Preserve source provenance, units, timestamps, sampling cadence, missing-value policy, normalization parameters and dataset digest. Compare numerical results against a CPU reference and evaluate scheduling separately from model/statistical validity. Use out-of-sample validation where predictive claims are made.

**Boundary:** Financial or environmental data acquisition is governed by an explicit source and dataset policy. Do not silently convert arbitrary fetched pages into numeric observations, treat correlation as causation, or present exploratory output as investment advice, scientific validation or operational forecast.

## 5. Cross-domain research questions

The most useful research questions are falsifiable:

1. Does chaos-assisted tie-breaking reduce assignment concentration relative to fixed tie policies when candidates are truly equivalent?
2. Does it improve coverage of eligible execution lanes without increasing p95/p99 latency or queue imbalance?
3. How much CPU time and state-management overhead does the tie-break add at realistic decision rates?
4. Can caller-owned checkpoints reproduce decisions across process restart and supported software versions?
5. Which replay inputs must be recorded to distinguish scheduler nondeterminism from changes in topology, candidate order or workload state?
6. Does diversification help under synchronized multi-worker contention, or does it merely redistribute the same bottleneck?
7. In heterogeneous execution, does any observed benefit survive accounting for data transfer, device warm-up, synchronization and fallback?
8. Can the effect be measured independently from the scheduler's existing load, capacity and locality policies?

A negative result is valuable. If fixed tie-breaking is faster, fairer or simpler for a workload, retain it.

## 6. Benchmark and experimental methodology

Every experiment should compare policies on the same workload trace and eligibility set.

### Baselines

At minimum compare:

- existing ordinary scheduler behavior;
- a fixed deterministic tie policy;
- round-robin among equivalent candidates;
- chaos-assisted tie-breaking;
- randomized selection only where it is useful as a research control, clearly separated from the deterministic scheduler feature.

### Required measurements

- decision count and tie frequency;
- per-candidate assignment count and distribution;
- scheduling CPU time and memory overhead;
- queue wait, service time, throughput and p50/p95/p99 latency;
- deadline misses, rejections, saturation and fallback;
- fairness/starvation indicators appropriate to the workload;
- replay success/failure and exact decision-sequence agreement;
- topology, candidate ordering and actual backend/placement evidence;
- energy or power only when measured with a documented method and suitable instrumentation.

Do not infer system-wide performance from a microbenchmark. Keep scheduler microbenchmarks, single-node workload tests, multi-node experiments and physical accelerator qualification as separate evidence classes.

### Reproducibility record

Retain at least:

- YuKKi-OS commit and build configuration;
- scheduler/checkpoint format version;
- caller seed and initial checkpoint;
- candidate identity and ordering for each decision;
- worker topology and eligibility/capacity snapshot;
- workload trace and input digest;
- OS, CPU, accelerator, driver and runtime details where relevant;
- benchmark command, repetition count and raw output;
- whether the run was simulated, virtualized or on physical hardware.

A deterministic replay claim applies to the scheduler decision sequence under the recorded inputs. It is not a claim that external execution timing or all application outputs are bit-for-bit reproducible.

## 7. Adoption criteria

An application should adopt chaos-assisted tie-breaking only when all of the following are true:

1. There are multiple candidates that are genuinely equivalent after ordinary policy checks.
2. The application has a clear reason to diversify those ties.
3. The caller can own and manage the scheduler context and its replay metadata.
4. The ordinary path remains available as a baseline and fallback.
5. Resource limits, deadlines, fairness and explicit placement remain authoritative.
6. A benchmark demonstrates a useful outcome without unacceptable overhead or tail-latency regression.
7. Operators can distinguish requested choices from actual execution and placement outcomes.

If these conditions are not met, use the existing scheduler policy without chaos-assisted tie-breaking.

## 8. Research roadmap

### Stage A — establish a reproducible baseline

- Document a small set of fixed candidate traces.
- Compare fixed, round-robin and chaos-assisted decisions.
- Verify caller-owned checkpoint save/restore and invalid-restore behavior.
- Report tie-only overhead separately from ordinary non-tie decisions.

**Exit:** reproducible decision traces and a transparent baseline report.

### Stage B — contention and anti-herding experiments

- Build deterministic multi-worker contention traces.
- Vary caller seeds and simultaneous decision patterns.
- Measure assignment concentration, queue wait, fairness and tail latency.
- Preserve a replay bundle for every scenario.

**Exit:** evidence showing when diversification helps, has no effect or makes outcomes worse.

### Stage C — domain-specific prototypes

Choose one workload domain at a time, such as scientific parameter sweeps or eligible heterogeneous execution lanes. Integrate through existing APIs and retain application-level policy ownership.

**Exit:** an opt-in prototype with measured benefit, explicit failure behavior and no regression to ordinary scheduling paths.

### Stage D — independent validation

Publish the traces, methodology, environment, raw measurements and limitations. Invite review from distributed-systems, scheduling and numerical-computing researchers.

**Exit:** results can be independently reproduced and the claims match the evidence.

This roadmap does not authorize a new scheduler subsystem, background chaos worker, new wire protocol or mandatory YuKKi-OS/Overhauled coupling.

## 9. Performance, safety and architecture invariants

Future work must preserve these invariants:

- chaos remains opt-in and tie-only;
- measured load, queue pressure, capacity and deadlines remain authoritative;
- explicit affinity, resource eligibility and verified placement are never overridden;
- caller-owned state remains isolated; avoid introducing a global mutable scheduler lock;
- ordinary crawler and non-chaos scheduling paths remain unchanged;
- no broker round trip, device discovery, matrix construction or network operation is added to the per-decision or per-URL hot path without separate evidence and explicit design review;
- replay format changes are versioned and invalid restores fail safely;
- scheduler diversification never changes mathematical inputs, solver semantics or correctness checks;
- benchmarks distinguish microbenchmark, simulation and physical-system evidence.

## 10. Non-goals and claims discipline

The Chaos Scheduler is not intended to:

- replace YuKKi-OS workload policy or Overhauled broker admission;
- override measured load or select an ineligible worker;
- guarantee better throughput, fairness, energy efficiency or resilience;
- act as a distributed consensus protocol or coordination service;
- replace fault injection, chaos engineering platforms or security testing;
- randomize scientific algorithms or numerical results;
- imply that every CPU/GPU/NPU candidate is interchangeable;
- provide durable distributed job execution or exactly-once semantics;
- claim physical NUMA placement from a scheduling hint;
- require the NUMA-aware crawler, production HTTP/WASM crawler and Chaos Crawler to become one system.

## 11. Related implementation and research documentation

- [YuKKi-OS README and release notes](../README.md)
- [Chaos Crawler distributed data-to-computation research](CHAOS_CRAWLER_RESEARCH.md)
- [Crawler subsystem boundaries](CRAWLER_SYSTEMS_BOUNDARIES.md)
- [Worker class policy](WORKER_CLASS_POLICY.md)
- [Overhauled interoperability](OVERHAULED_INTEROP.md)
- [YuKKi-OS PR #256 — per-worker chaos tie-breaking](https://github.com/rakshas-oss/YuKKi-OS/pull/256)
- [YuKKi-OS PR #257 — classical Chaos Engine hardening](https://github.com/rakshas-oss/YuKKi-OS/pull/257)
- [YuKKi-OS PR #259 — replayable caller-owned contexts](https://github.com/rakshas-oss/YuKKi-OS/pull/259)

**Research principle:** Use chaos to explore equivalent choices reproducibly, measure the outcome against ordinary policy, and keep the scheduler subordinate to correctness, capacity and explicit application intent.
