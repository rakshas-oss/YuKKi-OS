# NUMA topology and MPMC queue runtime

YuKKi-OS exposes two portable library primitives:

- `yukkios::numa::NumaTopology` discovers CPU/memory NUMA domains.
- `yukkios::mpmc::BoundedMpmc<T>` provides a bounded blocking MPMC queue.

## NUMA discovery

Linux reads node CPU lists and memory totals from /sys/devices/system/node.
Windows uses GetNumaHighestNodeNumber, GetNumaNodeProcessorMaskEx, and
GetNumaAvailableMemoryNodeEx. Other targets, including browser WASM, receive
an explicit portable one-domain fallback. The fallback does not claim the
physical host has only one NUMA node.

The result is a topology snapshot. This implementation does not pin threads,
bind allocations, or guarantee later placement. Callers should refresh the
snapshot when needed and handle discovery errors.

## MPMC queue

Create BoundedMpmc with a non-zero capacity and clone its handle across
producer and consumer threads. send and recv block under backpressure;
try_send and try_recv are non-blocking. close wakes blocked senders and
receivers, rejects future sends, and lets already queued items drain.

The implementation uses a mutex and condition variables, not a lock-free
ring. It prioritizes bounded memory, explicit shutdown, and auditable
correctness over lock-free progress. It is a correctness baseline, not yet
a tuned scheduler or NUMA-local work-stealing runtime.

## Parallel payload resolution

`SpatiotemporalPayloadResolver` has two distinct sequencing paths:

- `SequencePolicy::AllowAll` bypasses sequence-state locking and sends
  directly to the bounded destination queue.
- `SequencePolicy::RejectNonIncreasing` uses a short destination-map
  lookup followed by a mutex scoped to the individual source. Different
  sources targeting the same component can validate and enqueue concurrently,
  while frames from one source retain atomic check/enqueue/watermark semantics.

Strict per-source sequence tracking is bounded to 65,536 source entries per
route. This is a contention reduction, not a lock-free MPMC implementation:
the underlying bounded queue remains mutex/condition-variable based, and a
full queue does not advance the sequence watermark.

## Broker worker-class integration

The YuKKi topology snapshot and bounded MPMC queue remain independent library
primitives; the new broker directive does not silently wire either primitive
into the generic task-admission path. Instead, `worker_policy` can forward a
logical affinity key and optional preferred NUMA node to Overhauled through
optional BRK2 fields. Overhauled independently discovers the CPU topology
visible to its process and attempts worker-thread affinity on Linux. It returns
the NUMA node only when pinning succeeds.

The broker worker fabric now has isolated FIFO pools per worker class and
returns queue/service telemetry. It is not a lock-free work-stealing runtime,
does not bind allocations, and does not give browser WASM guests host NUMA
handles or direct host memory access. See [WORKER_CLASS_POLICY.md](WORKER_CLASS_POLICY.md)
for the YuKKi side of the boundary.



## Allocator-level placement boundary

YuKKi-OS remains the placement-policy owner and does not claim that its
crawler admission lanes allocate memory on their associated nodes. The
Windows `NumaTopology` API is a topology snapshot; it does not prove where a
payload page was allocated. macOS currently uses the explicit portable
fallback and does not advertise a NUMA node.

For BRK2 payload placement, YuKKi-OS sends intent only. Overhauled is the
allocator owner and returns the placement result after checking the actual
allocation. Its Windows backend allocates node-specific pages and verifies
each page's node with the Windows working-set API. Its macOS backend can
verify current residency with `mincore`, but has no node-selection or
page-to-node proof, so it returns fallback for `prefer` and rejects mandatory
node placement. YuKKi-OS must treat fallback/rejection/absent results
literally; CPU affinity and topology snapshots do not convert them to
`honored`.

This boundary is intentionally outside the Wasmtime runtime path. Crawler
module compilation, composition, instance creation and execution do not
construct or call the broker payload arena. Only an explicitly placed generic
BRK2 compute request can initialize that backend. Ordinary crawler and
Wasmtime requests retain their existing memory and execution paths.
