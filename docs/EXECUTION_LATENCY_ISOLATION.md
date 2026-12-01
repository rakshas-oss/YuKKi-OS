# Execution latency isolation

## Purpose

Keep deployment, artifact validation and optional WASM processing from delaying
YuKKi-OS native scheduling, broker admission, crawler ingestion or browser event
delivery. These are soft-real-time isolation guarantees, not a hard-real-time
claim.

## YuKKi-OS handoff client

Production integrations should use
`HandoffSender::deploy_with_context` with
`DeadlineAwareHandoffTransport` and one `HandoffCallContext` for the
entire prepare → chunk transfer → activate sequence.

- The context uses a monotonic `Instant` deadline; it is not reset per chunk.
- The caller supplies a cloneable `HandoffCancellation` and can cancel from
  another task/thread.
- The transport must apply `context.remaining()` to connect/read/write waits,
  check cancellation between I/O operations, and stop retrying when the
  deadline expires.
- The sender checks cancellation/deadline before and after each transport
  operation and between chunks.
- The legacy `HandoffTransport` / `deploy` API remains source-compatible,
  but cannot bound an implementation that blocks indefinitely. New production
  adapters should implement the deadline-aware interface.

Rust cannot forcibly preempt a synchronous transport implementation that
ignores its context. Do not call deployment from a scheduler, reactor, crawler
fetch loop, or UI event thread. Run it on a bounded application-owned I/O task
pool. The transport must use actual socket deadlines and cancellation-aware
readiness; checking the clock only after a blocking call is insufficient.

## Release candidate 6.24.0

The deadline-aware handoff client is available through `HandoffSender::deploy_with_context` and `DeadlineAwareHandoffTransport`. This does not create a transport implementation: production adapters remain responsible for authenticated peer identity, finite socket connect/read/write deadlines, and cancellation-aware I/O. The legacy synchronous API remains source-compatible but cannot bound an indefinitely blocking transport.

## Existing crawler and processor isolation

Keep existing controls intact: bounded crawl event queues, bounded per-crawl
processor concurrency, input/output/memory/fuel ceilings, run budgets and
aggregate output limits. WASM fuel is an instruction budget, not a wall-clock
deadline. Processor work must remain off the crawler's network-fetch and
browser-event paths.

A queue reaching capacity must backpressure its producer or return an explicit
busy/limit result. It must not spawn unbounded tasks or silently allocate a
larger queue. Preserve ordinary untrusted stream ingestion independently of
executable-artifact trust.

## Failure semantics

- Expired deadline: return `DeadlineExceeded`; do not begin the next phase.
- Caller cancellation: return `Cancelled`; do not begin the next phase.
- Transport failure: return the transport error; caller may retry with a new
  deployment request and fresh nonces.
- Receiver rejection: return the signed rejection; do not send chunks.
- Missing/invalid receipt: do not report activation success.

Cancellation is cooperative. A transport that cannot interrupt a pending
system call must configure finite connect/read/write timeouts and close the
connection when cancellation is observed.

## Qualification

Required tests for deadline-aware transports:

1. Zero timeout rejected; expired deadline rejected before I/O.
2. Cancellation before prepare, during chunk transfer and before activation.
3. One overall deadline applies across many chunks; progress does not reset it.
4. Slow peer, stalled read/write and disconnected peer return within the
   configured socket deadline plus bounded scheduling tolerance.
5. A failed transfer never sends activation and never reports success.
6. Native scheduling and crawler event delivery remain responsive while
   deployment is saturated.

Run `cargo test --locked` and `cargo clippy --locked --all-targets -- -D warnings`
on the supported native toolchain. Do not weaken protocol or native regression
tests to make the new path pass.
