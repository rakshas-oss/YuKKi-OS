# Browser failure history and signal bounds

The crawler browser keeps executable callback objects separate from diagnostics.
A closure, function pointer, JavaScript `Error`, stack, page body, URL, credential,
or captured runtime object must never be retained in run history.

## Native runtime history

`browser-runtime/src/failure_history.rs` provides a fixed 256-slot atomic ring.
Each slot is one `AtomicU64`; producers publish only a sequence number, a small
failure category, and a 16-bit code. Publication allocates nothing, takes no
mutex, and never waits. The consumer snapshots at most 256 compact records.
Concurrent readers may miss a slot being overwritten, but cannot observe a
partially written payload. Generation tags prevent a delayed producer from
replacing a newer record.

The ring intentionally overwrites old records when full. It is diagnostic
history, not a work queue and not a delivery guarantee. Critical fault reporting
must never be used as a control-flow dependency.

## Browser-side bounds

The browser-WASM utility applies independent limits:
- Gateway JSON response: 2 MiB, enforced while streaming.
- Browser WASM module: 4 MiB, enforced while streaming.
- Stream descriptors: 128; data-stream descriptors: 128.
- Chunk results: 8; observation results: no more than the requested limit (at
  most 128).
- Browser diagnostic metadata: latest 64 records, categorical fields only.

Malformed or oversized responses are rejected before DOM fan-out. Do not
increase these ceilings without corresponding gateway-side limits and
adversarial tests. A missing or incorrect Content-Length is not trusted.

## Signal and trap behavior

Native document-title signals are truncated to 512 UTF-8 bytes and coalesced
to at most one event per 100 ms process-wide. Rejected or coalesced signals
increment compact failure history. The crawler WASM panic handler traps
immediately rather than spinning until fuel exhaustion; the Wasmtime host must
classify the trap and attach it to the corresponding run ID.

## Remaining integration requirements

- Attach a monotonic run ID and sequence to every crawler IPC event before
  enabling cross-tab history presentation.
- Reject unknown IPC fields and enforce action-specific schemas at the native
  boundary; never treat a browser-provided run ID as authority.
- Keep browser callback closures scoped to the page lifecycle. Remove listeners
  and stop timers on disconnect/pagehide; never serialize or retain closures.
- Add end-to-end Wasmtime trap-to-run-history plumbing in the host runner. The
  current atomic ring is a native browser-runtime primitive and the browser
  JavaScript ring is local diagnostic metadata; neither is a substitute for
  host-side guest-trap classification.
- Run native concurrency tests, browser-WASM tests, crawler guest tests, and
  adversarial oversized-message/title-flood tests before merging.

No YKMC, BRK1/BRK2, NXR1, WSM1, or crawler wire identity is changed.
