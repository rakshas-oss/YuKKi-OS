# Browser failure history and signal bounds

The browser keeps executable callbacks separate from diagnostics. JavaScript DOM
listener closures remain attached only to their live page elements. Native and
browser diagnostics store bounded metadata only: run identifiers, sequence
numbers, event categories and numeric codes. They never retain callback objects,
function pointers, captured environments, JavaScript Error objects, stacks,
page bodies, URLs, credentials, or arbitrary error text.

## Native crawler run history

`browser-runtime/src/failure_history.rs` implements two independent bounded
multi-producer rings: 32 reserved critical slots for native panics and WASM
traps, and 256 ordinary slots for lifecycle, page-failure, rejection and
overflow events. Each slot uses atomic fields and a generation tag. A producer
claims a slot with one compare-exchange; it does not wait or spin. A delayed or
duplicate generation cannot replace a newer published record. Contended writes
are dropped and counted separately for critical and ordinary lanes, so an
ordinary signal flood cannot consume reserved fault capacity.

Each record has a monotonic sequence and a native-assigned crawl run ID. IDs are
not accepted from browser messages and are never used as execution authority.
The crawler host records run start/completion/failure, page-level extraction
failures, caught task panics and Wasmtime trap/fuel errors. The browser utility
shows the latest 64 diagnostic entries, de-duplicates repeated snapshots, and
displays lane-specific drop counts.

The history is in memory for the browser process. It is best-effort diagnostics,
not a durable audit log, not a control-flow dependency and not a guarantee that
every event survives saturation. Critical entries are prioritized when a
bounded UI batch is selected.

## Panic and lifecycle handling

The crawler guest panic handler traps immediately rather than spinning until the
Wasmtime fuel budget is consumed. The native process panic hook records a
metadata-only panic signal, setup unwinds are caught, task panics are captured
through Tokio join results, and WASM/fuel/trap failures are classified against
the active run ID. An RAII guard resets the crawler-running flag if the outer
worker exits unexpectedly and queues a final history refresh. Callback
closures are not moved into history.

Every page, status, publish and terminal crawler event is tagged with its
native run ID. The browser utility changes its active ID only on an explicit
run-start event and drops late events belonging to an earlier run. The
history-flush wake-up contains no page payload and is handled separately from
run-scoped data.

## IPC and event boundaries

Crawler utility IPC bodies remain capped at 16 KiB; toolbar IPC bodies remain
capped at 4 KiB. Both message structs reject unknown fields. Native validation
enforces action-specific field shapes, seed/domain counts, page limits, URL
sizes, summary field limits, hexadecimal digest shape (or an empty digest when
the page has no digest), and at most eight bounded links.

Before delivery to the WebView, crawler page event fields are UTF-8 safely
truncated, links are capped at eight, and the serialized event is rejected
above 16 KiB. Document-title signals are limited to 512 UTF-8 bytes and
coalesced to at most one event per 100 ms process-wide. The crawler utility
retains at most 200 result cards and 64 diagnostic rows; removing old result
cards also detaches their event listeners.

## Browser-WASM gateway bounds

The separate browser-WASM client enforces a 2 MiB streamed gateway JSON ceiling,
a 4 MiB streamed verifier module ceiling, no more than 512 response fragments,
at most 128 stream descriptors and 128 data-stream descriptors, at most eight
media chunks, and no more observations than the requested limit (up to 128).
The client fails closed when streaming response support is unavailable rather
than buffering an unbounded fallback body.

These limits defend the browser/DOM boundary against oversized or extraneous
signals and reduce amplification risk. They do not claim that an OOB exploit
was demonstrated; Rust/WASM pointer and fixed-buffer validation remains a
separate protection layer.

No YKMC, BRK1/BRK2, NXR1, WSM1, or crawler wire identity is changed.
