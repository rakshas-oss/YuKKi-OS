# Crawler platform page-memory backends

Status: merged in YuKKi-OS PR #250. Native Windows/MSVC and macOS page-memory workflow passed, as did the paired repository validation workflows for the implementation PR head.

## Ownership

YuKKi-OS owns crawler admission and the crawler document buffer. Overhauled owns the broker's explicit BRK2 request-payload arena. These are separate allocation domains: the crawler must not infer broker placement from its own buffer, and the broker must not claim placement for caller-owned crawler memory.

## Heuristic

The crawler keeps documents below 64 KiB in the ordinary Vec path. A response with a known larger content length uses a bounded platform mapping from the beginning. An unknown-length response starts with a vector and is promoted when the accumulated body crosses 64 KiB. Promotion copies the already received prefix once; subsequent HTTP chunks are copied directly into the page mapping.

The mapping is capped by CrawlerConfig max_page_bytes. The existing global crawl byte budget and page semaphore continue to bound aggregate retained work. Native allocations are owned by the page buffer and released after extraction and any explicitly enabled processor finish.

## Windows / MSVC

When the crawler NUMA advisor exposes multiple nodes, the active lane contributes an advisory receiver-local node ID. The page allocator tries VirtualAllocExNuma for that node; if the preference fails, it uses ordinary VirtualAlloc so the crawler can continue without losing the fetched document.

After the final body write, QueryWorkingSetEx checks every touched page. A page Valid bit must be set; NodeVerified is reported internally only when every page reports the requested node. If the query fails or any page is not resident, evidence is Unverified. If pages are resident but the observed node does not match the preference, evidence is only ResidentSnapshot. A successful allocation hint is never sufficient evidence by itself.

The Windows working-set Node field is six bits (0–63), and the verifier reads it from the documented PSAPI_WORKING_SET_EX_BLOCK layout. The check is point-in-time: it does not pin pages or prevent later OS migration/eviction. Each successful crawler page includes an optional serialized `page_memory` evidence object, distinguishing `portable_buffer`, `resident_snapshot`, `node_verified`, and `unverified` outcomes; failed fetches omit the field.

## macOS

The page buffer uses anonymous private mmap memory and obtains the runtime page size through sysconf(_SC_PAGESIZE). After the body is written, one mincore call snapshots residency for every touched page. The verifier reports only ResidentSnapshot; macOS does not expose a supported node-selection and page-to-node proof in this implementation. It must never report NUMA NodeVerified.

mincore is not a pinning API. A page can be reclaimed or its physical backing can change after the snapshot. The result must be treated as telemetry, not a durable placement guarantee.

## Fast path and failure behavior

- Small documents stay on Vec; Linux and other portable targets keep the existing vector path.
- The verifier runs once after the streamed body is complete, not per chunk and not in the URL admission loop.
- The page mapping remains alive while extraction and optional user-directed processing borrow the bytes; no second coalescing copy is introduced.
- Allocation or verification failure is non-fatal for crawler correctness. The page stays usable through the portable vector fallback or receives Unverified evidence; the crawler never turns a preference failure into data loss.
- Wasmtime compilation, Store creation, module composition, and guest memory remain independent. This does not place WASM linear memory, caller-owned datasets, broker payloads, accelerator staging, GPU VRAM, or NPU memory.

## Validation

The crawler-page-memory-backends workflow runs native Windows/MSVC and macOS tests. The tests assert exact byte preservation, bounded append behavior, safe fallback, Windows no-false-positive node reporting, and macOS residency-only semantics. CI completion is required before release qualification.
