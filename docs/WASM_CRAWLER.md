# YuKKi-OS WASM Crawler Fabric

> **Plain-language guide:** WebAssembly (WASM) is portable program code. HTTP retrieves web data; DNS finds addresses; the native host, not the guest, owns network decisions. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Scope

The crawler is an opt-in native CLI and library. YuKKi-OS owns URL discovery,
native HTTPS/HTTP fetching, host policy, robots.txt enforcement, byte budgets,
and report provenance. A no-std WebAssembly guest extracts a title and anchor
links from each fetched HTML document. The guest has no imported functions,
WASI, sockets, filesystem access, or credentials.

This is an initial vertical slice, not a general-purpose browser. It does not
execute JavaScript, render pages, solve CAPTCHAs, submit forms, or bypass
access controls. It fetches only HTML and XHTML responses and does not follow
HTTP redirects. JavaScript-rendered websites need an explicitly designed
browser integration rather than an implicit sandbox privilege.

## Network authority and worker boundary

Network access belongs to the native crawler host, not the YCR1 or YCE1 guest.
The host performs HTTP/HTTPS requests after applying the URL/domain allowlist,
DNS resolution and pinning, public-address checks, robots policy, redirect
refusal, per-host pacing, timeout and byte limits. YCR1 receives one bounded
HTML/XHTML document for extraction. YCE1 receives one bounded input buffer
selected by the operator. Both guest ABIs reject module imports and provide no
WASI, sockets, filesystem access, credentials or implicit HTTP client.

There is no general-purpose guest network request API in this crawler slice.
If a processor needs additional remote data, an application must fetch that
data in the host under an explicit policy and pass a bounded result to the
processor. Do not grant the worker unrestricted network access to make a
processor appear self-contained. The supervised OS worker paths add a second
containment layer; see [WASM worker containment](WASM_WORKER_CONTAINMENT.md).

The `CrawlerNumaAdvisor` controls admission locality only: it selects among
bounded logical per-node lanes while the global crawler semaphore remains the
hard concurrency ceiling. Linux memory-headroom sampling throttles new page
admission; it does not cancel in-flight work, pin Tokio threads, or bind
allocations to NUMA-local memory. This avoids adding a broker round-trip or
payload serialization to the crawler's local page path.

## Build the extraction guest

The guest is a separate standalone crate and is not linked into the native
host dependency graph:

~~~sh
rustup target add wasm32-unknown-unknown
cargo build --manifest-path crawler-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --release
~~~

The artifact is:

~~~text
crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm
~~~

The guest ABI is YCR1:

- Host calls alloc(input_length) and copies one bounded document into guest
  linear memory.
- Host calls process(pointer, length).
- Guest returns a packed 64-bit value containing output length and output
  pointer.
- Output contains the input byte count, extracted title, and bounded raw
  href attributes.
- Host validates every pointer, length, string and link count before use.

The runtime compiles the module once per extractor, instantiates an isolated
Store for each document, applies Wasmtime fuel and memory limits, and rejects
all module imports. The initial guest uses a bounded byte scanner for ordinary
HTML title and anchor tags; it is not a full HTML5 parser, does not decode
entities, and does not execute scripts. Only operator-provisioned guest
artifacts should be loaded.
A future signed-plugin policy can build on the existing artifact-signature
infrastructure; this initial crawler does not claim publisher verification.

## NUMA-assisted crawl scheduling

Native crawler page work now uses `CrawlerNumaAdvisor`. At crawler startup it
discovers the host topology through the existing `NumaTopology` API and
creates bounded admission lanes weighted by each node's logical CPU count.
Page tasks reserve the currently least-loaded lane before acquiring the global
page-concurrency permit. The global semaphore remains the hard upper bound;
per-domain pacing, robots policy, page/total byte limits and WASM fuel limits
are unchanged.

This scheduling layer does not pin Tokio tasks. The native page-buffer backend is a separate allocation path for large fetched documents: Windows can request an advisory lane node and verifies actual pages; macOS uses residency telemetry only. Ordinary Rust allocations and small crawler documents remain on the normal allocator. The lane
snapshot exposes active work and lane capacity for telemetry. On Linux, the scheduler samples `/proc/meminfo` before admitting another page batch and scales new task admission to 25%, 50%, 75% or 100% of configured concurrency according to available-memory headroom. It never cancels in-flight pages or raises the configured semaphore ceiling. If memory telemetry is unavailable (including non-Linux platforms), admission stays at the configured limit. Unsupported
platforms and discovery failures use the existing portable single-node
fallback without blocking crawler startup.

The design deliberately keeps the page data path in-process: no broker
round-trip or payload serialization is introduced by NUMA lane selection.
HTML extraction moves ownership of the fetched byte allocation into the
blocking extraction task and returns it with the extraction result, avoiding
a full-document clone at that boundary. NUMA-local buffer pools and OS thread affinity remain later stages: the
current topology snapshot does not bind allocations or guarantee Tokio worker
placement. Those features require platform-specific allocator/affinity support
and benchmark evidence before they should be enabled.

## Distributed crawl workers coordinated by Overhauled

The crawler can opt into a shared frontier hosted by Overhauled. The ordinary
`Crawler::crawl()` path remains unchanged and does not create a frontier
client, add a broker hop, or serialize page payloads. In distributed mode,
Overhauled coordinates URL leases while each YuKKi worker keeps all network
authority and page processing locally.

The boundary is deliberate:

- **Overhauled coordinator:** bounded pending/in-flight queues, atomic
  cross-worker URL deduplication, global hostname lease spacing, mTLS worker
  identity binding, lease renewal, completion, retry, and expiry fencing.
- **YuKKi worker:** seed/link normalization, allowed-domain checks, public DNS
  validation and pinning, robots policy, HTTP/HTTPS fetching, per-worker byte
  ceilings, NUMA-assisted admission, page-memory handling, and YCR1 WASM
  extraction.
- **Page data:** only URL metadata and lease records cross the coordinator API.
  Page HTML, extracted text, and WASM memory stay with the YuKKi worker.
  BRK1/BRK2 wire identities are not changed, and the frontier is not an
  authenticated replacement for the broker TCP listener.

Build the Overhauled coordinator with `ENABLE_CRAWL_FRONTIER_HTTP=ON` and
start `crawl_frontierd` with a TLS 1.3 server certificate, private key, client
CA, allowed domains, and one SHA-256 client-certificate fingerprint binding
per worker. Each binding names one tenant and one worker ID. Every YuKKi worker
uses its own client certificate/private key and the matching tenant/worker ID.

The CLI exposes these opt-in switches:

- `--coordinator-url https://frontier.example:19444`
- `--coordinator-identity worker-client.pem` (client certificate plus key)
- `--coordinator-ca frontier-server-ca.pem`
- `--tenant tenant-a --worker-id node-01`
- `--fabric-workers 8` (local worker tasks on this node)
- `--frontier-seed-only` to seed the shared frontier without starting workers
- `--frontier-worker-only` to work a frontier seeded by another process

A worker invocation can opt into local YCE1 processing with
`--execute-wasm`. The selected processor is compiled on that YuKKi node and
runs after a successful fetch, against that page's bounded raw HTML bytes.
Neither the page nor processor output is sent to Overhauled. Every worker that
should process pages must be given the same approved processor artifact and
matching execution settings; each node reports the processor SHA-256 in its
page records. The seeder should omit `--execute-wasm`: processing is a worker
responsibility.

A worker invocation is:

~~~sh
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm \
  --coordinator-url https://frontier.internal:19444 \
  --coordinator-identity node-01-client.pem \
  --coordinator-ca frontier-server-ca.pem \
  --tenant tenant-a --worker-id node-01 \
  --fabric-workers 8 --concurrency 8 --delay-ms 500 \
  --execute-wasm processors/normalize.wasm \
  --execution-output-dir crawl-execution-output \
  --execution-fuel 10000000
~~~

Run additional processes on other machines with their own mTLS identity. Use
the same allowed-domain list on every worker and on the coordinator. The
coordinator `--max-unique` value is the global unique-URL/page-attempt ceiling;
set it to the intended total crawl bound. `--max-pages` limits the records
returned by each worker process, not a global multi-node count. Each worker
also enforces its own `--max-total-bytes` budget; the current coordinator does
not claim a single aggregate download-byte budget across nodes.

The service uses the versioned `crawl-fabric/1` HTTPS contract. Enqueue batches
are at most eight URLs, pending and in-flight work is bounded, leases expire
and may be reassigned up to the configured attempt ceiling, and old lease
tokens cannot complete an assignment after reassignment. The default
coordinator lease is 30 seconds; YuKKi refreshes an active lease every 10
seconds. The coordinator applies shared hostname spacing at lease issue time;
the worker still applies its native per-domain request delay and robots rules.

Distributed coordination adds small mTLS control-plane calls for claims,
completions, and link batches. The HTTP connection is pooled and page bodies
are never transmitted to the coordinator. Keep `--delay-ms` and coordinator
`--delay-ms` aligned to avoid unnecessarily conservative scheduling. The
default local crawler path has none of this control-plane overhead.

The current remote frontier is in-memory. A coordinator restart loses pending
URLs and deduplication state; workers should reseed after restart. This is not
a crash-durable crawl queue. The distributed crawler and worker-side YCE1
integration is included in the v6.27.0 candidate; see the versioning guide for
tag and publication status. Frontier leases may be reassigned after expiry,
so page processing is at-least-once rather than exactly-once; processors should
be deterministic or tolerate repeated input. Output remains in each worker's
configured local sink. The YCE1 ceilings (1,024 runs, four concurrent
instances, and 64 MiB aggregate output) are shared among sibling tasks within
one worker process, but are not cluster-wide totals. Each additional worker
process has its own budgets. See Overhauled's
[frontier service contract](https://github.com/rakshas-oss/overhauled/blob/main/docs/CRAWL_FRONTIER.md)
for build, TLS identity and daemon configuration.

## Run a crawl

First choose domains that you are authorized to crawl. Every seed and
discovered link must belong to one of the explicitly allowed DNS domains or
their subdomains.

~~~sh
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ \
  --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm \
  --max-pages 100 \
  --depth 2 \
  --concurrency 8 \
  --delay-ms 500 \
  --output crawl-report.json
~~~

Repeat --seed and --allow-domain as required. The report is JSON with
per-page status, retrieval timestamp, byte count, SHA-256, extracted title,
normalized in-allowlist links, fetch/extraction timings and an aggregate
summary. Failed pages are retained as records with an error rather than
silently disappearing.

## Native browser crawler utility

The native Wry browser runtime exposes the crawler as a dedicated **Crawler**
utility tab. It does not replace the active page tab or inject results into a
website. Build the YCR1 guest as shown above, set `YUKKI_CRAWLER_WASM` to the
compiled guest path, and launch the native browser:

~~~sh
export YUKKI_CRAWLER_WASM="$PWD/crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm"
cargo run --manifest-path browser-runtime/Cargo.toml -- https://example.org/
~~~

In the utility tab, enter seed URLs and their allowed DNS domains. Domain
allowlisting is required; the UI may infer domain names from the seed URLs
when the allowlist field is empty, but users should review the resulting
allowlist before starting. The browser UI permits up to 16 seeds and 1,000
pages per run. The crawler's existing robots policy, DNS pinning, private
address rejection, redirect refusal, pacing, timeouts, concurrency and byte
budgets remain in force.

The utility receives a bounded event stream as each page finishes. Result
hyperlinks open a **YuKKi page summary in the last active main browsing tab**.
The summary contains the extracted title, a plain-text excerpt (up to 480
characters), source URL, fetch status/time, document size, content digest and
up to eight validated discovered links. Its **Open original HTML** hyperlink
navigates the same main tab to the remote source page. The Crawler utility tab
remains open for selecting other results.

The excerpt is derived from visible text in the fetched HTML; it is not an
AI-generated semantic summary. Raw HTML is not broadcast to the browser UI or
embedded in the summary page. The native host retains fetch authority and the
browser's top-level navigation policy still applies when a user opens a source
or discovered link. A bounded 16-record event queue backpressures the crawl
when the utility is not consuming updates. The browser feed sends at most
eight links per page event, each no longer than 1,024 bytes.

### Optional plug-and-play control-plane publishing

The Crawler utility exposes a single opt-in checkbox to publish numeric crawl
metrics for browser-WASM adoption. It reuses the native YuKKi node's existing
gateway configuration; users do not enter a second URL or bearer token.

The native browser uses `YUKKI_GATEWAY_TOKEN` and discovers the local address
from `YUKKI_GATEWAY_LISTEN`, then `YUKKI_GATEWAY_ENDPOINT`, falling back to
`127.0.0.1:7670`. Wildcard listen addresses are connected through loopback.
Remote publishing requires an HTTPS `YUKKI_GATEWAY_URL`. The browser process
must inherit the configured node environment. If the gateway is not configured
or reachable, local crawling continues and publishing reports a non-fatal
warning.

Published data uses the existing schema-v1 multivariate observation envelope
and the authenticated `POST /v1/data-streams/{source_id}/observations`
endpoint. One observation is emitted per completed page, in batches of 16,
with nine numeric dimensions: depth, HTTP status, document bytes, fetch
milliseconds, extraction milliseconds, link count, title character count,
preview character count, and failure flag. Missing HTTP status stays null.
HTML, URL, title, excerpts, and page content never enter the data stream.

The gateway's data-observation store is separate from YKMC media retention and
is bounded to 128 streams, 512 observations per stream, and 16,384 total
observations. It is currently node-local, in-memory retention; the new data
stream surface is not yet replicated over the peer mesh. The browser-WASM
workspace lists these data streams separately and validates selected records
in the Rust WASM core before presenting them.


## Execute user-selected processors over ingested data

Applications can opt in to a second, separate execution stage with
`yukkios::crawler_data_exec::CrawlerDataExecutor`. This is for user-directed
processing of crawler output (for example normalization, filtering, feature
extraction or transformation). It does **not** execute JavaScript, scripts,
WASM, or other instructions found inside crawled pages. Ingested page bytes
remain opaque input data.

The native `yukki_crawl` CLI now exposes this stage through the explicit
`--execute-wasm` option. When supplied, the selected processor is applied to
each successfully fetched page's raw HTML bytes. This is an opt-in operation:
omitting the option preserves the original fetch-and-extract-only behavior.
The CLI writes each processor result as a separate binary file and records the
processor/input/output SHA-256 digests, byte count, output reference, duration
and any per-page error in that page's JSON report record.

The Rust API exposes the same flow through
`Crawler::crawl_with_processor(seeds, processor, output_sink)`. Applications
must authenticate and authorize the user, choose the processor artifact, and
supply an output sink. The default stream gateway does not expose arbitrary
guest execution; an HTTP frontend must add authentication, authorization,
admission and audit controls before invoking this library API.

The YCE1 processor ABI requires three core-Wasm exports:

- `memory`: guest linear memory;
- `alloc(i32) -> i32`: reserve a guest input buffer;
- `execute(i32, i32) -> i64`: process the input and return a packed output
  descriptor (output length in the high 32 bits, output pointer in the low
  32 bits).

The host rejects all module imports, creates a fresh Store and instance for
each invocation, and validates all guest pointers and output lengths before
copying results. Defaults and hard ceilings are 4 MiB per module, 1 MiB input,
1 MiB output, 16 MiB guest memory and 10,000,000 fuel per call (hard maximum 1,000,000,000). A crawl is limited to 1,024 processor runs, four concurrent processor instances and 64 MiB of aggregate output. Fuel is an
instruction budget, not a wall-clock deadline. The processor has no WASI,
filesystem, sockets, credentials, or host callbacks.

A runnable byte-count example is included at
`examples/crawler-processors/byte-count.wat`. It returns the input size as an
8-byte little-endian integer. Compile and run it with:

~~~sh
wat2wasm examples/crawler-processors/byte-count.wat -o byte-count.wasm
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm \
  --execute-wasm byte-count.wasm \
  --execution-output-dir crawl-execution-output \
  --execution-fuel 10000000 \
  --output crawl-report.json
~~~

The output directory contains per-run `<run-id>-<page-url-sha256>-<output-sha256>.bin` files.
The JSON record's `execution.output_reference` identifies the corresponding
file; `processor_sha256` identifies the exact processor artifact. The byte
count example is illustrative, not a semantic HTML parser or production
feature extractor.

The application remains responsible for user authentication, processor
provenance/signature policy, job admission, rate limits, result retention,
cancellation and audit logging. Do not load a processor merely because a
crawled page references it. The executor is capability-free but is not a
substitute for process/container isolation against runtime or engine
vulnerabilities. Keep crawler network access and processor execution as
separate privileges.

## Default and hard limits

| Resource | Default | Hard/configuration limit |
|---|---:|---:|
| Concurrent fetch/extract jobs | 8 | 128 |
| Attempted pages | 100 | 10,000 |
| Link depth | 2 | 16 |
| HTML bytes per page | 1 MiB | 1 MiB (guest ABI) |
| Total bytes per crawl | 64 MiB | 512 MiB |
| Extracted links per page | 128 | 128 |
| Links stored by guest | 128 | 128 |
| Link length | — | 2,048 bytes |
| Title length | — | 256 bytes |
| WASM memory | — | 4 MiB |
| WASM fuel per document | 5,000,000 | operator-configured |
| Request timeout | 15 seconds | 120 seconds |
| Per-host request spacing | 500 ms | minimum 100 ms |
| robots.txt response | — | 64 KiB |

The crawl-wide byte budget is charged as response chunks arrive, including a
partial response that subsequently fails. This is intentionally conservative:
a failed request cannot be used to reclaim budget during the same crawl.

## Network and source safety

- Explicit DNS-domain allowlist; discovered links outside it are discarded.
- Only HTTP and HTTPS URLs; credentials and IP-literal URLs are rejected.
- DNS is resolved before requests. Any private, loopback, link-local,
  multicast, documentation, shared-address or other non-public answer rejects
  the host. Validated DNS answers are pinned into the per-host HTTP client to
  reduce DNS-rebinding risk.
- Proxy environment variables are disabled so the DNS pin applies to the
  actual destination.
- Redirects are not followed. This prevents redirect-based allowlist or
  private-network escapes; redirected pages must be separately reviewed and
  supplied as seeds.
- robots.txt is fetched and evaluated before page retrieval. Denied,
  unavailable, oversized or unsafe-to-evaluate robots responses fail closed.
  The parser supports user-agent groups, allow/disallow path prefixes,
  asterisk wildcards and dollar end anchors; operators should validate
  policies for sites with more advanced robots extensions.
- Per-host request spacing, bounded concurrency, request timeouts, page and
  crawl-wide byte ceilings prevent one source from consuming unbounded work.
- Only HTML/XHTML is accepted. No cookies, authentication, form submission,
  script execution, browser fingerprinting or access-control bypass is
  provided.

The crawler's DNS and URL controls reduce SSRF risk but are not a replacement
for network egress controls. Apply outbound firewall policy to the native host
so it can reach approved public HTTP/HTTPS destinations while metadata services
and private service networks remain unreachable. The WASM worker itself
continues to have no network permission.

Untrusted page text remains data. A page cannot install a WASM plugin or gain
artifact-publisher privileges by being crawled. Public stream ingestion and
untrusted-source availability remain independent from executable-artifact
authorization.

## Metriculation output

Each successful page record includes source URL, timestamp, content digest,
bytes, link count, fetch time and extraction time. The report aggregates pages
attempted/succeeded/failed, total bytes and links, and mean document/fetch/
extraction measurements.

This report is an initial in-memory crawl result written to one JSON file.
It is not a durable distributed crawl history or historical time-series
database, and it makes no claim of production-grade scheduler throughput.
Overhauled provides an opt-in in-memory cross-node lease frontier; durable
coordinator persistence, resumable checkpoints, full HTML5 parsing, richer
content-type discovery, canonicalization rules, and signed crawler plugins
remain follow-up work.

## Overhauled relationship

Overhauled v1.13.0 provides the optional C++17
`Overhauled::crawler_metrics` library (public header `crawler_metrics.h`).
It accepts normalized `PageObservation` values containing document bytes,
link count, fetch/extraction durations and HTTP status. Each worker or NUMA
shard can maintain its own fixed-memory `MetricAccumulator` and merge at a
barrier; the accumulator rejects counter overflow without partial mutation.
It reports counts, totals, min/max/mean/population-standard-deviation and
approximate P50/P95/P99 upper bounds from fixed 64-bucket base-2 histograms.

This is a separate CPU-side aggregation API. YuKKi-OS does not automatically
send page records or raw HTML to the broker; the caller must explicitly map
numeric observations into the library. It adds no BRK1/BRK2 operation and
does not dispatch reductions to GPU/NPU. Overhauled's optional mTLS HTTP services include the separate signed artifact
handoff endpoint and the opt-in crawl-frontier coordinator; neither proxies
crawler fetching nor gives guests network access. The percentile values are bucket upper bounds, not exact
quantiles. See Overhauled
[CRAWLER_METRICS.md](https://github.com/rakshas-oss/overhauled/blob/main/docs/CRAWLER_METRICS.md)
and [WASM handoff ingress](https://github.com/rakshas-oss/overhauled/blob/main/docs/WASM_HANDOFF_MTLS_HTTP.md).

## Tests and qualification

Run native tests and formatting:

~~~sh
cargo test --all-targets --locked
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
~~~

Build the guest:

~~~sh
cargo build --manifest-path crawler-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --release
~~~

Tests cover the YCR1 ABI, import rejection, input ceilings, robots matching,
public-IP filtering, configuration limits and summary calculations. Live
network crawling and production throughput must be qualified against a
controlled test server and explicitly authorized production domains.


## Optional chaos-assisted lane tie-breaking

The crawler can optionally use a per-thread Lorenz state from the native chaos
engine to choose among NUMA admission lanes whose normalized active-load scores
are exactly equal. It is disabled by default and is enabled explicitly through
`Crawler::set_chaos_tiebreaker_enabled(true)`.

The signal is not a load estimate, does not run in fetch/extraction/math loops,
and cannot override queue pressure, the global concurrency semaphore, or
NUMA locality scoring. The scheduler's state is caller-owned and thread-local;
the legacy process-global frame generator is not used. If the signal is
invalid, the deterministic per-thread rotation is used. The worker's rotation
seed is allocated once at thread initialization; no shared atomic increment
occurs on each tie. Keep it disabled unless benchmarks show improved
throughput or tail latency on the target workload. See
[CHAOS_ENGINE.md](CHAOS_ENGINE.md) for numerical bounds, compatibility
constraints and qualification guidance.
