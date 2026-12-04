# Distributed crawler frontier and worker scheduling

The crawler frontier is an opt-in coordination layer. It is not in the default Crawler::crawl() path. Normal crawling keeps its existing in-process VecDeque, URL HashSet, bounded JoinSet, page semaphore, per-domain request gate, NUMA admission lanes, DNS pinning, robots policy and WASM extraction. It does not acquire a frontier lock, call Overhauled, or serialize a page merely because the feature exists.

## Ownership

- **YuKKi-OS owns fetch authority.** Only the native YuKKi host resolves and pins DNS, checks public destinations, evaluates robots policy, enforces per-domain request pacing, performs HTTP/HTTPS requests, applies byte and timeout limits, and passes bounded document bytes to YCR1/YCE1.
- **Overhauled owns the shared lease coordinator when remote mode is used.** It holds the allowlisted frontier, deduplicates canonical URLs, grants short-lived fenced leases, applies coordinator-wide host assignment pacing, tracks retry attempts, and detects true frontier exhaustion.
- **Overhauled worker pools are an optional compute tier.** Native, already prepared work may be submitted to CrawlWorkerDispatchAdapter, which uses Overhauled's existing class-aware NUMA worker queues and process-wide admission budget. That adapter does not fetch URLs or receive raw HTML unless an application explicitly prepares and submits a bounded payload.

The crawl-fabric/1 lease record carries a canonical URL, depth, worker ID, attempt number and opaque lease token. Completion, failure and renewal require the current token and worker identity. Expired tokens are fenced and cannot complete work reassigned to another worker. Retry attempts and all pending, in-flight and unique-URL limits are bounded. This is at-least-once work leasing, not exactly-once execution: page processors with side effects must be idempotent and use the page/content digest as their deduplication key.

## Modes

### Existing single-worker mode

No change is required:

~~~sh
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ \
  --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm
~~~

### Multiple workers on one YuKKi host

Use the local bounded frontier:

~~~sh
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ \
  --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm \
  --fabric-workers 8 \
  --concurrency 8 \
  --max-pages 1000
~~~

Workers share one local URL set, lease table and byte counter. The configured page concurrency and total-page cap remain authoritative. This mode is process-local; it does not coordinate separate hosts.

### Multiple YuKKi hosts coordinated by Overhauled

Enable Overhauled's optional frontier endpoint and configure its crawl_frontier_httpd service. Give every YuKKi worker a TLS client certificate mapped by SHA-256 fingerprint to a tenant and worker ID. The client certificate file must contain the client certificate and private key; the CA file must trust the Overhauled server certificate.

~~~sh
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ \
  --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm \
  --coordinator-url https://crawl-coordinator.internal:19444 \
  --coordinator-identity /etc/yukki/crawl-client.pem \
  --coordinator-ca /etc/yukki/overhauled-ca.pem \
  --tenant tenant-a \
  --worker-id yukki-node-01 \
  --fabric-workers 8 \
  --concurrency 8 \
  --max-pages 1000
~~~

For a multi-host run, load all root seeds before starting workers. Run
one seeder command first:

~~~sh
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ \
  --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm \
  --coordinator-url https://crawl-coordinator.internal:19444 \
  --coordinator-identity /etc/yukki/crawl-client.pem \
  --coordinator-ca /etc/yukki/overhauled-ca.pem \
  --tenant tenant-a \
  --worker-id yukki-seeder-01 \
  --frontier-seed-only
~~~

Then start worker-only processes on each YuKKi node. They do not submit new
seeds, so no worker can mistake a not-yet-started peer's roots for a finished
crawl:

~~~sh
cargo run --release --bin yukki_crawl -- \
  --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm \
  --coordinator-url https://crawl-coordinator.internal:19444 \
  --coordinator-identity /etc/yukki/crawl-client.pem \
  --coordinator-ca /etc/yukki/overhauled-ca.pem \
  --tenant tenant-a \
  --worker-id yukki-node-01 \
  --frontier-worker-only \
  --fabric-workers 8 \
  --concurrency 8 \
  --max-pages 10000
~~~

Repeat the worker-only command on other YuKKi nodes with their own client
certificate and unique worker ID, using the same tenant/frontier and
equivalent allowlist, depth, host-delay and page-size policies. The
Overhauled service's configured max_unique_urls is the cluster-wide upper
bound on distinct URLs. Set it to no more than the intended global page cap.
Do not start several hosts with the same TLS certificate unless they
intentionally share one worker identity.

The Overhauled endpoint uses TLS 1.3 mutual authentication, a private server CA, and a SHA-256 fingerprint-to-tenant/worker binding. The HTTP header is checked against the certificate-derived tenant; it is not itself a credential. The API is separate from BRK1/BRK2 and the WASM artifact handoff endpoints. Do not expose the plaintext broker listener as the frontier transport.

## Limits and performance

- The default crawler path is unchanged. The scheduler is opt-in and imposes no extra fetch-path work on normal crawls.
- Local multi-worker mode shares the existing max_concurrency ceiling and the NUMA admission advisor. Remote mode uses one bounded page semaphore and NUMA advisor per YuKKi host; Overhauled's max_inflight bounds cluster-wide outstanding leases.
- A coordinator request is required to acquire, renew and complete/fail each remote lease. Remote mode therefore adds control-plane latency per page. It does not add a broker request, raw-HTML upload, or serialization step to the YuKKi fetch/extraction path. Use local mode or the default mode for single-host crawls where coordinator latency offers no benefit.
- The Overhauled frontier enforces per-host spacing between lease assignments. Each YuKKi process also retains its own per-host request gate. Because DNS, robots checks and network scheduling occur after a lease is granted, actual cross-host request start times can vary; this is a bounded scheduling heuristic, not a hard real-time rate shaper.
- Page and crawl byte limits are enforced on each YuKKi worker. The current remote API does not perform a network round-trip for every response chunk, so max_total_bytes is a per-worker-node budget, not an aggregate byte counter across all remote hosts. The coordinator's unique-URL and in-flight limits remain cluster-wide.
- The remote coordinator is currently in-memory. A process restart loses its frontier and active leases; it does not provide durable checkpoints or restart-safe exactly-once completion.
- The current distributed frontier mode cannot be combined with --execute-wasm; processor provenance and result sinks remain separately controlled by YuKKi-OS. Normal crawl_with_processor is unchanged.

## Failure and retry semantics

Network/HTTP 429 and 5xx errors, DNS failures and transient request setup errors are retryable within the configured attempt ceiling. Robots denial, invalid URL, unsupported content type, page-size violation and policy failures are permanent for that frontier item. A lease that expires without a terminal transition is requeued up to the attempt ceiling. The old worker's token is invalid after reassignment.

Do not treat a successful lease claim as permission to fetch. The normal YuKKi URL normalization, allowlist, DNS pinning, public-address filtering, robots evaluation, redirect refusal, pacing, request timeout and byte checks still run for every leased URL.

## Overhauled integration

Overhauled provides:
- nvlink::crawler::CrawlFrontier and CrawlFrontierHttpServer for the shared, bounded coordinator;
- the optional TLS 1.3 mTLS HTTP service for remote YuKKi workers;
- CrawlWorkerDispatchAdapter to claim prepared work and submit it to the existing ClassWorkerPool, preserving worker classes, NUMA-local queue routing and WorkerAdmissionBudget.

The native adapter's callback is application-supplied. It must not fetch URLs or interpret a lease as permission to bypass YuKKi crawler policy. Use Throughput for ordinary bounded transformations, RealtimeSpatial for deadline-bearing spatial work, and Inference only for supported inference profiles. A preferred NUMA node remains a scheduling hint, not a guarantee of memory locality or accelerator residency.

See Overhauled's distributed crawler frontier contract:
https://github.com/rakshas-oss/overhauled/blob/main/docs/CRAWL_FABRIC_V1.md
