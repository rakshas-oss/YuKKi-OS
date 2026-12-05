# Empty-dataspace bootstrap

## Implementation status

The manifest-first path and opt-in registered sitemap/feed discovery are
implemented in `src/crawler_bootstrap.rs` and `src/crawler.rs`. The CLI
accepts `--seed-manifest FILE --discover-registered-sources`. Discovery stays
off unless this explicit flag is provided. The manifest-only bootstrap path is
available with `--seed-manifest FILE` alone.

The overall discovery pass stops after five minutes and each registered request
is limited to ten seconds. The parser accepts sitemap `<loc>`, RSS `<link>` text, and Atom `<link
href="...">` entries. It uses a bounded pull parser, rejects DTDs, never
resolves external entities, caps nesting at 32 and events at 200,000, and
deduplicates candidate strings. Each response is capped at 2 MiB and the
discovery pass at 8 MiB total. Candidate fan-out is capped at 10,000 URLs.

Every endpoint is fetched by the crawler's existing request client and policy
path: public-DNS validation and address pinning, robots checks, host pacing,
configured request timeout, no proxy, and no redirects. Only XML/RSS/Atom
content types are accepted. Relative links are resolved against the registered
endpoint, then re-normalized through the crawler and restricted to domains
declared by the manifest. Endpoint failures and parse failures are isolated;
manifest seeds survive and remain the fallback. No automatic retry is issued
during bootstrap, avoiding repeated load against a failing source.


and exposed by `yukki_crawl --seed-manifest FILE`. It enforces the 1 MiB
manifest limit, version 1 schema, 256-source limit, per-source allowlists,
16 discovery-endpoint limit, URL bounds, unique source IDs, and credential-free
HTTP/HTTPS URLs. Primary source URLs become crawl seeds; discovery endpoints
are validated metadata only and are not enqueued as pages.

If the manifest contains no sources and no command-line seeds, the CLI exits
cleanly without network access. If CLI `--allow-domain` values are supplied,
they must cover every domain declared by the manifest. If none are supplied,
the manifest's explicit source allowlists become the crawler allowlist; normal
public-address validation, DNS pinning, robots, redirect refusal, pacing, and
byte/time limits still apply.

Registered sitemap/feed fetching and XML/RSS/Atom parsing are **not yet
implemented**. Until that follow-up lands, the operational behavior is
manifest-only; the discovery endpoint fields are parsed and validated but
never fetched. This is intentional fail-closed behavior, not an implicit
open-web discovery mode.


This document defines the bounded bootstrap path for a crawler whose shared
dataspace has no usable records and whose frontier has no pending work. It
does not change the default `Crawler::crawl()` path.

## Operating modes

Bootstrap supports two source-discovery modes:

1. **Manifest mode**: read an operator-supplied seed manifest. This is the
   safe fallback and works without network-based source discovery.
2. **Manifest + registered-source discovery**: begin with the same manifest,
   then inspect sitemap and feed locations explicitly registered for each
   source. Discovery is limited to those registered origins and their
   declared discovery endpoints. It is not open-web search.

If discovery is disabled, unavailable, rejected by policy, or yields no
usable candidates, the run falls back to manifest-only behavior. An empty
manifest plus no registered sources is a valid empty bootstrap state; it
must not synthesize URLs or data.

## Manifest contract

The initial manifest format is JSON:

```json
{
  "version": 1,
  "sources": [
    {
      "id": "environmental-observations",
      "kind": "feed",
      "url": "https://data.example.org/observations.xml",
      "allowed_domains": ["data.example.org"],
      "discovery": {
        "sitemaps": [],
        "feeds": ["https://data.example.org/observations.xml"]
      }
    }
  ]
}
```

Supported source kinds are `web`, `sitemap`, `feed`, `api`, and
`dataset_manifest`. A source entry is declarative metadata; it does not
grant network authority. The crawler's existing URL normalization,
allowlist, public-address validation and DNS pinning, redirect policy,
robots evaluation, per-host pacing, request timeout, and byte limits remain
mandatory for every network request.

The manifest reader must enforce a maximum file size, source count, URL length,
discovery endpoint count, and allowed-domain count. Unknown manifest versions
and malformed entries fail closed. Duplicate source IDs and canonical URLs
are deduplicated deterministically.

## Discovery behavior

- Start with explicit manifest seeds.
- For each registered source, inspect only its explicitly configured sitemap
  and feed endpoints. A future convenience mode may probe conventional
  `/robots.txt` sitemap declarations, but only after the origin itself has
  passed the same network policy gate.
- Parse sitemap `<loc>` entries and RSS/Atom link entries with bounded
  response bytes, bounded candidate count, and bounded parser depth.
- Treat XML as untrusted input: disable DTDs and external entities; do not
  resolve external entities; reject malformed or oversized documents.
- Resolve relative feed links against the registered feed URL, then normalize
  and validate every candidate through the crawler's normal policy path.
- Do not follow a discovered candidate to a new origin unless that origin is
  independently present in the manifest allowlist.
- Do not execute scripts, fetch arbitrary API-provided URLs, or infer endpoints
  from page content.

A discovery adapter must use the same safe fetch primitive as ordinary crawler
requests. It must not introduce a second HTTP client that bypasses DNS pinning,
robots policy, redirect controls, or host pacing.

## Frontier recovery states

Keep three states distinct:

- `empty`: there are no accepted seeds, no pending leases, and no active
  workers.
- `temporarily_drained`: the queue is empty but leases remain active, or
  workers may still enqueue links.
- `exhausted`: all accepted work is terminal and no retry is eligible.

Only `empty` triggers bootstrap. `temporarily_drained` waits for active
leases using bounded backoff/notification; it must not launch another
bootstrap pass. `exhausted` may trigger one controlled refresh only when
the operator enables periodic refresh and the source refresh interval has
elapsed.

## Fallback and backoff

- Manifest seeds are admitted first and remain available if discovery fails.
- Discovery errors are isolated per source; one broken feed must not discard
  valid manifest seeds.
- If all discovery endpoints fail, record the failure and continue with
  manifest seeds.
- If no candidates are admitted, enter an idle state and wait for an explicit
  source update or configured refresh interval. Use capped exponential
  backoff with jitter; do not busy-poll the coordinator.
- A source/catalog revision or explicit operator trigger resets the backoff.
- Repeatedly rejected URLs are not retried as new seeds until the source
  revision changes or the configured cooldown expires.

## Bounded defaults and observability

Initial conservative defaults (subject to implementation constants and tests):

| Limit | Default |
|---|---:|
| Manifest file | 1 MiB |
| Sources per manifest | 256 |
| Discovery endpoints per source | 16 |
| Candidate URLs per bootstrap pass | 10,000 |
| Discovery response body | 2 MiB |
| Discovery request timeout | 10 s |
| Discovery retries per endpoint | 2 |
| Maximum backoff | 5 min |

Expose counters for manifest sources, discovery attempts, discovered
candidates, admitted candidates, duplicates, policy rejections, parse errors,
and fallback activations. Logs should identify source IDs and rejection
categories, not dump credentials or page contents.

## Distributed behavior

For remote operation, the seeder submits accepted canonical URLs to the
Overhauled bounded frontier. Workers do not independently perform bootstrap
discovery by default. This avoids every worker probing the same feed and
creating a thundering herd. A single elected/bootstrap-capable process owns
discovery; the coordinator's deduplication remains the final admission guard.

The coordinator must distinguish an empty frontier from a temporarily drained
frontier with outstanding leases. Worker-only processes must wait with bounded
backoff and stop cleanly when the coordinator reports exhaustion or the
operator cancels the run.

## Required tests

- Empty manifest and empty registry return a clean `empty` result.
- Manifest-only mode seeds correctly without making network requests.
- Discovery disabled or unavailable falls back to manifest seeds.
- Sitemap and RSS/Atom candidates are canonicalized and deduplicated.
- Relative feed links resolve only against the registered feed origin.
- Cross-origin candidates are rejected unless independently allowlisted.
- DTD/entity payloads, malformed XML, oversized documents, and excessive
  candidate counts fail closed.
- Private, loopback, link-local, and rebinding DNS targets are rejected by the
  same fetch-policy path as normal crawler requests.
- A temporarily drained frontier with active leases does not trigger bootstrap.
- Simultaneous workers do not run duplicate bootstrap passes.
- Source revision changes reset backoff and permit a bounded refresh.
- Local default crawling performs no bootstrap I/O or additional scheduler
  work unless bootstrap is explicitly enabled.
