//! Bounded, polite public-web crawler backed by native async I/O and sandboxed WASM extraction.
//!
//! Network access stays in the host. The guest receives at most one bounded HTML
//! document and has no imports, WASI, sockets, filesystem, or secrets.

use crate::{
    crawler_bootstrap::{
        parse_discovery_xml, BootstrapDiscoveryReport, BootstrapManifest, MAX_DISCOVERY_CANDIDATES,
        MAX_DISCOVERY_ENDPOINTS_PER_MANIFEST, MAX_DISCOVERY_PASS_TIMEOUT,
        MAX_DISCOVERY_REQUEST_TIMEOUT, MAX_DISCOVERY_RESPONSE_BYTES, MAX_DISCOVERY_TOTAL_BYTES,
    },
    crawler_data_exec::CrawlerDataExecutor,
    crawler_fabric::{CrawlFabricError, CrawlFrontierApi},
    crawler_wasm::{CrawlerWasmError, WasmHtmlExtractor, MAX_CRAWLER_INPUT_BYTES},
    page_memory::PageBuffer,
};
use futures_util::StreamExt;
use reqwest::{header::CONTENT_TYPE, Client, ClientBuilder, StatusCode, Url};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use tokio::{
    net::lookup_host,
    sync::{Mutex, Semaphore},
    task::JoinSet,
    time::{sleep_until, Instant},
};

const MAX_ROBOTS_BYTES: usize = 64 * 1024;
const MAX_ALLOWED_DOMAINS: usize = 256;
const MAX_CRAWLER_EXECUTION_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_CRAWLER_PROCESSOR_RUNS: usize = 1_024;
const MAX_CRAWLER_PROCESSOR_CONCURRENCY: usize = 4;

#[derive(Debug, Clone)]
pub struct CrawlerConfig {
    /// Exact domains or their subdomains. An empty allowlist is rejected.
    pub allowed_domains: Vec<String>,
    pub user_agent: String,
    pub max_concurrency: usize,
    pub max_pages: usize,
    pub max_depth: usize,
    pub max_page_bytes: usize,
    pub max_total_bytes: usize,
    pub max_links_per_page: usize,
    pub per_domain_delay: Duration,
    pub request_timeout: Duration,
    pub wasm_fuel_per_call: u64,
}

impl Default for CrawlerConfig {
    fn default() -> Self {
        Self {
            allowed_domains: Vec::new(),
            user_agent: "YuKKiOSCrawler/0.1 (+respect robots.txt)".into(),
            max_concurrency: 8,
            max_pages: 100,
            max_depth: 2,
            max_page_bytes: MAX_CRAWLER_INPUT_BYTES,
            max_total_bytes: 64 * 1024 * 1024,
            max_links_per_page: 128,
            per_domain_delay: Duration::from_millis(500),
            request_timeout: Duration::from_secs(15),
            wasm_fuel_per_call: 5_000_000,
        }
    }
}

#[derive(Debug, Error)]
pub enum CrawlerError {
    #[error("invalid crawler configuration: {0}")]
    InvalidConfig(String),
    #[error("seed URL is not permitted: {0}")]
    InvalidSeed(String),
    #[error("DNS resolution failed for {host}: {message}")]
    Dns { host: String, message: String },
    #[error("host {0} resolved to a non-public address; request blocked")]
    NonPublicAddress(String),
    #[error("domain {0} is not in the crawler allowlist")]
    DomainNotAllowed(String),
    #[error("HTTP client construction failed: {0}")]
    HttpClient(String),
    #[error("request failed: {0}")]
    Request(String),
    #[error("robots.txt denied access or could not be safely evaluated")]
    RobotsDenied,
    #[error("per-page byte ceiling exceeded")]
    PageTooLarge,
    #[error("crawl-wide byte budget exceeded")]
    TotalBytesExceeded,
    #[error("WASM extraction failed: {0}")]
    Wasm(#[from] CrawlerWasmError),
    #[error("crawler frontier failed: {0}")]
    Fabric(#[from] CrawlFabricError),
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawledPage {
    pub url: String,
    pub depth: usize,
    pub status_code: Option<u16>,
    pub fetched_at_unix_ms: u128,
    pub document_bytes: u64,
    pub sha256: String,
    pub title: String,
    /// Plain-text preview for browser result summaries; never raw HTML.
    pub summary: String,
    pub links: Vec<String>,
    pub fetch_ms: f64,
    pub extraction_ms: f64,
    pub error: Option<String>,
    /// Allocator-level residency or placement evidence for the fetched document.
    /// This is an instantaneous snapshot, not a page-pinning guarantee.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_memory: Option<crate::page_memory::PageMemoryEvidence>,
    /// Present only when the caller explicitly enabled a data processor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<CrawlerExecutionRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawlerExecutionRecord {
    pub processor_sha256: String,
    pub input_sha256: String,
    pub output_sha256: Option<String>,
    pub output_bytes: Option<u64>,
    /// Caller-defined sink reference, never an implicit URL or broker address.
    pub output_reference: Option<String>,
    pub execution_ms: f64,
    pub error: Option<String>,
}

/// Application-owned persistence boundary for processor results.
/// Implementations should enforce their own filesystem/database quotas.
pub trait CrawlerExecutionOutputSink: Send + Sync {
    fn store(
        &self,
        page_key_sha256: &str,
        input_sha256: &str,
        output_sha256: &str,
        output: &[u8],
    ) -> Result<String, String>;
}

#[derive(Debug, Clone, Serialize)]
pub enum CrawlEvent {
    PageCompleted(Box<CrawledPage>),
    Finished(CrawlMetrics),
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawlMetrics {
    pub pages_attempted: usize,
    pub pages_succeeded: usize,
    pub pages_failed: usize,
    pub total_document_bytes: u64,
    pub total_links: u64,
    pub mean_document_bytes: f64,
    pub mean_fetch_ms: f64,
    pub mean_extraction_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawlReport {
    pub schema_version: u32,
    pub crawler_abi: &'static str,
    pub records: Vec<CrawledPage>,
    pub metrics: CrawlMetrics,
}

#[derive(Clone)]
pub struct Crawler {
    inner: Arc<CrawlerInner>,
}

struct CrawlerInner {
    config: CrawlerConfig,
    allowed_domains: Vec<String>,
    extractor: Arc<WasmHtmlExtractor>,
    clients: Mutex<HashMap<String, CachedClient>>,
    domain_gates: Mutex<HashMap<String, Arc<Mutex<Instant>>>>,
    robots: Mutex<HashMap<String, RobotsPolicy>>,
    page_slots: Arc<Semaphore>,
    numa_advisor: Arc<crate::crawler_numa::CrawlerNumaAdvisor>,
}

struct CachedClient {
    addresses: Vec<SocketAddr>,
    client: Client,
}

#[derive(Clone, Default)]
struct RobotsPolicy {
    deny_all: bool,
    rules: Vec<RobotsRule>,
}

#[derive(Clone)]
struct RobotsRule {
    allow: bool,
    pattern: String,
}

struct FetchPayload {
    status: u16,
    document_bytes: u64,
    extraction: crate::crawler_wasm::HtmlExtraction,
    sha256: String,
    fetch_ms: f64,
    extraction_ms: f64,
    document: PageBuffer,
}

#[derive(Clone)]
struct CrawlerExecution {
    processor: Arc<CrawlerDataExecutor>,
    output_sink: Arc<dyn CrawlerExecutionOutputSink>,
    output_budget: Arc<AtomicUsize>,
    run_budget: Arc<AtomicUsize>,
    slots: Arc<Semaphore>,
}

/// A reusable, operator-selected YCE1 processing stage.
///
/// Clone this value across sibling crawler workers so run, output and
/// concurrent-execution budgets remain shared within the worker process.
#[derive(Clone)]
pub struct CrawlerPageProcessor {
    execution: Arc<CrawlerExecution>,
}

impl CrawlerPageProcessor {
    pub fn new(
        processor: CrawlerDataExecutor,
        output_sink: Arc<dyn CrawlerExecutionOutputSink>,
    ) -> Self {
        Self {
            execution: Arc::new(CrawlerExecution {
                processor: Arc::new(processor),
                output_sink,
                output_budget: Arc::new(AtomicUsize::new(0)),
                run_budget: Arc::new(AtomicUsize::new(0)),
                slots: Arc::new(Semaphore::new(MAX_CRAWLER_PROCESSOR_CONCURRENCY)),
            }),
        }
    }

    /// SHA-256 of the exact operator-selected processor artifact.
    pub fn module_sha256(&self) -> &str {
        self.execution.processor.module_sha256()
    }
}

struct AbortTaskOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct CrawlPageAttemptReservation {
    budget: Arc<AtomicUsize>,
    committed: bool,
}

impl CrawlPageAttemptReservation {
    fn try_acquire(budget: Arc<AtomicUsize>, maximum: usize) -> Option<Self> {
        let mut current = budget.load(Ordering::Acquire);
        loop {
            if current >= maximum {
                return None;
            }
            match budget.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        budget,
                        committed: false,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for CrawlPageAttemptReservation {
    fn drop(&mut self) {
        if !self.committed {
            self.budget.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Crawler {
    pub fn new(config: CrawlerConfig, wasm_plugin: &[u8]) -> Result<Self, CrawlerError> {
        validate_config(&config)?;
        let allowed_domains = config
            .allowed_domains
            .iter()
            .map(|domain| {
                domain
                    .trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect::<Vec<_>>();
        let extractor = WasmHtmlExtractor::from_bytes(
            wasm_plugin,
            config.wasm_fuel_per_call,
            crate::crawler_wasm::MAX_CRAWLER_WASM_MEMORY_BYTES,
        )?;
        Ok(Self {
            inner: Arc::new(CrawlerInner {
                page_slots: Arc::new(Semaphore::new(config.max_concurrency)),
                numa_advisor: Arc::new(crate::crawler_numa::CrawlerNumaAdvisor::discover(
                    config.max_concurrency,
                )),
                config,
                allowed_domains,
                extractor: Arc::new(extractor),
                clients: Mutex::new(HashMap::new()),
                domain_gates: Mutex::new(HashMap::new()),
                robots: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Enable or disable the optional Lorenz tie-breaker for equally loaded
    /// NUMA admission lanes. Disabled by default. This never overrides measured
    /// lane load, explicit placement, or the global page semaphore.
    pub fn set_chaos_tiebreaker_enabled(&self, enabled: bool) {
        self.inner
            .numa_advisor
            .set_chaos_tiebreaker_enabled(enabled);
    }

    /// Return the crawler's canonical, allowlisted representation of a seed.
    /// This is useful when submitting seeds to an external lease coordinator:
    /// the coordinator receives a canonical URL, while DNS and fetch authority
    /// remain with this native YuKKi crawler.
    pub fn normalize_seed_url(&self, seed: &str) -> Result<String, CrawlerError> {
        let url = Url::parse(seed).map_err(|_| CrawlerError::InvalidSeed(seed.to_string()))?;
        self.normalize_url(url).map(|url| url.to_string())
    }

    /// Fetch explicitly registered sitemap/feed endpoints through the same
    /// pinned-DNS, robots-aware, redirect-free HTTP path used by page fetches.
    /// Discovery is an explicit bootstrap operation; ordinary `crawl()` does
    /// not call it or incur its network and parsing cost.
    pub async fn discover_registered_sources(
        &self,
        manifest: &BootstrapManifest,
    ) -> Result<BootstrapDiscoveryReport, CrawlerError> {
        manifest
            .validate()
            .map_err(|error| CrawlerError::InvalidConfig(error.to_string()))?;

        let mut report = BootstrapDiscoveryReport {
            seed_urls: manifest.seed_urls(),
            ..BootstrapDiscoveryReport::default()
        };
        let mut seen = report.seed_urls.iter().cloned().collect::<HashSet<_>>();
        let discovery_started = Instant::now();
        let discovery_bytes = AtomicUsize::new(0);
        let discovery_byte_limit = MAX_DISCOVERY_TOTAL_BYTES.min(self.inner.config.max_total_bytes);

        'sources: for source in &manifest.sources {
            for endpoint in source
                .discovery
                .sitemaps
                .iter()
                .chain(source.discovery.feeds.iter())
            {
                if discovery_started.elapsed() >= MAX_DISCOVERY_PASS_TIMEOUT {
                    report.timed_out = true;
                    break 'sources;
                }
                report.endpoints_attempted = report.endpoints_attempted.saturating_add(1);
                let endpoint_url = match Url::parse(endpoint) {
                    Ok(url) => match self.normalize_url(url) {
                        Ok(url) => url,
                        Err(_) => {
                            report.endpoint_failures = report.endpoint_failures.saturating_add(1);
                            continue;
                        }
                    },
                    Err(_) => {
                        report.endpoint_failures = report.endpoint_failures.saturating_add(1);
                        continue;
                    }
                };

                if report.endpoints_attempted > MAX_DISCOVERY_ENDPOINTS_PER_MANIFEST
                    || report.candidates_seen >= MAX_DISCOVERY_CANDIDATES
                    || discovery_bytes.load(Ordering::Acquire) >= discovery_byte_limit
                {
                    break 'sources;
                }
                let body = match tokio::time::timeout(
                    MAX_DISCOVERY_REQUEST_TIMEOUT,
                    self.fetch_discovery_document(
                        &endpoint_url,
                        &discovery_bytes,
                        discovery_byte_limit,
                    ),
                )
                .await
                {
                    Ok(Ok(body)) => body,
                    Ok(Err(_)) | Err(_) => {
                        report.endpoint_failures = report.endpoint_failures.saturating_add(1);
                        continue;
                    }
                };
                let candidates = match parse_discovery_xml(&body) {
                    Ok(candidates) => candidates,
                    Err(_) => {
                        report.parse_errors = report.parse_errors.saturating_add(1);
                        continue;
                    }
                };

                for candidate in candidates {
                    if report.candidates_seen >= MAX_DISCOVERY_CANDIDATES {
                        break 'sources;
                    }
                    report.candidates_seen = report.candidates_seen.saturating_add(1);
                    let resolved = match endpoint_url.join(&candidate) {
                        Ok(url) => url,
                        Err(_) => {
                            report.candidates_rejected =
                                report.candidates_rejected.saturating_add(1);
                            continue;
                        }
                    };
                    let host = resolved.host_str().unwrap_or_default();
                    if !source.allows_host(host) {
                        report.candidates_rejected = report.candidates_rejected.saturating_add(1);
                        continue;
                    }
                    let canonical = match self.normalize_url(resolved) {
                        Ok(url) => url.to_string(),
                        Err(_) => {
                            report.candidates_rejected =
                                report.candidates_rejected.saturating_add(1);
                            continue;
                        }
                    };
                    if seen.insert(canonical.clone()) {
                        if report.seed_urls.len() >= MAX_DISCOVERY_CANDIDATES {
                            report.candidates_rejected =
                                report.candidates_rejected.saturating_add(1);
                            continue;
                        }
                        report.seed_urls.push(canonical);
                        report.candidates_admitted = report.candidates_admitted.saturating_add(1);
                    } else {
                        report.duplicates = report.duplicates.saturating_add(1);
                    }
                }
            }
        }
        Ok(report)
    }

    async fn fetch_discovery_document(
        &self,
        url: &Url,
        discovery_bytes: &AtomicUsize,
        discovery_byte_limit: usize,
    ) -> Result<Vec<u8>, String> {
        let host = url
            .host_str()
            .ok_or_else(|| "discovery URL has no host".to_string())?
            .to_string();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| "discovery URL has no known port".to_string())?;
        let client = self
            .client_for(&host, port)
            .await
            .map_err(|error| error.to_string())?;
        let robots = self
            .robots_policy(url, &client)
            .await
            .map_err(|error| error.to_string())?;
        if robots.deny_all || !robots.is_allowed(url.path()) {
            return Err(CrawlerError::RobotsDenied.to_string());
        }

        self.throttle_domain(&host).await;
        let response = client
            .get(url.clone())
            .send()
            .await
            .map_err(|error| CrawlerError::Request(error.to_string()).to_string())?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!(
                "discovery endpoint returned HTTP {status}; redirects are not followed"
            ));
        }
        let media_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| "discovery endpoint omitted a valid Content-Type".to_string())?;
        if !matches!(
            media_type.as_str(),
            "application/xml"
                | "text/xml"
                | "application/rss+xml"
                | "application/atom+xml"
                | "application/rdf+xml"
                | "application/feed+xml"
        ) {
            return Err(format!("unsupported discovery content type: {media_type}"));
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_DISCOVERY_RESPONSE_BYTES as u64)
        {
            return Err("discovery response exceeds 2 MiB".into());
        }

        let mut body = Vec::with_capacity(
            response
                .content_length()
                .and_then(|length| usize::try_from(length).ok())
                .unwrap_or(8192)
                .min(MAX_DISCOVERY_RESPONSE_BYTES),
        );
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| error.to_string())?;
            if body.len().saturating_add(chunk.len()) > MAX_DISCOVERY_RESPONSE_BYTES {
                return Err("discovery response exceeds 2 MiB".into());
            }
            reserve_crawl_bytes(discovery_bytes, discovery_byte_limit, chunk.len())
                .map_err(|error| error.to_string())?;
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Crawl allowlisted domains without executing the fetched documents.
    pub async fn crawl(&self, seeds: &[String]) -> Result<CrawlReport, CrawlerError> {
        self.crawl_inner(seeds, None, None, true, None, None).await
    }

    /// Crawl and publish page results as each fetch completes.
    pub async fn crawl_with_events(
        &self,
        seeds: &[String],
        events: tokio::sync::mpsc::Sender<CrawlEvent>,
    ) -> Result<CrawlReport, CrawlerError> {
        self.crawl_inner(seeds, None, Some(events), true, None, None)
            .await
    }

    /// Crawl and explicitly run a caller-selected processor against each
    /// successfully fetched page's raw HTML bytes. Processor outputs are sent
    /// to the caller-owned sink and are not embedded in the JSON report.
    pub async fn crawl_with_processor(
        &self,
        seeds: &[String],
        processor: CrawlerDataExecutor,
        output_sink: Arc<dyn CrawlerExecutionOutputSink>,
    ) -> Result<CrawlReport, CrawlerError> {
        self.crawl_with_processor_context(seeds, CrawlerPageProcessor::new(processor, output_sink))
            .await
    }

    /// Crawl with a reusable processor context so sibling worker tasks share
    /// execution budgets rather than creating one set of limits per task.
    pub async fn crawl_with_processor_context(
        &self,
        seeds: &[String],
        processor: CrawlerPageProcessor,
    ) -> Result<CrawlReport, CrawlerError> {
        self.crawl_inner(seeds, Some(processor.execution), None, true, None, None)
            .await
    }

    /// Run one worker against an opt-in shared crawl frontier.
    ///
    /// This path is separate from `crawl()`: the ordinary single-worker
    /// crawler does not acquire frontier locks, allocate lease records, or
    /// change its fetch/extraction path. Multiple tasks can share one
    /// `CrawlerFabric` to coordinate bounded URL leases, deduplication,
    /// cross-worker per-host pacing, retries and a shared download-byte cap.
    ///
    /// The frontier is currently process-local. A future authenticated remote
    /// coordinator can expose the same lease contract to workers on other
    /// nodes; this method does not pretend an in-memory frontier is cross-host.
    pub async fn crawl_with_fabric<F: CrawlFrontierApi + Clone + 'static>(
        &self,
        fabric: &F,
        worker_id: &str,
        max_pages: usize,
    ) -> Result<CrawlReport, CrawlerError> {
        self.crawl_with_fabric_budget(fabric, worker_id, max_pages, Arc::new(AtomicUsize::new(0)))
            .await
    }

    /// Run a frontier worker while sharing a process-wide page-attempt ceiling
    /// with sibling worker tasks. Claim slots are reserved before asking the
    /// coordinator for work, so parallel workers cannot exceed max_pages.
    pub async fn crawl_with_fabric_budget<F: CrawlFrontierApi + Clone + 'static>(
        &self,
        fabric: &F,
        worker_id: &str,
        max_pages: usize,
        process_page_budget: Arc<AtomicUsize>,
    ) -> Result<CrawlReport, CrawlerError> {
        self.crawl_with_fabric_execution(fabric, worker_id, max_pages, process_page_budget, None)
            .await
    }

    /// Run a Frontier worker with an operator-selected YCE1 processor.
    /// Sibling tasks receive clones of one context and share its budgets.
    pub async fn crawl_with_fabric_processor_budget<F: CrawlFrontierApi + Clone + 'static>(
        &self,
        fabric: &F,
        worker_id: &str,
        max_pages: usize,
        process_page_budget: Arc<AtomicUsize>,
        processor: CrawlerPageProcessor,
    ) -> Result<CrawlReport, CrawlerError> {
        self.crawl_with_fabric_execution(
            fabric,
            worker_id,
            max_pages,
            process_page_budget,
            Some(processor.execution),
        )
        .await
    }

    async fn crawl_with_fabric_execution<F: CrawlFrontierApi + Clone + 'static>(
        &self,
        fabric: &F,
        worker_id: &str,
        max_pages: usize,
        process_page_budget: Arc<AtomicUsize>,
        execution: Option<Arc<CrawlerExecution>>,
    ) -> Result<CrawlReport, CrawlerError> {
        if max_pages == 0 || max_pages > 10_000 {
            return Err(CrawlerError::InvalidConfig(
                "fabric worker max_pages must be in 1..=10000".into(),
            ));
        }
        if !fabric.has_same_allowlist(&self.inner.allowed_domains) {
            return Err(CrawlerError::InvalidConfig(
                "crawler and shared frontier must use the same domain allowlist".into(),
            ));
        }
        if fabric.max_total_bytes() > self.inner.config.max_total_bytes {
            return Err(CrawlerError::InvalidConfig(
                "frontier byte budget cannot exceed the crawler byte budget".into(),
            ));
        }

        let shared_budget = fabric.download_budget();
        let mut records = Vec::new();
        loop {
            let Some(mut claim_slot) =
                CrawlPageAttemptReservation::try_acquire(process_page_budget.clone(), max_pages)
            else {
                break;
            };
            let lease = match fabric.claim(worker_id).await {
                Ok(Some(lease)) => {
                    claim_slot.commit();
                    lease
                }
                Ok(None) => break,
                Err(error) => return Err(error.into()),
            };

            let heartbeat_fabric = (*fabric).clone();
            let heartbeat_lease = lease.clone();
            let heartbeat_interval = fabric.lease_renew_interval();
            let heartbeat = AbortTaskOnDrop(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(heartbeat_interval).await;
                    if heartbeat_fabric.renew(&heartbeat_lease).await.is_err() {
                        break;
                    }
                }
            }));

            let report = self
                .crawl_inner(
                    std::slice::from_ref(&lease.url),
                    execution.clone(),
                    None,
                    false,
                    Some(shared_budget.clone()),
                    Some(fabric.max_total_bytes()),
                )
                .await;
            let mut page = match report {
                Ok(mut report) => match report.records.pop() {
                    Some(page) => page,
                    None => {
                        let _ = fabric.fail(&lease, false).await;
                        return Err(CrawlerError::InvalidConfig(
                            "leased page produced no crawl record".into(),
                        ));
                    }
                },
                Err(error) => {
                    let _ = fabric.fail(&lease, false).await;
                    return Err(error);
                }
            };

            page.depth = lease.depth;
            if page.error.is_none() {
                if lease.depth < fabric.max_depth() {
                    let links = page
                        .links
                        .iter()
                        .take(fabric.max_links_per_page())
                        .cloned()
                        .collect::<Vec<_>>();
                    // Send at most eight URLs per coordinator operation. A
                    // saturated bounded frontier stops further fan-out for
                    // this page rather than stalling all active workers.
                    for batch in links.chunks(8) {
                        match fabric.enqueue_batch(batch, lease.depth + 1).await {
                            Ok(_) => {}
                            Err(CrawlFabricError::UniqueUrlLimit | CrawlFabricError::QueueFull) => {
                                break
                            }
                            Err(error) => {
                                let _ = fabric.fail(&lease, false).await;
                                return Err(error.into());
                            }
                        }
                    }
                }
                fabric.complete(&lease).await?;
            } else {
                let retryable = retryable_fabric_failure(&page);
                fabric.fail(&lease, retryable).await?;
            }
            drop(heartbeat);
            records.push(page);
        }

        let metrics = summarize(&records);
        Ok(CrawlReport {
            schema_version: 1,
            crawler_abi: crate::crawler_wasm::CRAWLER_WASM_ABI,
            records,
            metrics,
        })
    }

    async fn crawl_inner(
        &self,
        seeds: &[String],
        execution: Option<Arc<CrawlerExecution>>,
        events: Option<tokio::sync::mpsc::Sender<CrawlEvent>>,
        expand_links: bool,
        shared_byte_budget: Option<Arc<AtomicUsize>>,
        shared_byte_limit: Option<usize>,
    ) -> Result<CrawlReport, CrawlerError> {
        if seeds.is_empty() {
            return Err(CrawlerError::InvalidConfig(
                "at least one --seed URL is required".into(),
            ));
        }
        let mut frontier = VecDeque::new();
        let mut seen = HashSet::new();
        for seed in seeds {
            let url = Url::parse(seed).map_err(|_| CrawlerError::InvalidSeed(seed.clone()))?;
            let normalized = self
                .normalize_url(url)
                .map_err(|_| CrawlerError::InvalidSeed(seed.clone()))?;
            if seen.insert(normalized.as_str().to_string()) {
                frontier.push_back((normalized, 0usize));
            }
        }

        let crawl_byte_budget = shared_byte_budget.unwrap_or_else(|| Arc::new(AtomicUsize::new(0)));
        let max_total_bytes = shared_byte_limit.unwrap_or(self.inner.config.max_total_bytes);
        let mut tasks = JoinSet::new();
        let mut records = Vec::new();
        while records.len() < self.inner.config.max_pages
            && (!frontier.is_empty() || !tasks.is_empty())
        {
            let admission_limit = self.inner.numa_advisor.recommended_concurrency();
            while tasks.len() < admission_limit
                && records.len() + tasks.len() < self.inner.config.max_pages
            {
                let Some((url, depth)) = frontier.pop_front() else {
                    break;
                };
                let crawler = self.clone();
                let crawl_byte_budget = crawl_byte_budget.clone();
                let execution = execution.clone();
                tasks.spawn(async move {
                    let record = crawler
                        .fetch_page(url, depth, crawl_byte_budget, max_total_bytes, execution)
                        .await;
                    (depth, record)
                });
            }

            let Some(joined) = tasks.join_next().await else {
                break;
            };
            let (depth, record) = match joined {
                Ok(value) => value,
                Err(_) => continue,
            };
            if let Some(sender) = &events {
                let mut browser_record = record.clone();
                browser_record.links.retain(|link| link.len() <= 1024);
                browser_record.links.truncate(8);
                let _ = sender
                    .send(CrawlEvent::PageCompleted(Box::new(browser_record)))
                    .await;
            }
            if expand_links && depth < self.inner.config.max_depth && record.error.is_none() {
                for link in &record.links {
                    if seen.len() >= self.inner.config.max_pages.saturating_mul(8) {
                        break;
                    }
                    if let Ok(url) = Url::parse(link) {
                        if let Ok(url) = self.normalize_url(url) {
                            if seen.insert(url.as_str().to_string()) {
                                frontier.push_back((url, depth + 1));
                            }
                        }
                    }
                }
            }
            records.push(record);
        }

        let metrics = summarize(&records);
        if let Some(sender) = &events {
            let _ = sender.send(CrawlEvent::Finished(metrics.clone())).await;
        }
        Ok(CrawlReport {
            schema_version: 1,
            crawler_abi: crate::crawler_wasm::CRAWLER_WASM_ABI,
            records,
            metrics,
        })
    }

    fn normalize_url(&self, mut url: Url) -> Result<Url, CrawlerError> {
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(CrawlerError::InvalidSeed(url.to_string()));
        }
        let host = url
            .host_str()
            .ok_or_else(|| CrawlerError::InvalidSeed(url.to_string()))?;
        if !self.domain_allowed(host) {
            return Err(CrawlerError::DomainNotAllowed(host.to_string()));
        }
        if host.parse::<IpAddr>().is_ok() {
            return Err(CrawlerError::InvalidSeed(
                "IP-literal URLs are not accepted; use an allowlisted DNS name".into(),
            ));
        }
        url.set_fragment(None);
        Ok(url)
    }

    fn domain_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.inner.allowed_domains.iter().any(|allowed| {
            host == *allowed
                || host
                    .strip_suffix(allowed)
                    .map(|prefix| prefix.ends_with('.'))
                    .unwrap_or(false)
        })
    }

    async fn fetch_page(
        &self,
        url: Url,
        depth: usize,
        crawl_byte_budget: Arc<AtomicUsize>,
        max_total_bytes: usize,
        execution: Option<Arc<CrawlerExecution>>,
    ) -> CrawledPage {
        // Reserve a topology-weighted NUMA lane before page work. The global
        // page semaphore remains the hard concurrency ceiling.
        let started = Instant::now();
        let url_text = url.as_str().to_string();
        let fetched_at_unix_ms = now_unix_ms();
        let mut record = CrawledPage {
            url: url_text,
            depth,
            status_code: None,
            fetched_at_unix_ms,
            document_bytes: 0,
            sha256: String::new(),
            title: String::new(),
            summary: String::new(),
            links: Vec::new(),
            fetch_ms: 0.0,
            extraction_ms: 0.0,
            error: None,
            page_memory: None,
            execution: None,
        };

        let permit = match self.inner.page_slots.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                record.error = Some("crawler is shutting down".into());
                return record;
            }
        };
        let numa_lane = self.inner.numa_advisor.acquire().await;
        let preferred_numa_node = numa_lane.placement_node_hint();
        let result = self
            .fetch_payload(
                &url,
                &crawl_byte_budget,
                preferred_numa_node,
                max_total_bytes,
            )
            .await;
        drop(permit);
        record.fetched_at_unix_ms = now_unix_ms();
        record.fetch_ms = started.elapsed().as_secs_f64() * 1000.0;
        match result {
            Ok(payload) => {
                record.status_code = Some(payload.status);
                record.document_bytes = payload.document_bytes;
                record.sha256 = payload.sha256.clone();
                record.title = payload.extraction.title;
                record.page_memory = Some(payload.document.evidence());
                record.summary = summarize_html_text(payload.document.as_slice());
                record.links = payload.extraction.links;
                record.fetch_ms = payload.fetch_ms;
                record.extraction_ms = payload.extraction_ms;
                if let Some(execution) = execution {
                    record.execution = Some(
                        execute_ingested_page(
                            execution,
                            hex_digest(record.url.as_bytes()),
                            payload.sha256,
                            payload.document,
                        )
                        .await,
                    );
                }
            }
            Err((status, error)) => {
                record.status_code = status;
                record.error = Some(error);
            }
        }
        record
    }

    async fn fetch_payload(
        &self,
        url: &Url,
        crawl_byte_budget: &AtomicUsize,
        preferred_numa_node: Option<u32>,
        max_total_bytes: usize,
    ) -> Result<FetchPayload, (Option<u16>, String)> {
        let host = url
            .host_str()
            .ok_or((None, "missing URL host".into()))?
            .to_string();
        let port = url
            .port_or_known_default()
            .ok_or((None, "unknown URL port".into()))?;
        let client = self
            .client_for(&host, port)
            .await
            .map_err(|error| (None, error.to_string()))?;

        let robots = self
            .robots_policy(url, &client)
            .await
            .map_err(|error| (None, error.to_string()))?;
        if robots.deny_all || !robots.is_allowed(url.path()) {
            return Err((None, CrawlerError::RobotsDenied.to_string()));
        }

        self.throttle_domain(&host).await;
        let fetch_started = Instant::now();
        let response = client
            .get(url.clone())
            .send()
            .await
            .map_err(|error| (None, CrawlerError::Request(error.to_string()).to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err((
                Some(status.as_u16()),
                format!("HTTP status {status}; redirects are not followed"),
            ));
        }
        if let Some(content_type) = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
        {
            let media_type = content_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if media_type != "text/html" && media_type != "application/xhtml+xml" {
                return Err((
                    Some(status.as_u16()),
                    format!("unsupported content type: {media_type}"),
                ));
            }
        } else {
            return Err((
                Some(status.as_u16()),
                "missing or invalid Content-Type".into(),
            ));
        }

        let expected_body_bytes = response
            .content_length()
            .and_then(|length| usize::try_from(length).ok());
        if response
            .content_length()
            .is_some_and(|length| length > self.inner.config.max_page_bytes as u64)
        {
            return Err((
                Some(status.as_u16()),
                CrawlerError::PageTooLarge.to_string(),
            ));
        }

        let mut body = PageBuffer::new(
            self.inner.config.max_page_bytes,
            expected_body_bytes,
            preferred_numa_node,
        )
        .map_err(|error| (Some(status.as_u16()), error.to_string()))?;
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| (Some(status.as_u16()), error.to_string()))?;
            if body.len().saturating_add(chunk.len()) > self.inner.config.max_page_bytes {
                return Err((
                    Some(status.as_u16()),
                    CrawlerError::PageTooLarge.to_string(),
                ));
            }
            reserve_crawl_bytes(crawl_byte_budget, max_total_bytes, chunk.len())
                .map_err(|error| (Some(status.as_u16()), error.to_string()))?;
            body.append(&chunk)
                .map_err(|error| (Some(status.as_u16()), error.to_string()))?;
        }
        body.verify_residency();
        let fetch_ms = fetch_started.elapsed().as_secs_f64() * 1000.0;
        let document_bytes = body.len() as u64;
        let sha256 = hex_digest(body.as_slice());
        let extraction_started = Instant::now();
        let extractor = self.inner.extractor.clone();
        // Move the fetched allocation into the blocking extraction task and
        // return it alongside the result. This avoids cloning the entire HTML
        // document merely to cross the spawn_blocking boundary.
        let (body, extraction) = tokio::task::spawn_blocking(move || {
            let extraction = extractor.extract(body.as_slice());
            (body, extraction)
        })
        .await
        .map_err(|error| (Some(status.as_u16()), error.to_string()))?;
        let extraction = extraction.map_err(|error| (Some(status.as_u16()), error.to_string()))?;
        let extraction_ms = extraction_started.elapsed().as_secs_f64() * 1000.0;

        let mut links = Vec::new();
        let mut unique = HashSet::new();
        for href in extraction
            .links
            .into_iter()
            .take(self.inner.config.max_links_per_page)
        {
            let candidate = match url.join(&href) {
                Ok(candidate) => candidate,
                Err(_) => continue,
            };
            let candidate = match self.normalize_url(candidate) {
                Ok(candidate) => candidate,
                Err(_) => continue,
            };
            if unique.insert(candidate.as_str().to_string()) {
                links.push(candidate.to_string());
            }
        }
        let extraction = crate::crawler_wasm::HtmlExtraction {
            document_bytes: extraction.document_bytes,
            title: extraction.title,
            links,
        };

        Ok(FetchPayload {
            status: status.as_u16(),
            document_bytes,
            extraction,
            sha256,
            fetch_ms,
            extraction_ms,
            document: body,
        })
    }

    async fn client_for(&self, host: &str, port: u16) -> Result<Client, CrawlerError> {
        let lookup = lookup_host(format!("{host}:{port}"))
            .await
            .map_err(|error| CrawlerError::Dns {
                host: host.into(),
                message: error.to_string(),
            })?;
        let mut addresses = lookup.collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() || addresses.iter().any(|address| !is_public_ip(address.ip())) {
            return Err(CrawlerError::NonPublicAddress(host.into()));
        }

        let key = format!("{host}:{port}");
        let mut cache = self.inner.clients.lock().await;
        if let Some(existing) = cache.get(&key) {
            if existing.addresses == addresses {
                return Ok(existing.client.clone());
            }
        }
        let client = ClientBuilder::new()
            .resolve_to_addrs(host, &addresses)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(self.inner.config.request_timeout)
            .timeout(self.inner.config.request_timeout)
            .user_agent(self.inner.config.user_agent.clone())
            .build()
            .map_err(|error| CrawlerError::HttpClient(error.to_string()))?;
        cache.insert(
            key,
            CachedClient {
                addresses,
                client: client.clone(),
            },
        );
        Ok(client)
    }

    async fn throttle_domain(&self, host: &str) {
        let gate = {
            let mut gates = self.inner.domain_gates.lock().await;
            gates
                .entry(host.to_ascii_lowercase())
                .or_insert_with(|| Arc::new(Mutex::new(Instant::now())))
                .clone()
        };
        let mut next_allowed = gate.lock().await;
        if *next_allowed > Instant::now() {
            sleep_until(*next_allowed).await;
        }
        *next_allowed = Instant::now() + self.inner.config.per_domain_delay;
    }

    async fn robots_policy(
        &self,
        url: &Url,
        client: &Client,
    ) -> Result<RobotsPolicy, CrawlerError> {
        let host = url
            .host_str()
            .ok_or_else(|| CrawlerError::InvalidSeed(url.to_string()))?;
        let key = format!(
            "{}://{}:{}",
            url.scheme(),
            host,
            url.port_or_known_default().unwrap_or(0)
        );
        if let Some(policy) = self.inner.robots.lock().await.get(&key).cloned() {
            return Ok(policy);
        }

        self.throttle_domain(host).await;
        // Concurrent page tasks may have queued behind the same domain gate
        // while the first task fetched robots.txt. Re-check after the gate so
        // only one robots request is sent per origin during this crawl.
        if let Some(policy) = self.inner.robots.lock().await.get(&key).cloned() {
            return Ok(policy);
        }
        let mut robots_url = url.clone();
        robots_url.set_path("/robots.txt");
        robots_url.set_query(None);
        robots_url.set_fragment(None);
        let policy = match client.get(robots_url).send().await {
            Ok(response)
                if response.status() == StatusCode::NOT_FOUND
                    || response.status() == StatusCode::GONE =>
            {
                RobotsPolicy::default()
            }
            Ok(response) if response.status().is_success() => {
                let mut bytes = Vec::new();
                let mut stream = response.bytes_stream();
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.map_err(|_| CrawlerError::RobotsDenied)?;
                    if bytes.len().saturating_add(chunk.len()) > MAX_ROBOTS_BYTES {
                        return Err(CrawlerError::RobotsDenied);
                    }
                    bytes.extend_from_slice(&chunk);
                }
                parse_robots(
                    &String::from_utf8_lossy(&bytes),
                    &self.inner.config.user_agent,
                )
            }
            _ => return Err(CrawlerError::RobotsDenied),
        };
        self.inner.robots.lock().await.insert(key, policy.clone());
        Ok(policy)
    }
}

impl RobotsPolicy {
    fn is_allowed(&self, path: &str) -> bool {
        if self.deny_all {
            return false;
        }
        let mut best: Option<(usize, bool)> = None;
        for rule in &self.rules {
            if robots_pattern_matches(&rule.pattern, path) {
                let specificity = rule.pattern.trim_end_matches('$').replace('*', "").len();
                if best
                    .map(|(len, allow)| {
                        specificity > len || (specificity == len && !rule.allow && allow)
                    })
                    .unwrap_or(true)
                {
                    best = Some((specificity, rule.allow));
                }
            }
        }
        best.map(|(_, allow)| allow).unwrap_or(true)
    }
}

fn retryable_fabric_failure(page: &CrawledPage) -> bool {
    matches!(page.status_code, Some(429) | Some(500..=599))
        || page.status_code.is_none()
            && page.error.as_deref().is_some_and(|error| {
                error.contains("request failed:")
                    || error.contains("DNS resolution failed")
                    || error.contains("HTTP client construction failed")
            })
}

fn parse_robots(text: &str, user_agent: &str) -> RobotsPolicy {
    let wanted = user_agent
        .split('/')
        .next()
        .unwrap_or(user_agent)
        .to_ascii_lowercase();
    let mut groups: Vec<(Vec<String>, Vec<RobotsRule>)> = Vec::new();
    let mut agents = Vec::new();
    let mut rules = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "user-agent" {
            if !agents.is_empty() && !rules.is_empty() {
                groups.push((std::mem::take(&mut agents), std::mem::take(&mut rules)));
            }
            agents.push(value.to_ascii_lowercase());
        } else if (name == "allow" || name == "disallow") && !value.is_empty() && !agents.is_empty()
        {
            rules.push(RobotsRule {
                allow: name == "allow",
                pattern: value.to_string(),
            });
        }
    }
    if !agents.is_empty() {
        groups.push((agents, rules));
    }

    let specific: Vec<_> = groups
        .iter()
        .filter(|(agents, _)| {
            agents
                .iter()
                .any(|agent| agent != "*" && wanted.contains(agent))
        })
        .collect();
    let selected = if specific.is_empty() {
        groups
            .iter()
            .filter(|(agents, _)| agents.iter().any(|agent| agent == "*"))
            .collect::<Vec<_>>()
    } else {
        specific
    };
    let selected_rules = selected
        .into_iter()
        .flat_map(|(_, rules)| rules.clone())
        .collect();
    RobotsPolicy {
        deny_all: false,
        rules: selected_rules,
    }
}

fn robots_pattern_matches(pattern: &str, path: &str) -> bool {
    let anchored = pattern.ends_with('$');
    let pattern = pattern.strip_suffix('$').unwrap_or(pattern);
    let parts = pattern.split('*').collect::<Vec<_>>();
    let mut cursor = 0usize;
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        let found = if index == 0 && !pattern.starts_with('*') {
            if path.starts_with(part) {
                Some(0)
            } else {
                None
            }
        } else {
            path.get(cursor..)
                .and_then(|rest| rest.find(part))
                .map(|offset| cursor + offset)
        };
        let Some(found) = found else {
            return false;
        };
        cursor = found + part.len();
    }
    if anchored {
        let last = parts.last().copied().unwrap_or("");
        path.ends_with(last) && cursor <= path.len()
    } else {
        true
    }
}

async fn execute_ingested_page(
    execution: Arc<CrawlerExecution>,
    page_key_sha256: String,
    input_sha256: String,
    document: PageBuffer,
) -> CrawlerExecutionRecord {
    let processor_sha256 = execution.processor.module_sha256().to_string();
    if execution
        .run_budget
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current
                .checked_add(1)
                .filter(|next| *next <= MAX_CRAWLER_PROCESSOR_RUNS)
        })
        .is_err()
    {
        return CrawlerExecutionRecord {
            processor_sha256,
            input_sha256,
            output_sha256: None,
            output_bytes: None,
            output_reference: None,
            execution_ms: 0.0,
            error: Some(format!(
                "crawl-wide processor run limit exceeded ({} runs)",
                MAX_CRAWLER_PROCESSOR_RUNS
            )),
        };
    }
    let _permit = match execution.slots.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(error) => {
            return CrawlerExecutionRecord {
                processor_sha256,
                input_sha256,
                output_sha256: None,
                output_bytes: None,
                output_reference: None,
                execution_ms: 0.0,
                error: Some(format!("processor admission failed: {error}")),
            };
        }
    };
    let started = Instant::now();
    let processor_for_task = execution.processor.clone();
    let processed =
        tokio::task::spawn_blocking(move || processor_for_task.execute(document.as_slice())).await;
    let execution_ms = started.elapsed().as_secs_f64() * 1000.0;

    let output = match processed {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => {
            return CrawlerExecutionRecord {
                processor_sha256,
                input_sha256,
                output_sha256: None,
                output_bytes: None,
                output_reference: None,
                execution_ms,
                error: Some(error.to_string()),
            };
        }
        Err(error) => {
            return CrawlerExecutionRecord {
                processor_sha256,
                input_sha256,
                output_sha256: None,
                output_bytes: None,
                output_reference: None,
                execution_ms,
                error: Some(format!("processor worker failed: {error}")),
            };
        }
    };

    if execution
        .output_budget
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current
                .checked_add(output.len())
                .filter(|next| *next <= MAX_CRAWLER_EXECUTION_OUTPUT_BYTES)
        })
        .is_err()
    {
        return CrawlerExecutionRecord {
            processor_sha256,
            input_sha256,
            output_sha256: None,
            output_bytes: None,
            output_reference: None,
            execution_ms,
            error: Some(format!(
                "crawl-wide processor output budget exceeded ({} bytes)",
                MAX_CRAWLER_EXECUTION_OUTPUT_BYTES
            )),
        };
    }

    let output_sha256 = hex_digest(&output);
    let output_bytes = output.len() as u64;
    let sink_for_task = execution.output_sink.clone();
    let input_for_task = input_sha256.clone();
    let output_digest_for_task = output_sha256.clone();
    let stored = tokio::task::spawn_blocking(move || {
        sink_for_task.store(
            &page_key_sha256,
            &input_for_task,
            &output_digest_for_task,
            &output,
        )
    })
    .await;
    let (output_reference, error) = match stored {
        Ok(Ok(reference)) => (Some(reference), None),
        Ok(Err(error)) => (None, Some(format!("output sink failed: {error}"))),
        Err(error) => (None, Some(format!("output sink worker failed: {error}"))),
    };

    CrawlerExecutionRecord {
        processor_sha256,
        input_sha256,
        output_sha256: Some(output_sha256),
        output_bytes: Some(output_bytes),
        output_reference,
        execution_ms,
        error,
    }
}

fn reserve_crawl_bytes(
    budget: &AtomicUsize,
    max_total_bytes: usize,
    bytes: usize,
) -> Result<(), CrawlerError> {
    budget
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current
                .checked_add(bytes)
                .filter(|next| *next <= max_total_bytes)
        })
        .map(|_| ())
        .map_err(|_| CrawlerError::TotalBytesExceeded)
}

fn validate_config(config: &CrawlerConfig) -> Result<(), CrawlerError> {
    if config.allowed_domains.is_empty() || config.allowed_domains.len() > MAX_ALLOWED_DOMAINS {
        return Err(CrawlerError::InvalidConfig(
            "provide 1..=256 allowed domains".into(),
        ));
    }
    if config.allowed_domains.iter().any(|domain| {
        let value = domain.trim().trim_start_matches('.');
        value.is_empty()
            || value.contains('/')
            || value.contains(':')
            || value.contains('*')
            || value.contains(' ')
    }) {
        return Err(CrawlerError::InvalidConfig(
            "allowed domains must be DNS names without schemes, ports or wildcards".into(),
        ));
    }
    if config.user_agent.trim().is_empty() || config.user_agent.len() > 256 {
        return Err(CrawlerError::InvalidConfig(
            "user-agent must be 1..=256 bytes".into(),
        ));
    }
    if !(1..=128).contains(&config.max_concurrency)
        || config.max_pages == 0
        || config.max_pages > 10_000
        || config.max_depth > 16
        || config.max_page_bytes == 0
        || config.max_page_bytes > MAX_CRAWLER_INPUT_BYTES
        || config.max_total_bytes < config.max_page_bytes
        || config.max_total_bytes > 512 * 1024 * 1024
        || config.max_links_per_page == 0
        || config.max_links_per_page > crate::crawler_wasm::MAX_EXTRACTED_LINKS
        || config.per_domain_delay < Duration::from_millis(100)
        || config.request_timeout < Duration::from_secs(1)
        || config.request_timeout > Duration::from_secs(120)
        || config.wasm_fuel_per_call == 0
    {
        return Err(CrawlerError::InvalidConfig(
            "one or more resource limits are outside their safe range".into(),
        ));
    }
    Ok(())
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (a == 255 && b == 255 && c == 255 && d == 255)
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }
    let segments = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segments[0] & 0xfe00 == 0xfc00)
        || (segments[0] & 0xffc0 == 0xfe80)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x2001 && segments[1] <= 0x01ff)
        || segments[0] == 0x2002
        || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0))
}

fn summarize_html_text(document: &[u8]) -> String {
    let source = String::from_utf8_lossy(document);
    let bytes = source.as_bytes();
    let mut output = String::with_capacity(512);
    let mut position = 0usize;
    let mut skipped_element: Option<&str> = None;

    while position < bytes.len() && output.len() < 2048 {
        if bytes[position] == b'<' {
            let Some(relative_end) = bytes[position..].iter().position(|byte| *byte == b'>') else {
                break;
            };
            let end = position + relative_end;
            let raw_tag = source[position + 1..end].trim();
            let closing = raw_tag.starts_with('/');
            let name = raw_tag
                .trim_start_matches('/')
                .trim_start()
                .split(|character: char| {
                    character.is_ascii_whitespace() || character == '/' || character == '>'
                })
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if closing {
                if skipped_element == Some(name.as_str()) {
                    skipped_element = None;
                }
            } else if matches!(
                name.as_str(),
                "script" | "style" | "noscript" | "template" | "svg"
            ) {
                skipped_element = Some(match name.as_str() {
                    "script" => "script",
                    "style" => "style",
                    "noscript" => "noscript",
                    "template" => "template",
                    _ => "svg",
                });
            }
            position = end.saturating_add(1);
        } else {
            let end = bytes[position..]
                .iter()
                .position(|byte| *byte == b'<')
                .map(|relative| position + relative)
                .unwrap_or(bytes.len());
            if skipped_element.is_none() {
                output.push_str(&source[position..end]);
                output.push(' ');
            }
            position = end;
        }
    }

    let normalized = output
        .replace("&nbsp;", " ")
        .replace("&#160;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    let compact = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    compact.chars().take(480).collect()
}

/// Merge worker-local reports from one shared crawl frontier.
pub fn merge_crawl_reports(reports: impl IntoIterator<Item = CrawlReport>) -> CrawlReport {
    let mut records = Vec::new();
    for mut report in reports {
        records.append(&mut report.records);
    }
    let metrics = summarize(&records);
    CrawlReport {
        schema_version: 1,
        crawler_abi: crate::crawler_wasm::CRAWLER_WASM_ABI,
        records,
        metrics,
    }
}

fn summarize(records: &[CrawledPage]) -> CrawlMetrics {
    let succeeded = records
        .iter()
        .filter(|record| record.error.is_none())
        .collect::<Vec<_>>();
    let pages_succeeded = succeeded.len();
    let total_document_bytes = succeeded.iter().map(|record| record.document_bytes).sum();
    let total_links = succeeded
        .iter()
        .map(|record| record.links.len() as u64)
        .sum();
    let mean = |values: Vec<f64>| {
        if values.is_empty() {
            0.0
        } else {
            values.iter().sum::<f64>() / values.len() as f64
        }
    };
    CrawlMetrics {
        pages_attempted: records.len(),
        pages_succeeded,
        pages_failed: records.len().saturating_sub(pages_succeeded),
        total_document_bytes,
        total_links,
        mean_document_bytes: if pages_succeeded == 0 {
            0.0
        } else {
            total_document_bytes as f64 / pages_succeeded as f64
        },
        mean_fetch_ms: mean(succeeded.iter().map(|record| record.fetch_ms).collect()),
        mean_extraction_ms: mean(
            succeeded
                .iter()
                .map(|record| record.extraction_ms)
                .collect(),
        ),
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut result = String::with_capacity(digest.len() * 2);
    for byte in digest {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct CapturedOutput {
        page_key_sha256: String,
        input_sha256: String,
        output_sha256: String,
        output: Vec<u8>,
    }

    #[derive(Default)]
    struct CapturingOutputSink(std::sync::Mutex<Option<CapturedOutput>>);

    impl CrawlerExecutionOutputSink for CapturingOutputSink {
        fn store(
            &self,
            page_key_sha256: &str,
            input_sha256: &str,
            output_sha256: &str,
            output: &[u8],
        ) -> Result<String, String> {
            let mut captured = self.0.lock().map_err(|error| error.to_string())?;
            *captured = Some(CapturedOutput {
                page_key_sha256: page_key_sha256.to_string(),
                input_sha256: input_sha256.to_string(),
                output_sha256: output_sha256.to_string(),
                output: output.to_vec(),
            });
            Ok("processed.bin".into())
        }
    }

    #[test]
    fn shared_page_attempt_reservation_enforces_process_limit() {
        let budget = Arc::new(AtomicUsize::new(0));
        let first = CrawlPageAttemptReservation::try_acquire(budget.clone(), 2).unwrap();
        assert_eq!(budget.load(Ordering::Acquire), 1);
        let mut second = CrawlPageAttemptReservation::try_acquire(budget.clone(), 2).unwrap();
        assert_eq!(budget.load(Ordering::Acquire), 2);
        let rejected = CrawlPageAttemptReservation::try_acquire(budget.clone(), 2);
        assert!(rejected.is_none());
        assert_eq!(budget.load(Ordering::Acquire), 2);

        drop(first);
        assert_eq!(budget.load(Ordering::Acquire), 1);
        let third = CrawlPageAttemptReservation::try_acquire(budget.clone(), 2).unwrap();
        drop(third);
        assert_eq!(budget.load(Ordering::Acquire), 1);

        // A committed page attempt is retained after the lease loop iteration
        // ends, so sibling workers share a hard process-wide ceiling.
        second.commit();
        drop(second);
        assert_eq!(budget.load(Ordering::Acquire), 1);
        assert!(CrawlPageAttemptReservation::try_acquire(budget.clone(), 2).is_some());
    }

    #[tokio::test]
    async fn crawler_processor_path_persists_bounded_page_result() {
        let wasm = wat::parse_str(include_str!(
            "../examples/crawler-processors/byte-count.wat"
        ))
        .unwrap();
        let processor = Arc::new(CrawlerDataExecutor::with_defaults(&wasm).unwrap());
        let sink = Arc::new(CapturingOutputSink::default());
        let input = b"<html>hello</html>".to_vec();
        let input_sha256 = hex_digest(&input);
        let execution_context = Arc::new(CrawlerExecution {
            processor: processor.clone(),
            output_sink: sink.clone(),
            output_budget: Arc::new(AtomicUsize::new(0)),
            run_budget: Arc::new(AtomicUsize::new(0)),
            slots: Arc::new(Semaphore::new(1)),
        });
        let execution = execute_ingested_page(
            execution_context,
            "a".repeat(64),
            input_sha256.clone(),
            input.into(),
        )
        .await;

        assert!(execution.error.is_none());
        assert_eq!(execution.processor_sha256, processor.module_sha256());
        assert_eq!(execution.input_sha256, input_sha256);
        assert_eq!(execution.output_reference.as_deref(), Some("processed.bin"));
        assert_eq!(execution.output_bytes, Some(8));
        let captured = sink.0.lock().unwrap().take().unwrap();
        assert_eq!(captured.page_key_sha256, "a".repeat(64));
        assert_eq!(captured.input_sha256, input_sha256);
        assert_eq!(captured.output_sha256, execution.output_sha256.unwrap());
        assert_eq!(u64::from_le_bytes(captured.output.try_into().unwrap()), 18);
    }

    #[test]
    fn processor_context_clones_share_all_worker_process_budgets() {
        let wasm = wat::parse_str(include_str!(
            "../examples/crawler-processors/byte-count.wat"
        ))
        .unwrap();
        let executor = CrawlerDataExecutor::with_defaults(&wasm).unwrap();
        let sink = Arc::new(CapturingOutputSink::default());
        let processor = CrawlerPageProcessor::new(executor, sink);
        let sibling = processor.clone();

        assert!(Arc::ptr_eq(&processor.execution, &sibling.execution));
        assert!(Arc::ptr_eq(
            &processor.execution.run_budget,
            &sibling.execution.run_budget
        ));
        assert!(Arc::ptr_eq(
            &processor.execution.output_budget,
            &sibling.execution.output_budget
        ));
        assert!(Arc::ptr_eq(
            &processor.execution.slots,
            &sibling.execution.slots
        ));
        assert_eq!(processor.module_sha256(), sibling.module_sha256());
        assert_eq!(
            processor.execution.slots.available_permits(),
            MAX_CRAWLER_PROCESSOR_CONCURRENCY
        );
    }

    #[test]
    fn html_summary_is_plain_text_and_excludes_script_and_style_content() {
        let summary = summarize_html_text(
            br#"<html><head><style>private-style</style></head><body><h1>Hello</h1><p>Useful &amp; safe text.</p><script>secret()</script></body></html>"#,
        );
        assert_eq!(summary, "Hello Useful & safe text.");
        assert!(!summary.contains("secret"));
        assert!(!summary.contains("private-style"));
    }

    #[test]
    fn robots_longest_match_and_allow_override() {
        let policy = parse_robots(
            "User-agent: *\nDisallow: /private\nAllow: /private/public\n",
            "YuKKiOSCrawler/0.1",
        );
        assert!(!policy.is_allowed("/private/account"));
        assert!(policy.is_allowed("/private/public/page"));
        assert!(policy.is_allowed("/public"));
    }

    #[test]
    fn robots_wildcards_and_end_anchor_are_supported() {
        let policy = parse_robots("User-agent: *\nDisallow: /*.pdf$\n", "YuKKiOSCrawler/0.1");
        assert!(!policy.is_allowed("/docs/report.pdf"));
        assert!(policy.is_allowed("/docs/report.pdf?download=1"));
    }

    #[test]
    fn private_and_special_addresses_are_rejected() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "192.0.2.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(
                !is_public_ip(ip.parse().unwrap()),
                "{ip} should be rejected"
            );
        }
        assert!(is_public_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn config_rejects_empty_allowlist_and_excessive_limits() {
        assert!(validate_config(&CrawlerConfig::default()).is_err());
        let mut config = CrawlerConfig::default();
        config.allowed_domains.push("example.com".into());
        config.max_concurrency = 129;
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn crawl_byte_budgets_are_independent_between_crawls() {
        let first_crawl = AtomicUsize::new(0);
        let second_crawl = AtomicUsize::new(0);
        assert!(reserve_crawl_bytes(&first_crawl, 10, 8).is_ok());
        assert!(matches!(
            reserve_crawl_bytes(&first_crawl, 10, 3),
            Err(CrawlerError::TotalBytesExceeded)
        ));
        assert!(reserve_crawl_bytes(&second_crawl, 10, 8).is_ok());
        assert_eq!(first_crawl.load(Ordering::Acquire), 8);
        assert_eq!(second_crawl.load(Ordering::Acquire), 8);
    }

    #[test]
    fn summary_uses_only_successful_pages_for_means() {
        let records = vec![
            CrawledPage {
                url: "https://example.com".into(),
                depth: 0,
                status_code: Some(200),
                fetched_at_unix_ms: 1,
                document_bytes: 100,
                sha256: "a".into(),
                title: "A".into(),
                summary: "A short page summary".into(),
                links: vec!["https://example.com/b".into()],
                fetch_ms: 10.0,
                extraction_ms: 2.0,
                error: None,
                page_memory: None,
                execution: None,
            },
            CrawledPage {
                url: "https://example.com/b".into(),
                depth: 1,
                status_code: None,
                fetched_at_unix_ms: 2,
                document_bytes: 0,
                sha256: String::new(),
                title: String::new(),
                summary: String::new(),
                links: vec![],
                fetch_ms: 0.0,
                extraction_ms: 0.0,
                error: Some("denied".into()),
                page_memory: None,
                execution: None,
            },
        ];
        let metrics = summarize(&records);
        assert_eq!(metrics.pages_attempted, 2);
        assert_eq!(metrics.pages_succeeded, 1);
        assert_eq!(metrics.pages_failed, 1);
        assert_eq!(metrics.total_document_bytes, 100);
        assert_eq!(metrics.total_links, 1);
        assert_eq!(metrics.mean_fetch_ms, 10.0);
    }
}
