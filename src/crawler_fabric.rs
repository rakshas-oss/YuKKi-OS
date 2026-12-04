//! Opt-in bounded crawl frontier for cooperative multi-worker crawling.
//!
//! The frontier is deliberately separate from the default crawler path. It
//! provides leases, URL deduplication, bounded admission and coordinator-wide
//! per-host pacing for workers that share one coordinator instance. A remote
//! coordinator transport can implement the same lease contract without putting
//! a broker hop or scheduler lock on ordinary single-worker crawls.

use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use thiserror::Error;
use tokio::{
    sync::{Mutex, Notify},
    time::{sleep_until, Instant},
};
use uuid::Uuid;

const MAX_ALLOWED_DOMAINS: usize = 256;
const MAX_URL_BYTES: usize = 4096;
const MAX_UNIQUE_URLS: usize = 10_000;
const MAX_INFLIGHT: usize = 128;
const MAX_PENDING: usize = 10_000;
const MAX_DEPTH: usize = 16;
const MAX_LINKS_PER_PAGE: usize = 128;
const MAX_TOTAL_BYTES: usize = 512 * 1024 * 1024;

/// Bounds and policy for one shared crawl frontier.
#[derive(Debug, Clone)]
pub struct CrawlFabricConfig {
    /// Exact DNS domains or their subdomains. Empty allowlists are rejected.
    pub allowed_domains: Vec<String>,
    /// Maximum queued URLs waiting for a worker.
    pub max_pending: usize,
    /// Maximum simultaneously leased URLs across all workers.
    pub max_inflight: usize,
    /// Maximum distinct URLs tracked for the entire crawl.
    pub max_unique_urls: usize,
    pub max_depth: usize,
    pub max_links_per_page: usize,
    /// Total attempts per URL, including the first lease.
    pub max_attempts: u8,
    pub lease_ttl: Duration,
    /// Coordinator-wide spacing between leases for one hostname.
    pub per_domain_delay: Duration,
    /// Shared byte ceiling across all workers using this frontier.
    pub max_total_bytes: usize,
}

impl Default for CrawlFabricConfig {
    fn default() -> Self {
        Self {
            allowed_domains: Vec::new(),
            max_pending: 4096,
            max_inflight: 32,
            max_unique_urls: 10_000,
            max_depth: 2,
            max_links_per_page: 128,
            max_attempts: 3,
            lease_ttl: Duration::from_secs(30),
            per_domain_delay: Duration::from_millis(500),
            max_total_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CrawlFabricError {
    #[error("invalid crawl-fabric configuration: {0}")]
    InvalidConfig(String),
    #[error("URL is invalid or outside the configured allowlist: {0}")]
    InvalidUrl(String),
    #[error("crawl frontier pending queue is full")]
    QueueFull,
    #[error("crawl frontier reached its maximum number of unique URLs")]
    UniqueUrlLimit,
    #[error("crawl depth exceeds the configured maximum")]
    DepthLimit,
    #[error("worker identifier must contain 1..=128 bytes")]
    InvalidWorker,
    #[error("crawl lease is unknown, expired, or no longer owned by this worker")]
    InvalidLease,
    #[error("crawl-wide download byte budget is exhausted")]
    ByteBudgetExceeded,
    #[error("crawl-frontier transport failed: {0}")]
    Transport(String),
    #[error("crawl-frontier coordinator rejected the request: {0}")]
    RemoteRejected(String),
}

/// A short-lived URL assignment. The lease token is required to complete,
/// retry, or renew the assignment; stale workers cannot complete a reassigned
/// URL after their lease expires.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrawlLease {
    pub url: String,
    pub depth: usize,
    pub worker_id: String,
    pub attempt: u8,
    pub lease_token: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrawlFabricSnapshot {
    pub pending: usize,
    pub inflight: usize,
    pub completed: usize,
    pub failed: usize,
    pub tracked_urls: usize,
    pub downloaded_bytes: usize,
}

#[derive(Clone)]
pub struct CrawlerFabric {
    inner: Arc<FabricInner>,
}

struct FabricInner {
    config: CrawlFabricConfig,
    allowed_domains: Vec<String>,
    state: Mutex<FabricState>,
    changed: Notify,
    downloaded_bytes: Arc<AtomicUsize>,
}

struct FabricState {
    pending: VecDeque<String>,
    entries: HashMap<String, FrontierEntry>,
    leases: HashMap<String, LeaseState>,
    next_domain_lease: HashMap<String, Instant>,
}

struct FrontierEntry {
    url: String,
    host: String,
    depth: usize,
    attempts: u8,
    status: EntryStatus,
}

enum EntryStatus {
    Pending,
    Leased(String),
    Complete,
    Failed,
}

struct LeaseState {
    url: String,
    worker_id: String,
    expires_at: Instant,
}

/// Transport-neutral lease API implemented by the local frontier and the
/// authenticated Overhauled client. Implementations preserve the same
/// fencing, deduplication, retry and lease-expiry semantics.
pub trait CrawlFrontierApi: Send + Sync {
    fn max_total_bytes(&self) -> usize;
    fn max_depth(&self) -> usize;
    fn max_links_per_page(&self) -> usize;
    fn lease_renew_interval(&self) -> Duration;
    fn has_same_allowlist(&self, domains: &[String]) -> bool;
    fn download_budget(&self) -> Arc<AtomicUsize>;

    fn enqueue<'a>(
        &'a self,
        url: &'a str,
        depth: usize,
    ) -> impl Future<Output = Result<bool, CrawlFabricError>> + Send + 'a;

    fn enqueue_batch<'a>(
        &'a self,
        urls: &'a [String],
        depth: usize,
    ) -> impl Future<Output = Result<usize, CrawlFabricError>> + Send + 'a;

    fn claim<'a>(
        &'a self,
        worker_id: &'a str,
    ) -> impl Future<Output = Result<Option<CrawlLease>, CrawlFabricError>> + Send + 'a;

    fn complete<'a>(
        &'a self,
        lease: &'a CrawlLease,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a;

    fn fail<'a>(
        &'a self,
        lease: &'a CrawlLease,
        retryable: bool,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a;

    fn renew<'a>(
        &'a self,
        lease: &'a CrawlLease,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a;
}

impl CrawlFrontierApi for CrawlerFabric {
    fn max_total_bytes(&self) -> usize {
        CrawlerFabric::max_total_bytes(self)
    }
    fn max_depth(&self) -> usize {
        CrawlerFabric::max_depth(self)
    }
    fn max_links_per_page(&self) -> usize {
        CrawlerFabric::max_links_per_page(self)
    }
    fn lease_renew_interval(&self) -> Duration {
        CrawlerFabric::lease_renew_interval(self)
    }
    fn has_same_allowlist(&self, domains: &[String]) -> bool {
        CrawlerFabric::has_same_allowlist(self, domains)
    }
    fn download_budget(&self) -> Arc<AtomicUsize> {
        CrawlerFabric::download_budget(self)
    }

    fn enqueue<'a>(
        &'a self,
        url: &'a str,
        depth: usize,
    ) -> impl Future<Output = Result<bool, CrawlFabricError>> + Send + 'a {
        async move { CrawlerFabric::enqueue(self, url, depth).await }
    }

    fn enqueue_batch<'a>(
        &'a self,
        urls: &'a [String],
        depth: usize,
    ) -> impl Future<Output = Result<usize, CrawlFabricError>> + Send + 'a {
        async move { CrawlerFabric::enqueue_batch(self, urls, depth).await }
    }

    fn claim<'a>(
        &'a self,
        worker_id: &'a str,
    ) -> impl Future<Output = Result<Option<CrawlLease>, CrawlFabricError>> + Send + 'a {
        async move { CrawlerFabric::claim(self, worker_id).await }
    }

    fn complete<'a>(
        &'a self,
        lease: &'a CrawlLease,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a {
        async move { CrawlerFabric::complete(self, lease).await }
    }

    fn fail<'a>(
        &'a self,
        lease: &'a CrawlLease,
        retryable: bool,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a {
        async move { CrawlerFabric::fail(self, lease, retryable).await }
    }

    fn renew<'a>(
        &'a self,
        lease: &'a CrawlLease,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a {
        async move { CrawlerFabric::renew(self, lease).await }
    }
}

impl CrawlerFabric {
    pub fn new(mut config: CrawlFabricConfig) -> Result<Self, CrawlFabricError> {
        if config.allowed_domains.is_empty()
            || config.allowed_domains.len() > MAX_ALLOWED_DOMAINS
            || config.allowed_domains.iter().any(|domain| {
                let value = domain.trim().trim_start_matches('.');
                value.is_empty()
                    || value.len() > 253
                    || value.contains('/')
                    || value.contains(':')
                    || value.contains('*')
                    || value.contains(' ')
            })
            || config.max_pending == 0
            || config.max_pending > MAX_PENDING
            || config.max_inflight == 0
            || config.max_inflight > MAX_INFLIGHT
            || config.max_unique_urls == 0
            || config.max_unique_urls > MAX_UNIQUE_URLS
            || config.max_depth > MAX_DEPTH
            || config.max_links_per_page == 0
            || config.max_links_per_page > MAX_LINKS_PER_PAGE
            || !(1..=8).contains(&config.max_attempts)
            || config.lease_ttl < Duration::from_millis(250)
            || config.lease_ttl > Duration::from_secs(3600)
            || config.per_domain_delay < Duration::from_millis(100)
            || config.max_total_bytes == 0
            || config.max_total_bytes > MAX_TOTAL_BYTES
        {
            return Err(CrawlFabricError::InvalidConfig(
                "one or more limits are outside their supported bounded range".into(),
            ));
        }

        config.allowed_domains = config
            .allowed_domains
            .iter()
            .map(|domain| {
                domain
                    .trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect();
        config.allowed_domains.sort();
        config.allowed_domains.dedup();

        Ok(Self {
            inner: Arc::new(FabricInner {
                allowed_domains: config.allowed_domains.clone(),
                config,
                state: Mutex::new(FabricState {
                    pending: VecDeque::new(),
                    entries: HashMap::new(),
                    leases: HashMap::new(),
                    next_domain_lease: HashMap::new(),
                }),
                changed: Notify::new(),
                downloaded_bytes: Arc::new(AtomicUsize::new(0)),
            }),
        })
    }

    /// Add a seed or discovered URL. Returns false for a URL already known to
    /// this crawl, making cross-worker deduplication atomic at admission.
    pub async fn enqueue(&self, value: &str, depth: usize) -> Result<bool, CrawlFabricError> {
        let count = self.enqueue_batch(&[value.to_string()], depth).await?;
        Ok(count != 0)
    }

    /// Atomically enqueue a batch. Capacity checks happen before any frontier
    /// mutation so a queue-full response can be retried without partial URL
    /// loss. Duplicate entries are harmless and do not consume queue capacity.
    pub async fn enqueue_batch(
        &self,
        values: &[String],
        depth: usize,
    ) -> Result<usize, CrawlFabricError> {
        if values.is_empty() {
            return Ok(0);
        }
        if depth > self.inner.config.max_depth {
            return Err(CrawlFabricError::DepthLimit);
        }

        let mut normalized = Vec::with_capacity(values.len());
        let mut batch_seen = HashSet::with_capacity(values.len());
        for value in values {
            let (url, host) = self.normalize_url(value)?;
            if batch_seen.insert(url.clone()) {
                normalized.push((url, host));
            }
        }

        let mut state = self.inner.state.lock().await;
        let pending = normalized
            .into_iter()
            .filter(|(url, _)| !state.entries.contains_key(url))
            .collect::<Vec<_>>();
        if state.entries.len().saturating_add(pending.len()) > self.inner.config.max_unique_urls {
            return Err(CrawlFabricError::UniqueUrlLimit);
        }
        if state.pending.len().saturating_add(pending.len()) > self.inner.config.max_pending {
            return Err(CrawlFabricError::QueueFull);
        }

        let accepted = pending.len();
        for (url, host) in pending {
            state.entries.insert(
                url.clone(),
                FrontierEntry {
                    url: url.clone(),
                    host,
                    depth,
                    attempts: 0,
                    status: EntryStatus::Pending,
                },
            );
            state.pending.push_back(url);
        }
        drop(state);
        if accepted > 0 {
            self.inner.changed.notify_waiters();
        }
        Ok(accepted)
    }

    /// Wait for an eligible lease. Returns None only when the frontier has no
    /// queued or in-flight work. Domain pacing and lease expiry are timer driven,
    /// so idle workers do not spin.
    pub async fn claim(&self, worker_id: &str) -> Result<Option<CrawlLease>, CrawlFabricError> {
        if worker_id.trim().is_empty() || worker_id.len() > 128 {
            return Err(CrawlFabricError::InvalidWorker);
        }

        loop {
            let notified = self.inner.changed.notified();
            tokio::pin!(notified);
            // Register before inspecting state so enqueue/complete cannot
            // race between the state check and the wait.
            notified.as_mut().enable();
            let now = Instant::now();
            let decision = {
                let mut state = self.inner.state.lock().await;
                reap_expired(&self.inner.config, &mut state, now);

                if state.leases.len() < self.inner.config.max_inflight {
                    if let Some(lease) =
                        take_eligible(&self.inner.config, &mut state, worker_id, now)
                    {
                        Some(Ok(Some(lease)))
                    } else if state.pending.is_empty() && state.leases.is_empty() {
                        Some(Ok(None))
                    } else {
                        Some(Ok(None))
                    }
                } else if state.pending.is_empty() && state.leases.is_empty() {
                    Some(Ok(None))
                } else {
                    Some(Ok(None))
                }
            };

            if let Some(result) = decision {
                if let Some(lease) = result? {
                    self.inner.changed.notify_one();
                    return Ok(Some(lease));
                }
            }

            let wake_at = {
                let state = self.inner.state.lock().await;
                next_wakeup(&self.inner.config, &state)
            };
            match wake_at {
                Some(deadline) => {
                    tokio::select! {
                        _ = &mut notified => {},
                        _ = sleep_until(deadline) => {},
                    }
                }
                None => return Ok(None),
            }
        }
    }

    pub async fn complete(&self, lease: &CrawlLease) -> Result<(), CrawlFabricError> {
        let mut state = self.inner.state.lock().await;
        let current = state
            .leases
            .get(&lease.lease_token)
            .ok_or(CrawlFabricError::InvalidLease)?;
        if current.url != lease.url
            || current.worker_id != lease.worker_id
            || current.expires_at <= Instant::now()
        {
            return Err(CrawlFabricError::InvalidLease);
        }
        state.leases.remove(&lease.lease_token);
        let entry = state
            .entries
            .get_mut(&lease.url)
            .ok_or(CrawlFabricError::InvalidLease)?;
        if !matches!(&entry.status, EntryStatus::Leased(token) if token == &lease.lease_token) {
            return Err(CrawlFabricError::InvalidLease);
        }
        entry.status = EntryStatus::Complete;
        drop(state);
        self.inner.changed.notify_waiters();
        Ok(())
    }

    /// Fail a lease. Retryable failures are requeued up to max_attempts;
    /// permanent failures are retained in the dedup set and never hot-loop.
    pub async fn fail(&self, lease: &CrawlLease, retryable: bool) -> Result<(), CrawlFabricError> {
        let mut state = self.inner.state.lock().await;
        let current = state
            .leases
            .get(&lease.lease_token)
            .ok_or(CrawlFabricError::InvalidLease)?;
        if current.url != lease.url
            || current.worker_id != lease.worker_id
            || current.expires_at <= Instant::now()
        {
            return Err(CrawlFabricError::InvalidLease);
        }
        state.leases.remove(&lease.lease_token);
        let pending_has_capacity = state.pending.len() < self.inner.config.max_pending;
        let requeue = {
            let entry = state
                .entries
                .get_mut(&lease.url)
                .ok_or(CrawlFabricError::InvalidLease)?;
            if !matches!(&entry.status, EntryStatus::Leased(token) if token == &lease.lease_token) {
                return Err(CrawlFabricError::InvalidLease);
            }
            if retryable && entry.attempts < self.inner.config.max_attempts && pending_has_capacity
            {
                entry.status = EntryStatus::Pending;
                true
            } else {
                entry.status = EntryStatus::Failed;
                false
            }
        };
        if requeue {
            state.pending.push_back(lease.url.clone());
        }
        drop(state);
        self.inner.changed.notify_waiters();
        Ok(())
    }

    pub async fn renew(&self, lease: &CrawlLease) -> Result<(), CrawlFabricError> {
        let mut state = self.inner.state.lock().await;
        let current = state
            .leases
            .get_mut(&lease.lease_token)
            .ok_or(CrawlFabricError::InvalidLease)?;
        if current.url != lease.url
            || current.worker_id != lease.worker_id
            || current.expires_at <= Instant::now()
        {
            return Err(CrawlFabricError::InvalidLease);
        }
        current.expires_at = Instant::now() + self.inner.config.lease_ttl;
        drop(state);
        self.inner.changed.notify_waiters();
        Ok(())
    }

    pub async fn snapshot(&self) -> CrawlFabricSnapshot {
        let state = self.inner.state.lock().await;
        let mut snapshot = CrawlFabricSnapshot {
            pending: state.pending.len(),
            inflight: state.leases.len(),
            tracked_urls: state.entries.len(),
            downloaded_bytes: self.inner.downloaded_bytes.load(Ordering::Acquire),
            ..CrawlFabricSnapshot::default()
        };
        for entry in state.entries.values() {
            match entry.status {
                EntryStatus::Complete => snapshot.completed += 1,
                EntryStatus::Failed => snapshot.failed += 1,
                EntryStatus::Pending | EntryStatus::Leased(_) => {}
            }
        }
        snapshot
    }

    pub fn reserve_download_bytes(&self, bytes: usize) -> Result<(), CrawlFabricError> {
        self.inner
            .downloaded_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(bytes)
                    .filter(|next| *next <= self.inner.config.max_total_bytes)
            })
            .map(|_| ())
            .map_err(|_| CrawlFabricError::ByteBudgetExceeded)
    }

    pub fn max_total_bytes(&self) -> usize {
        self.inner.config.max_total_bytes
    }

    pub fn max_depth(&self) -> usize {
        self.inner.config.max_depth
    }

    pub fn max_links_per_page(&self) -> usize {
        self.inner.config.max_links_per_page
    }

    /// Suggested heartbeat interval for a worker holding a lease.
    pub fn lease_renew_interval(&self) -> Duration {
        (self.inner.config.lease_ttl / 3).max(Duration::from_millis(50))
    }

    pub(crate) fn download_budget(&self) -> Arc<AtomicUsize> {
        self.inner.downloaded_bytes.clone()
    }

    pub(crate) fn has_same_allowlist(&self, domains: &[String]) -> bool {
        let mut normalized = domains
            .iter()
            .map(|domain| {
                domain
                    .trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect::<Vec<_>>();
        normalized.sort();
        normalized.dedup();
        normalized == self.inner.allowed_domains
    }

    fn normalize_url(&self, value: &str) -> Result<(String, String), CrawlFabricError> {
        if value.len() > MAX_URL_BYTES {
            return Err(CrawlFabricError::InvalidUrl(
                "URL exceeds 4096 bytes".into(),
            ));
        }
        let mut url = Url::parse(value)
            .map_err(|_| CrawlFabricError::InvalidUrl("URL parse failed".into()))?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(CrawlFabricError::InvalidUrl(
                "only credential-free HTTP/HTTPS URLs are accepted".into(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| CrawlFabricError::InvalidUrl("URL has no hostname".into()))?
            .to_ascii_lowercase();
        if host.parse::<IpAddr>().is_ok() || !domain_allowed(&self.inner.allowed_domains, &host) {
            return Err(CrawlFabricError::InvalidUrl(
                "IP literals and hosts outside the allowlist are rejected".into(),
            ));
        }
        url.set_fragment(None);
        let normalized = url.to_string();
        if normalized.len() > MAX_URL_BYTES {
            return Err(CrawlFabricError::InvalidUrl(
                "normalized URL is too long".into(),
            ));
        }
        Ok((normalized, host))
    }
}

fn domain_allowed(allowed_domains: &[String], host: &str) -> bool {
    allowed_domains.iter().any(|allowed| {
        host == allowed
            || host
                .strip_suffix(allowed)
                .map(|prefix| prefix.ends_with('.'))
                .unwrap_or(false)
    })
}

fn take_eligible(
    config: &CrawlFabricConfig,
    state: &mut FabricState,
    worker_id: &str,
    now: Instant,
) -> Option<CrawlLease> {
    let scan_count = state.pending.len();
    for _ in 0..scan_count {
        let url = state.pending.pop_front()?;
        let Some(entry) = state.entries.get(&url) else {
            continue;
        };
        if !matches!(entry.status, EntryStatus::Pending) {
            continue;
        }
        let available_at = state
            .next_domain_lease
            .get(&entry.host)
            .copied()
            .unwrap_or(now);
        if available_at > now {
            state.pending.push_back(url);
            continue;
        }

        let entry = state.entries.get_mut(&url)?;
        entry.attempts = entry.attempts.saturating_add(1);
        let attempt = entry.attempts;
        let depth = entry.depth;
        let token = Uuid::new_v4().simple().to_string();
        entry.status = EntryStatus::Leased(token.clone());
        let host = entry.host.clone();
        state
            .next_domain_lease
            .insert(host, now + config.per_domain_delay);
        state.leases.insert(
            token.clone(),
            LeaseState {
                url: url.clone(),
                worker_id: worker_id.to_string(),
                expires_at: now + config.lease_ttl,
            },
        );
        return Some(CrawlLease {
            url,
            depth,
            worker_id: worker_id.to_string(),
            attempt,
            lease_token: token,
        });
    }
    None
}

fn reap_expired(config: &CrawlFabricConfig, state: &mut FabricState, now: Instant) {
    let expired = state
        .leases
        .iter()
        .filter_map(|(token, lease)| (lease.expires_at <= now).then_some(token.clone()))
        .collect::<Vec<_>>();
    for token in expired {
        let Some(lease) = state.leases.remove(&token) else {
            continue;
        };
        let pending_has_capacity = state.pending.len() < config.max_pending;
        let requeue = if let Some(entry) = state.entries.get_mut(&lease.url) {
            if !matches!(&entry.status, EntryStatus::Leased(current) if current == &token) {
                continue;
            }
            if entry.attempts < config.max_attempts && pending_has_capacity {
                entry.status = EntryStatus::Pending;
                true
            } else {
                // Expiry must never grow the bounded queue past its cap. When
                // the queue is saturated, fail closed rather than over-allocate.
                entry.status = EntryStatus::Failed;
                false
            }
        } else {
            false
        };
        if requeue {
            state.pending.push_back(lease.url);
        }
    }
}

fn next_wakeup(config: &CrawlFabricConfig, state: &FabricState) -> Option<Instant> {
    let mut next = state.leases.values().map(|lease| lease.expires_at).min();
    // When all worker slots are leased, pending items that are already past
    // their domain deadline must not cause a zero-duration wake/spin loop.
    if state.leases.len() >= config.max_inflight {
        return next;
    }
    for url in &state.pending {
        let Some(entry) = state.entries.get(url) else {
            continue;
        };
        let available_at = state
            .next_domain_lease
            .get(&entry.host)
            .copied()
            .unwrap_or_else(Instant::now);
        next = Some(next.map_or(available_at, |current| current.min(available_at)));
    }
    if state.pending.is_empty() && state.leases.is_empty() {
        None
    } else {
        next.or_else(|| Some(Instant::now() + config.lease_ttl))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fabric_config() -> CrawlFabricConfig {
        CrawlFabricConfig {
            allowed_domains: vec!["example.com".into()],
            per_domain_delay: Duration::from_millis(100),
            lease_ttl: Duration::from_millis(250),
            ..CrawlFabricConfig::default()
        }
    }

    #[tokio::test]
    async fn enqueue_normalizes_and_deduplicates_urls() {
        let fabric = CrawlerFabric::new(fabric_config()).unwrap();
        assert!(fabric
            .enqueue("https://EXAMPLE.com/a#fragment", 0)
            .await
            .unwrap());
        assert!(!fabric.enqueue("https://example.com/a", 0).await.unwrap());
        assert!(fabric
            .enqueue("https://sub.example.com/a", 0)
            .await
            .unwrap());
        assert_eq!(fabric.snapshot().await.tracked_urls, 2);
    }

    #[tokio::test]
    async fn rejects_urls_outside_allowlist_and_ip_literals() {
        let fabric = CrawlerFabric::new(fabric_config()).unwrap();
        assert!(fabric.enqueue("https://example.net/", 0).await.is_err());
        assert!(fabric.enqueue("http://127.0.0.1/", 0).await.is_err());
        assert!(fabric.enqueue("file:///etc/passwd", 0).await.is_err());
    }

    #[tokio::test]
    async fn concurrent_workers_receive_distinct_leases() {
        let fabric = CrawlerFabric::new(fabric_config()).unwrap();
        fabric.enqueue("https://example.com/a", 0).await.unwrap();
        fabric.enqueue("https://example.com/b", 0).await.unwrap();
        let first = fabric.claim("worker-a").await.unwrap().unwrap();
        // Same-host pacing prevents a second assignment until its interval expires.
        let cloned = fabric.clone();
        let second = tokio::spawn(async move { cloned.claim("worker-b").await.unwrap() });
        fabric.complete(&first).await.unwrap();
        let second = second.await.unwrap().unwrap();
        assert_ne!(first.lease_token, second.lease_token);
        assert_ne!(first.url, second.url);
    }

    #[tokio::test]
    async fn expired_lease_is_reassigned_and_stale_worker_is_rejected() {
        let fabric = CrawlerFabric::new(fabric_config()).unwrap();
        fabric.enqueue("https://example.com/a", 0).await.unwrap();
        let stale = fabric.claim("worker-a").await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let current = fabric.claim("worker-b").await.unwrap().unwrap();
        assert_eq!(stale.url, current.url);
        assert_eq!(current.attempt, 2);
        assert!(matches!(
            fabric.complete(&stale).await,
            Err(CrawlFabricError::InvalidLease)
        ));
        fabric.complete(&current).await.unwrap();
        assert_eq!(fabric.snapshot().await.completed, 1);
    }

    #[tokio::test]
    async fn pending_and_unique_url_limits_are_enforced() {
        let mut config = fabric_config();
        config.max_pending = 1;
        config.max_unique_urls = 2;
        let fabric = CrawlerFabric::new(config).unwrap();
        fabric.enqueue("https://example.com/a", 0).await.unwrap();
        assert!(matches!(
            fabric.enqueue("https://example.com/b", 0).await,
            Err(CrawlFabricError::QueueFull)
        ));
        let lease = fabric.claim("worker-a").await.unwrap().unwrap();
        fabric.complete(&lease).await.unwrap();
        assert!(fabric.enqueue("https://example.com/b", 0).await.unwrap());
        assert!(matches!(
            fabric.enqueue("https://example.com/c", 0).await,
            Err(CrawlFabricError::UniqueUrlLimit)
        ));
    }

    #[tokio::test]
    async fn pending_limit_may_exceed_the_unique_url_ceiling() {
        let mut config = fabric_config();
        config.max_pending = 4096;
        config.max_unique_urls = 2;
        let fabric = CrawlerFabric::new(config).unwrap();
        assert_eq!(
            fabric
                .enqueue_batch(
                    &[
                        "https://example.com/a".into(),
                        "https://example.com/b".into(),
                    ],
                    0,
                )
                .await
                .unwrap(),
            2
        );
        assert_eq!(fabric.snapshot().await.pending, 2);
    }

    #[test]
    fn lease_heartbeat_is_shorter_than_local_lease_ttl() {
        let mut config = fabric_config();
        config.lease_ttl = Duration::from_millis(250);
        let fabric = CrawlerFabric::new(config).unwrap();
        assert!(fabric.lease_renew_interval() < Duration::from_millis(250));
    }

    #[test]
    fn download_budget_is_shared_and_bounded() {
        let fabric = CrawlerFabric::new(CrawlFabricConfig {
            allowed_domains: vec!["example.com".into()],
            max_total_bytes: 10,
            ..CrawlFabricConfig::default()
        })
        .unwrap();
        fabric.reserve_download_bytes(8).unwrap();
        assert!(matches!(
            fabric.reserve_download_bytes(3),
            Err(CrawlFabricError::ByteBudgetExceeded)
        ));
        assert_eq!(fabric.inner.downloaded_bytes.load(Ordering::Acquire), 8);
    }
}
