//! Authenticated client for an Overhauled-owned crawl frontier.
//!
//! This adapter is opt-in. Ordinary Crawler::crawl() never creates it and
//! never adds a coordinator round-trip to the normal page-fetch path.

use crate::crawler_fabric::{CrawlFabricError, CrawlFrontierApi, CrawlLease};
use reqwest::{Certificate, Client, Identity, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    future::Future,
    sync::{atomic::AtomicUsize, Arc},
    time::Duration,
};

const CONTRACT: &str = "crawl-fabric/1";
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_ENQUEUE_BATCH: usize = 8;

#[derive(Clone)]
pub struct OverhauledCrawlFrontierConfig {
    /// HTTPS origin of the Overhauled mTLS crawl-frontier listener, without a path.
    pub coordinator_url: String,
    /// Must match the worker ID bound to the client certificate on Overhauled.
    pub worker_id: String,
    /// Must match the tenant bound to the client certificate on Overhauled.
    pub tenant: String,
    /// PEM containing the client leaf certificate and private key.
    pub client_identity_pem: Vec<u8>,
    /// PEM trust anchor for the Overhauled server certificate.
    pub coordinator_ca_pem: Vec<u8>,
    /// Same allowlist used by the YuKKi crawler instance.
    pub allowed_domains: Vec<String>,
    /// Per-node byte ceiling. Each remote worker node has its own local budget.
    pub max_total_bytes: usize,
    pub max_depth: usize,
    pub max_links_per_page: usize,
    /// Keep long-poll short so the mTLS server's fixed connection workers stay available.
    pub claim_wait_ms: u64,
    /// Renew a live lease at this interval. Must be shorter than the server lease TTL.
    pub lease_renew_interval: Duration,
}

impl OverhauledCrawlFrontierConfig {
    pub fn new(
        coordinator_url: impl Into<String>,
        worker_id: impl Into<String>,
        tenant: impl Into<String>,
        client_identity_pem: Vec<u8>,
        coordinator_ca_pem: Vec<u8>,
        allowed_domains: Vec<String>,
    ) -> Self {
        Self {
            coordinator_url: coordinator_url.into(),
            worker_id: worker_id.into(),
            tenant: tenant.into(),
            client_identity_pem,
            coordinator_ca_pem,
            allowed_domains,
            max_total_bytes: 64 * 1024 * 1024,
            max_depth: 2,
            max_links_per_page: 128,
            claim_wait_ms: 250,
            lease_renew_interval: Duration::from_secs(10),
        }
    }

    pub fn with_limits(
        mut self,
        max_total_bytes: usize,
        max_depth: usize,
        max_links_per_page: usize,
    ) -> Self {
        self.max_total_bytes = max_total_bytes;
        self.max_depth = max_depth;
        self.max_links_per_page = max_links_per_page;
        self
    }
}

#[derive(Clone)]
pub struct OverhauledCrawlFrontierClient {
    http: Client,
    base_url: Url,
    worker_id: String,
    tenant: String,
    allowed_domains: Vec<String>,
    max_total_bytes: usize,
    max_depth: usize,
    max_links_per_page: usize,
    claim_wait_ms: u64,
    lease_renew_interval: Duration,
    downloaded_bytes: Arc<AtomicUsize>,
}

#[derive(Serialize)]
struct EnqueueBatchRequest<'a> {
    contract: &'static str,
    urls: &'a [String],
    depth: usize,
}

#[derive(Serialize)]
struct ClaimRequest {
    contract: &'static str,
    wait_ms: u64,
}

#[derive(Serialize)]
struct LeaseRequest<'a> {
    contract: &'static str,
    lease: &'a CrawlLease,
}

#[derive(Serialize)]
struct FailRequest<'a> {
    contract: &'static str,
    lease: &'a CrawlLease,
    retryable: bool,
}

#[derive(Deserialize)]
struct EnqueueResponse {
    accepted: usize,
    duplicates: usize,
}

#[derive(Deserialize)]
struct ClaimResponse {
    lease: Option<CrawlLease>,
    done: bool,
}

#[derive(Deserialize)]
struct AcceptedResponse {
    accepted: bool,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
}

impl OverhauledCrawlFrontierClient {
    pub fn new(config: OverhauledCrawlFrontierConfig) -> Result<Self, CrawlFabricError> {
        let valid_principal = |value: &str| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        };
        if !valid_principal(&config.worker_id)
            || !valid_principal(&config.tenant)
            || config.allowed_domains.is_empty()
            || config.allowed_domains.len() > 256
            || config.max_total_bytes == 0
            || config.max_total_bytes > 512 * 1024 * 1024
            || config.max_depth > 16
            || config.max_links_per_page == 0
            || config.max_links_per_page > 128
            || config.claim_wait_ms > 5000
            || config.lease_renew_interval < Duration::from_millis(250)
            || config.lease_renew_interval > Duration::from_secs(300)
        {
            return Err(CrawlFabricError::InvalidConfig(
                "Overhauled frontier client configuration is outside supported bounds".into(),
            ));
        }

        let base_url = Url::parse(&config.coordinator_url)
            .map_err(|error| CrawlFabricError::InvalidConfig(error.to_string()))?;
        if base_url.scheme() != "https"
            || base_url.host_str().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.path() != "/"
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(CrawlFabricError::InvalidConfig(
                "coordinator URL must be an HTTPS origin without credentials, path, query or fragment".into(),
            ));
        }

        let identity = Identity::from_pem(&config.client_identity_pem).map_err(|error| {
            CrawlFabricError::InvalidConfig(format!("invalid client identity PEM: {error}"))
        })?;
        let root = Certificate::from_pem(&config.coordinator_ca_pem).map_err(|error| {
            CrawlFabricError::InvalidConfig(format!("invalid coordinator CA PEM: {error}"))
        })?;
        let http = Client::builder()
            .identity(identity)
            .add_root_certificate(root)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(8)
            .build()
            .map_err(|error| CrawlFabricError::Transport(error.to_string()))?;

        let mut allowed_domains = config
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
        allowed_domains.sort();
        allowed_domains.dedup();

        Ok(Self {
            http,
            base_url,
            worker_id: config.worker_id,
            tenant: config.tenant,
            allowed_domains,
            max_total_bytes: config.max_total_bytes,
            max_depth: config.max_depth,
            max_links_per_page: config.max_links_per_page,
            claim_wait_ms: config.claim_wait_ms,
            lease_renew_interval: config.lease_renew_interval,
            downloaded_bytes: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.base_url.clone();
        url.set_path(path);
        url
    }

    async fn post<T: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<R, CrawlFabricError> {
        let encoded = serde_json::to_vec(body)
            .map_err(|error| CrawlFabricError::Transport(error.to_string()))?;
        if encoded.len() > MAX_REQUEST_BYTES {
            return Err(CrawlFabricError::Transport(
                "crawl-frontier request exceeded 64 KiB".into(),
            ));
        }
        let response = self
            .http
            .post(self.endpoint(path))
            .header("X-Yukki-Domain", &self.tenant)
            .header("X-Crawl-Fabric-Contract", CONTRACT)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(encoded)
            .send()
            .await
            .map_err(|error| CrawlFabricError::Transport(error.to_string()))?;
        let status = response.status();
        if response
            .content_length()
            .is_none_or(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(CrawlFabricError::Transport(
                "coordinator response is missing Content-Length or exceeds 16 KiB".into(),
            ));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|error| CrawlFabricError::Transport(error.to_string()))?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(CrawlFabricError::Transport(
                "coordinator response exceeded 16 KiB".into(),
            ));
        }
        if !status.is_success() {
            let detail = serde_json::from_slice::<ErrorResponse>(&bytes)
                .map(|error| error.error)
                .unwrap_or_else(|_| format!("HTTP {status}"));
            return Err(match status {
                StatusCode::TOO_MANY_REQUESTS if detail == "unique_url_limit" => {
                    CrawlFabricError::UniqueUrlLimit
                }
                StatusCode::TOO_MANY_REQUESTS => CrawlFabricError::QueueFull,
                StatusCode::CONFLICT => CrawlFabricError::InvalidLease,
                StatusCode::FORBIDDEN => CrawlFabricError::InvalidWorker,
                StatusCode::BAD_REQUEST if detail == "depth_limit" => CrawlFabricError::DepthLimit,
                StatusCode::BAD_REQUEST => CrawlFabricError::InvalidUrl(detail),
                _ => CrawlFabricError::RemoteRejected(detail),
            });
        }
        serde_json::from_slice(&bytes).map_err(|error| {
            CrawlFabricError::Transport(format!("invalid coordinator response: {error}"))
        })
    }

    async fn enqueue_impl(&self, url: &str, depth: usize) -> Result<bool, CrawlFabricError> {
        let urls = [url.to_string()];
        Ok(self.enqueue_batch_impl(&urls, depth).await? != 0)
    }

    async fn enqueue_batch_impl(
        &self,
        urls: &[String],
        depth: usize,
    ) -> Result<usize, CrawlFabricError> {
        let mut accepted = 0usize;
        for batch in urls.chunks(MAX_ENQUEUE_BATCH) {
            let response: EnqueueResponse = self
                .post(
                    "/v1/crawl-frontier/enqueue-batch",
                    &EnqueueBatchRequest {
                        contract: CONTRACT,
                        urls: batch,
                        depth,
                    },
                )
                .await?;
            if response.accepted.saturating_add(response.duplicates) > batch.len() {
                return Err(CrawlFabricError::Transport(
                    "coordinator returned inconsistent batch counts".into(),
                ));
            }
            accepted = accepted.saturating_add(response.accepted);
        }
        Ok(accepted)
    }

    async fn claim_impl(
        &self,
        worker_id: &str,
    ) -> Result<Option<CrawlLease>, CrawlFabricError> {
        self.check_worker(worker_id)?;
        loop {
            let response: ClaimResponse = self
                .post(
                    "/v1/crawl-frontier/claim",
                    &ClaimRequest {
                        contract: CONTRACT,
                        wait_ms: self.claim_wait_ms,
                    },
                )
                .await?;
            if response
                .lease
                .as_ref()
                .is_some_and(|lease| lease.worker_id != self.worker_id)
            {
                return Err(CrawlFabricError::InvalidWorker);
            }
            if response.lease.is_some() || response.done {
                return Ok(response.lease);
            }
            // Temporary idleness is not frontier exhaustion: another active
            // lease may still discover and enqueue child URLs.
        }
    }

    async fn complete_impl(&self, lease: &CrawlLease) -> Result<(), CrawlFabricError> {
        let response: AcceptedResponse = self
            .post(
                "/v1/crawl-frontier/complete",
                &LeaseRequest {
                    contract: CONTRACT,
                    lease,
                },
            )
            .await?;
        if response.accepted {
            Ok(())
        } else {
            Err(CrawlFabricError::RemoteRejected(
                "completion was not accepted".into(),
            ))
        }
    }

    async fn fail_impl(
        &self,
        lease: &CrawlLease,
        retryable: bool,
    ) -> Result<(), CrawlFabricError> {
        let response: AcceptedResponse = self
            .post(
                "/v1/crawl-frontier/fail",
                &FailRequest {
                    contract: CONTRACT,
                    lease,
                    retryable,
                },
            )
            .await?;
        if response.accepted {
            Ok(())
        } else {
            Err(CrawlFabricError::RemoteRejected(
                "failure transition was not accepted".into(),
            ))
        }
    }

    async fn renew_impl(&self, lease: &CrawlLease) -> Result<(), CrawlFabricError> {
        let response: AcceptedResponse = self
            .post(
                "/v1/crawl-frontier/renew",
                &LeaseRequest {
                    contract: CONTRACT,
                    lease,
                },
            )
            .await?;
        if response.accepted {
            Ok(())
        } else {
            Err(CrawlFabricError::InvalidLease)
        }
    }

    fn check_worker(&self, worker_id: &str) -> Result<(), CrawlFabricError> {
        if worker_id != self.worker_id {
            return Err(CrawlFabricError::InvalidWorker);
        }
        Ok(())
    }
}

impl CrawlFrontierApi for OverhauledCrawlFrontierClient {
    fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }
    fn max_depth(&self) -> usize {
        self.max_depth
    }
    fn max_links_per_page(&self) -> usize {
        self.max_links_per_page
    }
    fn lease_renew_interval(&self) -> Duration {
        self.lease_renew_interval
    }

    fn has_same_allowlist(&self, domains: &[String]) -> bool {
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
        normalized == self.allowed_domains
    }

    fn download_budget(&self) -> Arc<AtomicUsize> {
        self.downloaded_bytes.clone()
    }

    fn enqueue<'a>(
        &'a self,
        url: &'a str,
        depth: usize,
    ) -> impl Future<Output = Result<bool, CrawlFabricError>> + Send + 'a {
        self.enqueue_impl(url, depth)
    }

    fn enqueue_batch<'a>(
        &'a self,
        urls: &'a [String],
        depth: usize,
    ) -> impl Future<Output = Result<usize, CrawlFabricError>> + Send + 'a {
        self.enqueue_batch_impl(urls, depth)
    }

    fn claim<'a>(
        &'a self,
        worker_id: &'a str,
    ) -> impl Future<Output = Result<Option<CrawlLease>, CrawlFabricError>> + Send + 'a {
        self.claim_impl(worker_id)
    }

    fn complete<'a>(
        &'a self,
        lease: &'a CrawlLease,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a {
        self.complete_impl(lease)
    }

    fn fail<'a>(
        &'a self,
        lease: &'a CrawlLease,
        retryable: bool,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a {
        self.fail_impl(lease, retryable)
    }

    fn renew<'a>(
        &'a self,
        lease: &'a CrawlLease,
    ) -> impl Future<Output = Result<(), CrawlFabricError>> + Send + 'a {
        self.renew_impl(lease)
    }
}
