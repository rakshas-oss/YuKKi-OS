//! Opt-in YSP1 numerical transport and bounded distributed Lanczos reference.
//!
//! The coordinator rebuilds the existing partition plan and verifies canonical
//! CSR provenance. Every remote SpMV is stateless and bound to the attempt,
//! matrix, round, partition, and exact request digest. No crawler hot path,
//! BRK2 operation, scheduler policy, or automatic accelerator selection changes.
use std::{
    collections::BTreeMap,
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use reqwest::{Certificate, Client, Identity, StatusCode, Url};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::time::Instant;
use uuid::Uuid;

use crate::distributed_eigensolver::{
    DistributedEigenError, DistributedEigenJob, PartitionPlan, RowPartition, WorkerOffer,
    MAX_DISTRIBUTED_NODES,
};
use crate::symmetric_eigen::{symmetric_eigen_decomposition_with_options, EigenError};

mod checkpoint;
mod environment;
mod failover;
mod prediction;
pub use checkpoint::{CheckpointError, CheckpointMode, LanczosCheckpoint};
use environment::RecoveryRanker;
pub use environment::{
    RecoveryDecisionMode, RecoveryEnvironmentDecision, RecoveryEnvironmentError,
    RecoveryEnvironmentFeed, RecoveryEnvironmentSnapshot, RecoveryFactors, RecoveryObservation,
    RECOVERY_ENVIRONMENT_MAX_AGE, RECOVERY_ENVIRONMENT_MAX_BYTES,
};
use failover::FailoverState;
pub use failover::{NumericalContinuityOptions, NumericalContinuityResult, NumericalFailover};
use prediction::{PredictionPreference, PredictivePlanner};
pub use prediction::{
    PredictiveAssignment, PredictiveReadinessPlan, PredictiveReadinessSummary,
    PredictiveRecoveryOptions, PredictiveRecoveryUse,
};

pub const MAX_NUMERICAL_ROWS: usize = 4096;
pub const MAX_NUMERICAL_NONZEROS: usize = 1_000_000;
pub const MAX_NUMERICAL_ITERATIONS: usize = 64;
pub const MAX_NUMERICAL_REQUEST_BYTES: usize = HEADER_BYTES
    + (MAX_NUMERICAL_ROWS + 1) * 4
    + MAX_NUMERICAL_NONZEROS * 12
    + MAX_NUMERICAL_ROWS * 8;
pub const MAX_NUMERICAL_RESPONSE_BYTES: usize = HEADER_BYTES + 32 + MAX_NUMERICAL_ROWS * 8;
pub const MAX_COORDINATOR_WORKSPACE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_NUMERICAL_TIMEOUT: Duration = Duration::from_secs(600);
const HEADER_BYTES: usize = 80;
const MAX_PEM_BYTES: usize = 128 * 1024;
const PATH: &str = "/v1/numerical/spmv";

#[derive(Debug, Error)]
pub enum NumericalError {
    #[error("invalid numerical configuration or preview limit exceeded")]
    InvalidConfiguration,
    #[error("invalid canonical symmetric CSR matrix or matrix digest mismatch")]
    InvalidMatrix,
    #[error("numerical workspace budget exceeded")]
    Budget,
    #[error("invalid numerical wire response or incompatible request identity")]
    Wire,
    #[error("authenticated numerical transport failed")]
    Transport,
    #[error("authenticated numerical worker returned a missing, duplicate or incompatible backend profile")]
    BackendMismatch,
    #[error("numerical worker refused the initial TCP connection")]
    WorkerUnavailable,
    #[error("no eligible unused numerical standby remains")]
    RecoveryExhausted,
    #[error("numerical solve cancelled")]
    Cancelled,
    #[error("numerical solve deadline exceeded")]
    Deadline,
    #[error("non-finite numerical operation")]
    Numerical,
    #[error("independent eigenpair residual did not converge within the requested tolerance")]
    NotConverged,
    #[error(transparent)]
    Checkpoint(#[from] CheckpointError),
    #[error(transparent)]
    Planning(#[from] DistributedEigenError),
    #[error(transparent)]
    Ritz(#[from] EigenError),
}

/// Canonical square symmetric CSR borrowed from caller-owned storage.
#[derive(Clone, Copy)]
pub struct NumericalCsr<'a> {
    pub rows: usize,
    pub row_offsets: &'a [u64],
    pub column_indices: &'a [u32],
    pub values: &'a [f64],
}

impl NumericalCsr<'_> {
    /// Validate canonical ordering, exact symmetry and bounded dimensions, then
    /// hash the exact existing YCSR1 little-endian artifact representation.
    pub fn digest(&self) -> Result<[u8; 32], NumericalError> {
        if !(2..=MAX_NUMERICAL_ROWS).contains(&self.rows)
            || self.row_offsets.len() != self.rows + 1
            || self.column_indices.len() != self.values.len()
            || self.values.len() > MAX_NUMERICAL_NONZEROS
            || self.row_offsets.first() != Some(&0)
            || self.row_offsets.last() != Some(&(self.values.len() as u64))
            || self.row_offsets.windows(2).any(|pair| pair[0] > pair[1])
        {
            return Err(NumericalError::InvalidMatrix);
        }
        for row in 0..self.rows {
            let start = self.row_offsets[row] as usize;
            let end = self.row_offsets[row + 1] as usize;
            let columns = &self.column_indices[start..end];
            if columns.windows(2).any(|pair| pair[0] >= pair[1])
                || columns.iter().any(|&column| column as usize >= self.rows)
                || self.values[start..end]
                    .iter()
                    .any(|value| !value.is_finite())
            {
                return Err(NumericalError::InvalidMatrix);
            }
        }
        for row in 0..self.rows {
            let start = self.row_offsets[row] as usize;
            let end = self.row_offsets[row + 1] as usize;
            for index in start..end {
                let column = self.column_indices[index] as usize;
                let first = self.row_offsets[column] as usize;
                let last = self.row_offsets[column + 1] as usize;
                let position = self.column_indices[first..last]
                    .binary_search(&(row as u32))
                    .map_err(|_| NumericalError::InvalidMatrix)?;
                if self.values[index] != self.values[first + position] {
                    return Err(NumericalError::InvalidMatrix);
                }
            }
        }
        let mut hash = Sha256::new();
        hash.update(b"YCSR1\0\0\0");
        hash.update((self.rows as u64).to_le_bytes());
        hash.update((self.values.len() as u64).to_le_bytes());
        for value in self.row_offsets {
            hash.update(value.to_le_bytes());
        }
        for value in self.column_indices {
            hash.update(value.to_le_bytes());
        }
        for value in self.values {
            hash.update(value.to_le_bytes());
        }
        let mut digest = [0; 32];
        digest.copy_from_slice(&hash.finalize());
        Ok(digest)
    }
}

/// Hexadecimal digest used by the existing distributed job descriptor.
pub fn matrix_digest_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for &byte in digest {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 15)]));
    }
    output
}

fn valid_node(node: &str) -> bool {
    !node.is_empty()
        && node.len() <= 128
        && node
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

struct RequestBinding {
    header: [u8; HEADER_BYTES],
    digest: [u8; 32],
    rows: usize,
}

fn frame_size(rows: usize, nonzeros: usize, columns: usize) -> usize {
    HEADER_BYTES + (rows + 1) * 4 + nonzeros * 12 + columns * 8
}

fn encode_request(
    matrix: NumericalCsr<'_>,
    partition: &RowPartition,
    attempt: [u8; 16],
    digest: [u8; 32],
    round: u32,
    input: &[f64],
) -> Result<(Vec<u8>, RequestBinding), NumericalError> {
    if input.len() != matrix.rows
        || input.iter().any(|value| !value.is_finite())
        || round > MAX_NUMERICAL_ITERATIONS as u32
        || attempt == [0; 16]
        || digest == [0; 32]
    {
        return Err(NumericalError::Wire);
    }
    let rows = partition.rows();
    let first = partition.nonzero_start as usize;
    let end = partition.nonzero_end as usize;
    let nnz = end - first;
    let mut wire = Vec::with_capacity(frame_size(rows, nnz, matrix.rows));
    wire.extend_from_slice(b"YSP1\x01\0\0\0");
    wire.extend_from_slice(&attempt);
    wire.extend_from_slice(&digest);
    wire.extend_from_slice(&round.to_be_bytes());
    wire.extend_from_slice(&partition.partition_id.to_be_bytes());
    wire.extend_from_slice(&[0; 2]);
    for value in [matrix.rows, partition.row_start, rows, nnz] {
        wire.extend_from_slice(&(value as u32).to_be_bytes());
    }
    let mut header: [u8; HEADER_BYTES] = wire
        .as_slice()
        .try_into()
        .map_err(|_| NumericalError::Wire)?;
    for offset in &matrix.row_offsets[partition.row_start..=partition.row_end] {
        wire.extend_from_slice(&((*offset - partition.nonzero_start) as u32).to_be_bytes());
    }
    for value in &matrix.column_indices[first..end] {
        wire.extend_from_slice(&value.to_be_bytes());
    }
    for value in &matrix.values[first..end] {
        wire.extend_from_slice(&value.to_be_bytes());
    }
    for value in input {
        wire.extend_from_slice(&value.to_be_bytes());
    }
    let mut request_digest = [0; 32];
    request_digest.copy_from_slice(&Sha256::digest(&wire));
    header[4] = 2;
    Ok((
        wire,
        RequestBinding {
            header,
            digest: request_digest,
            rows,
        },
    ))
}

fn decode_response(bytes: &[u8], binding: &RequestBinding) -> Result<Vec<f64>, NumericalError> {
    if bytes.len() != HEADER_BYTES + 32 + binding.rows * 8
        || bytes[..HEADER_BYTES] != binding.header
        || bytes[HEADER_BYTES..HEADER_BYTES + 32] != binding.digest
    {
        return Err(NumericalError::Wire);
    }
    let mut values = Vec::with_capacity(binding.rows);
    for &chunk in bytes[HEADER_BYTES + 32..].as_chunks::<8>().0 {
        let value = f64::from_be_bytes(chunk);
        if !value.is_finite() {
            return Err(NumericalError::Wire);
        }
        values.push(value);
    }
    Ok(values)
}

/// A caller-supplied worker transport. The provided implementation below
/// requires TLS 1.3 and explicit certificate trust; test transports are not
/// evidence of authenticated remote execution. A custom transport must emit
/// `NumericalError::WorkerUnavailable` only for a confirmed pre-request
/// connection refusal; that is the sole automatic reassignment signal.
pub trait NumericalTransport {
    /// Opt-in conservative reserve for an extra device copy and host staging
    /// per shard, including every possible standby assignment.
    fn reserves_accelerator_workspace(&self) -> bool {
        false
    }

    fn exchange<'a>(
        &'a self,
        node: &'a str,
        request: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, NumericalError>> + Send + 'a;
}

pub struct NumericalWorkerConfig<'a> {
    pub node_id: &'a str,
    /// Operator-selected HTTPS origin, with no path or credentials.
    pub origin: &'a str,
    pub client_identity_pem: &'a [u8],
    pub server_ca_pem: &'a [u8],
}

/// Explicit operator-selected FP64 execution profiles. These are authenticated
/// worker claims, not remote hardware attestation. Quantized NPU execution is
/// not admitted to the FP64 continuation contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub enum NumericalBackend {
    #[serde(rename = "cpu-fp64")]
    CpuFp64,
    #[serde(rename = "cuda-fp64")]
    CudaFp64,
}

const BACKEND_HEADER: &str = "X-Yukki-Numerical-Backend";

impl NumericalBackend {
    fn wire_name(self) -> &'static str {
        match self {
            Self::CpuFp64 => "cpu-fp64",
            Self::CudaFp64 => "cuda-fp64",
        }
    }
}

// Legacy CPU workers omit the profile. Once explicitly selected, a matching
// singleton reply is mandatory, so an old CPU worker cannot impersonate CUDA.
fn check_backend_header(
    headers: &reqwest::header::HeaderMap,
    expected: Option<NumericalBackend>,
) -> Result<(), NumericalError> {
    let mut values = headers.get_all(BACKEND_HEADER).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(NumericalError::BackendMismatch);
    }
    match (expected, value) {
        (None, None) => Ok(()),
        (expected, Some(value))
            if value.as_bytes()
                == expected
                    .unwrap_or(NumericalBackend::CpuFp64)
                    .wire_name()
                    .as_bytes() =>
        {
            Ok(())
        }
        _ => Err(NumericalError::BackendMismatch),
    }
}

struct WorkerClient {
    endpoint: Url,
    client: Client,
    backend: Option<NumericalBackend>,
}

/// Per-node TLS clients, with built-in public roots and redirects disabled.
/// Each server must require and allowlist the coordinator certificate and bind
/// its own node ID; see the Overhauled numerical_spmv_httpd reference worker.
pub struct MtlsNumericalTransport {
    workers: BTreeMap<String, WorkerClient>,
}

impl MtlsNumericalTransport {
    pub fn new(
        configs: &[NumericalWorkerConfig<'_>],
        timeout: Duration,
    ) -> Result<Self, NumericalError> {
        Self::new_with_backends(configs, &BTreeMap::new(), timeout)
    }

    /// Bind an explicit backend to any configured worker ID. Unlisted workers
    /// retain legacy CPU compatibility. Unknown IDs are rejected before I/O.
    pub fn new_with_backends(
        configs: &[NumericalWorkerConfig<'_>],
        backends: &BTreeMap<&str, NumericalBackend>,
        timeout: Duration,
    ) -> Result<Self, NumericalError> {
        if backends.len() > configs.len()
            || backends
                .keys()
                .any(|node| !configs.iter().any(|config| config.node_id == *node))
            || !(2..=MAX_DISTRIBUTED_NODES).contains(&configs.len())
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
        {
            return Err(NumericalError::InvalidConfiguration);
        }
        let mut workers = BTreeMap::new();
        for config in configs {
            if !valid_node(config.node_id)
                || config.origin.len() > 2048
                || config.client_identity_pem.is_empty()
                || config.client_identity_pem.len() > MAX_PEM_BYTES
                || config.server_ca_pem.is_empty()
                || config.server_ca_pem.len() > MAX_PEM_BYTES
            {
                return Err(NumericalError::InvalidConfiguration);
            }
            let mut endpoint =
                Url::parse(config.origin).map_err(|_| NumericalError::InvalidConfiguration)?;
            if endpoint.scheme() != "https"
                || endpoint.host_str().is_none()
                || !endpoint.username().is_empty()
                || endpoint.password().is_some()
                || endpoint.path() != "/"
                || endpoint.query().is_some()
                || endpoint.fragment().is_some()
            {
                return Err(NumericalError::InvalidConfiguration);
            }
            endpoint.set_path(PATH);
            if workers
                .values()
                .any(|worker: &WorkerClient| worker.endpoint == endpoint)
            {
                return Err(NumericalError::InvalidConfiguration);
            }
            let identity = Identity::from_pem(config.client_identity_pem)
                .map_err(|_| NumericalError::InvalidConfiguration)?;
            let root = Certificate::from_pem(config.server_ca_pem)
                .map_err(|_| NumericalError::InvalidConfiguration)?;
            let client = Client::builder()
                .identity(identity)
                .add_root_certificate(root)
                .tls_built_in_root_certs(false)
                .min_tls_version(reqwest::tls::Version::TLS_1_3)
                .max_tls_version(reqwest::tls::Version::TLS_1_3)
                .https_only(true)
                .http1_only()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .no_proxy()
                .connect_timeout(timeout.min(Duration::from_secs(5)))
                .timeout(timeout)
                .pool_max_idle_per_host(0)
                .build()
                .map_err(|_| NumericalError::InvalidConfiguration)?;
            if workers
                .insert(
                    config.node_id.to_owned(),
                    WorkerClient {
                        endpoint,
                        client,
                        backend: backends.get(config.node_id).copied(),
                    },
                )
                .is_some()
            {
                return Err(NumericalError::InvalidConfiguration);
            }
        }
        Ok(Self { workers })
    }
}

// The connector must establish a TCP connection before authentication or
// sending a request. Only a typed connection refusal is eligible for failover;
// TLS, HTTP, timeout and ambiguous I/O failures remain terminal.
fn classify_connect_error(error: reqwest::Error) -> NumericalError {
    use std::{error::Error, io};
    if error.is_connect() {
        let mut source = error.source();
        while let Some(cause) = source {
            if cause
                .downcast_ref::<io::Error>()
                .is_some_and(|io_error| io_error.kind() == io::ErrorKind::ConnectionRefused)
            {
                return NumericalError::WorkerUnavailable;
            }
            source = cause.source();
        }
    }
    NumericalError::Transport
}

impl NumericalTransport for MtlsNumericalTransport {
    fn reserves_accelerator_workspace(&self) -> bool {
        self.workers
            .values()
            .any(|worker| worker.backend == Some(NumericalBackend::CudaFp64))
    }

    async fn exchange<'a>(
        &'a self,
        node: &'a str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, NumericalError> {
        if !(HEADER_BYTES..=MAX_NUMERICAL_REQUEST_BYTES).contains(&request.len()) {
            return Err(NumericalError::Wire);
        }
        let worker = self
            .workers
            .get(node)
            .ok_or(NumericalError::InvalidConfiguration)?;
        let mut outgoing = worker
            .client
            .post(worker.endpoint.clone())
            .header("Content-Type", "application/octet-stream")
            .header("X-Yukki-Numerical-Node", node);
        if let Some(backend) = worker.backend {
            outgoing = outgoing.header(BACKEND_HEADER, backend.wire_name());
        }
        let mut response = outgoing
            .body(request)
            .send()
            .await
            .map_err(classify_connect_error)?;
        if response.status() != StatusCode::OK
            || response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                != Some("application/octet-stream")
        {
            return Err(NumericalError::Transport);
        }
        check_backend_header(response.headers(), worker.backend)?;
        let declared = response.content_length().ok_or(NumericalError::Wire)?;
        if !((HEADER_BYTES + 32) as u64..=MAX_NUMERICAL_RESPONSE_BYTES as u64).contains(&declared) {
            return Err(NumericalError::Wire);
        }
        let declared = declared as usize;
        let mut result = Vec::with_capacity(declared);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| NumericalError::Transport)?
        {
            if chunk.len() > declared - result.len() {
                return Err(NumericalError::Wire);
            }
            result.extend_from_slice(&chunk);
        }
        if result.len() != declared {
            return Err(NumericalError::Wire);
        }
        Ok(result)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NumericalSolveOptions {
    pub timeout: Duration,
    pub max_coordinator_workspace_bytes: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NumericalEigenpair {
    pub attempt: [u8; 16],
    pub matrix_digest: [u8; 32],
    pub eigenvalue: f64,
    pub eigenvector: Vec<f64>,
    pub residual_norm: f64,
    pub iterations: usize,
}

fn check_stop(cancellation: &AtomicBool, deadline: Instant) -> Result<(), NumericalError> {
    if cancellation.load(Ordering::Acquire) {
        Err(NumericalError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(NumericalError::Deadline)
    } else {
        Ok(())
    }
}

async fn wait_cancel(cancellation: &AtomicBool) {
    while !cancellation.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Shared admission formula for primaries and any potential standby.
fn partition_reservation(
    partition: &RowPartition,
    columns: usize,
    accelerator: bool,
) -> Result<(u64, u64), NumericalError> {
    let rows = partition.rows();
    let nnz = partition.nonzeros() as usize;
    let request = frame_size(rows, nnz, columns) as u64;
    let response = (HEADER_BYTES + 32 + rows * 8) as u64;
    let transfer = 2 * (request + response);
    let decoded = ((rows + 1) * 8 + nnz * 12 + (columns + rows) * 8) as u64;
    // CUDA has a bounded second copy on device and a temporary host result.
    // Reserve it conservatively for every worker when any CUDA endpoint exists.
    let transient = transfer
        + decoded
        + if accelerator {
            decoded + (rows * 8) as u64
        } else {
            0
        };
    let reserved = partition
        .workspace_bytes
        .checked_add(transient)
        .ok_or(NumericalError::Budget)?;
    Ok((reserved, transfer))
}

fn check_budget(
    job: &DistributedEigenJob,
    plan: &PartitionPlan,
    offers: &[WorkerOffer],
    options: NumericalSolveOptions,
    checkpointing: bool,
    accelerator: bool,
) -> Result<u64, NumericalError> {
    let mut worker_total = 0_u64;
    let mut largest_transfer = 0_u64;
    for partition in &plan.partitions {
        let (reserved, transfer) = partition_reservation(partition, plan.rows, accelerator)?;
        let offer = offers
            .iter()
            .find(|offer| offer.node_id == partition.node_id)
            .ok_or(NumericalError::InvalidConfiguration)?;
        if reserved > offer.max_workspace_bytes || reserved > job.max_workspace_bytes_per_node {
            return Err(NumericalError::Budget);
        }
        worker_total = worker_total
            .checked_add(reserved)
            .ok_or(NumericalError::Budget)?;
        largest_transfer = largest_transfer.max(transfer);
    }
    let steps = job.max_iterations.min(job.rows) as u64;
    let rows = plan.rows as u64;
    // The coordinator owns the full Krylov basis and temporary/global vectors;
    // only one partition request is in flight at a time.
    // Allow for one serialized snapshot alongside the live basis. Checkpoints
    // are sized from the admitted job, never a count supplied by a file.
    let snapshot = if checkpointing {
        checkpoint::buffer_size(plan.rows, steps as usize) as u64
    } else {
        0
    };
    let coordinator = rows * steps * 8
        + rows * 12 * 8
        + steps * steps * 8 * 8
        + largest_transfer
        + 64 * 1024
        + snapshot;
    if coordinator > options.max_coordinator_workspace_bytes
        || coordinator > MAX_COORDINATOR_WORKSPACE_BYTES
        || worker_total
            .checked_add(coordinator)
            .ok_or(NumericalError::Budget)?
            > job.max_total_workspace_bytes
    {
        return Err(NumericalError::Budget);
    }
    Ok(coordinator)
}

struct SolveContext<'a, T> {
    matrix: NumericalCsr<'a>,
    plan: &'a PartitionPlan,
    attempt: [u8; 16],
    digest: [u8; 32],
    transport: &'a T,
    cancellation: &'a AtomicBool,
    deadline: Instant,
    failover: Option<FailoverState>,
    recovery_ranker: Option<RecoveryRanker<'a>>,
    predictor: Option<PredictivePlanner<'a>>,
}

impl<T: NumericalTransport> SolveContext<'_, T> {
    async fn global_spmv(&mut self, round: u32, input: &[f64]) -> Result<Vec<f64>, NumericalError> {
        // Each retry discards the entire partial output and gets a fresh attempt
        // ID. All partitions must return under the same attempt before commit.
        'round: loop {
            let mut output = vec![0.0; self.matrix.rows];
            for (index, partition) in self.plan.partitions.iter().enumerate() {
                check_stop(self.cancellation, self.deadline)?;
                let node = self
                    .failover
                    .as_ref()
                    .map_or(partition.node_id.as_str(), |f| f.node(index));
                let (wire, binding) = encode_request(
                    self.matrix,
                    partition,
                    self.attempt,
                    self.digest,
                    round,
                    input,
                )?;
                let response = tokio::select! {
                    biased;
                    _ = wait_cancel(self.cancellation) => return Err(NumericalError::Cancelled),
                    _ = tokio::time::sleep_until(self.deadline) => return Err(NumericalError::Deadline),
                    result = self.transport.exchange(node, wire) => result,
                };
                let bytes = match response {
                    Err(NumericalError::WorkerUnavailable) => {
                        check_stop(self.cancellation, self.deadline)?;
                        if let Some(failover) = &mut self.failover {
                            let attempt = Uuid::new_v4();
                            failover.replace(
                                index,
                                partition,
                                round,
                                attempt,
                                self.recovery_ranker.as_mut(),
                                self.predictor.as_mut(),
                            )?;
                            self.attempt = *attempt.as_bytes();
                            continue 'round;
                        }
                        return Err(NumericalError::WorkerUnavailable);
                    }
                    result => result?,
                };
                let slice = decode_response(&bytes, &binding)?;
                output[partition.row_start..partition.row_end].copy_from_slice(&slice);
            }
            check_stop(self.cancellation, self.deadline)?;
            return Ok(output);
        }
    }
}

fn dot(lhs: &[f64], rhs: &[f64]) -> Result<f64, NumericalError> {
    let mut sum = 0.0;
    let mut compensation = 0.0;
    for (&a, &b) in lhs.iter().zip(rhs) {
        let adjusted = a * b - compensation;
        let next = sum + adjusted;
        compensation = (next - sum) - adjusted;
        sum = next;
        if !sum.is_finite() || !compensation.is_finite() {
            return Err(NumericalError::Numerical);
        }
    }
    Ok(sum)
}

fn norm(values: &[f64]) -> Result<f64, NumericalError> {
    if values.iter().any(|value| !value.is_finite()) {
        return Err(NumericalError::Numerical);
    }
    let norm = values
        .iter()
        .fold(0.0_f64, |total, &value| total.hypot(value));
    if norm.is_finite() {
        Ok(norm)
    } else {
        Err(NumericalError::Numerical)
    }
}

fn normalize(values: &mut [f64]) -> Result<(), NumericalError> {
    let length = norm(values)?;
    if length == 0.0 {
        return Err(NumericalError::Numerical);
    }
    for value in values {
        *value /= length;
    }
    Ok(())
}

fn subtract_scaled(target: &mut [f64], source: &[f64], scale: f64) {
    for (value, &base) in target.iter_mut().zip(source) {
        *value -= scale * base;
    }
}

fn verify_residual(
    matrix: NumericalCsr<'_>,
    eigenvector: &[f64],
    eigenvalue: f64,
    cancellation: &AtomicBool,
    deadline: Instant,
) -> Result<f64, NumericalError> {
    let mut residual = Vec::with_capacity(matrix.rows);
    for (row, &component) in eigenvector.iter().enumerate() {
        check_stop(cancellation, deadline)?;
        let first = matrix.row_offsets[row] as usize;
        let last = matrix.row_offsets[row + 1] as usize;
        let mut sum = 0.0;
        let mut compensation = 0.0;
        for index in first..last {
            let product = matrix.values[index] * eigenvector[matrix.column_indices[index] as usize];
            let adjusted = product - compensation;
            let next = sum + adjusted;
            compensation = (next - sum) - adjusted;
            sum = next;
            if !sum.is_finite() || !compensation.is_finite() {
                return Err(NumericalError::Numerical);
            }
        }
        residual.push(sum - eigenvalue * component);
    }
    norm(&residual)
}

/// At a resumable boundary, k completed rounds have k alphas, k betas,
/// and k + 1 basis vectors. The last vector is the input to the next SpMV.
struct LanczosState {
    basis: Vec<Vec<f64>>,
    alphas: Vec<f64>,
    betas: Vec<f64>,
}

impl LanczosState {
    fn initial(job: &DistributedEigenJob, steps: usize) -> Result<Self, NumericalError> {
        let mut state = job.seed;
        let mut q = Vec::with_capacity(job.rows);
        for _ in 0..job.rows {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            q.push((state >> 11) as f64 / ((1_u64 << 53) as f64) - 0.5);
        }
        normalize(&mut q)?;
        let mut basis = Vec::with_capacity(steps);
        basis.push(q);
        Ok(Self {
            basis,
            alphas: Vec::with_capacity(steps),
            betas: Vec::with_capacity(steps - 1),
        })
    }
}

/// Full coordinator-owned Lanczos loop with two-pass reorthogonalization.
/// Remote workers execute row-local SpMV only; the coordinator assembles
/// global vectors in stable partition order and independently checks the final
/// eigenpair against the original CSR. No result is returned on cancellation,
/// timeout, transport error, non-finite output, or failed residual verification.
/// This entry point always starts from the seed and performs no checkpoint I/O.
/// See [`solve_distributed_lanczos_with_checkpoint`] for explicit recovery.
pub async fn solve_distributed_lanczos<T: NumericalTransport>(
    matrix: NumericalCsr<'_>,
    job: &DistributedEigenJob,
    offers: &[WorkerOffer],
    transport: &T,
    cancellation: &AtomicBool,
    options: NumericalSolveOptions,
) -> Result<NumericalEigenpair, NumericalError> {
    solve_distributed_lanczos_with_failover(
        matrix,
        job,
        offers,
        transport,
        cancellation,
        NumericalContinuityOptions {
            solve: options,
            checkpoint: None,
            standbys: &[],
        },
    )
    .await
    .map(|r| r.eigenpair)
}

/// Persist each complete nonterminal round or explicitly continue a saved solve.
/// A resume rebuilds the plan, rechecks the budgets, and uses a fresh attempt
/// UUID and deadline. The final residual is always recomputed locally.
pub async fn solve_distributed_lanczos_with_checkpoint<T: NumericalTransport>(
    matrix: NumericalCsr<'_>,
    job: &DistributedEigenJob,
    offers: &[WorkerOffer],
    transport: &T,
    cancellation: &AtomicBool,
    options: NumericalSolveOptions,
    checkpoint: LanczosCheckpoint<'_>,
) -> Result<NumericalEigenpair, NumericalError> {
    solve_distributed_lanczos_with_failover(
        matrix,
        job,
        offers,
        transport,
        cancellation,
        NumericalContinuityOptions {
            solve: options,
            checkpoint: Some(checkpoint),
            standbys: &[],
        },
    )
    .await
    .map(|r| r.eigenpair)
}

/// Opt-in bounded reassignment of an unchanged logical FP64 partition to an
/// explicitly configured standby. Retry only on typed TCP connection refusal.
/// Exhaustion, authentication/HTTP failures, invalid responses and ambiguous
/// disconnects abort the solve. The original deadline and residual check hold.
/// Standby assignments are invocation-local; resume rebuilds the primary plan.
pub async fn solve_distributed_lanczos_with_failover<T: NumericalTransport>(
    matrix: NumericalCsr<'_>,
    job: &DistributedEigenJob,
    offers: &[WorkerOffer],
    transport: &T,
    cancellation: &AtomicBool,
    continuity: NumericalContinuityOptions<'_>,
) -> Result<NumericalContinuityResult, NumericalError> {
    solve_distributed_lanczos_inner(
        matrix,
        job,
        offers,
        transport,
        cancellation,
        continuity,
        RecoveryPolicy::Default,
    )
    .await
}

/// Explicit environmental recovery. The trusted collector may update its
/// bounded feed while this solve runs. Only a confirmed TCP refusal consults
/// the feed, and only already-admitted, unused standbys may be selected.
pub async fn solve_distributed_lanczos_with_environment<T: NumericalTransport>(
    matrix: NumericalCsr<'_>,
    job: &DistributedEigenJob,
    offers: &[WorkerOffer],
    transport: &T,
    cancellation: &AtomicBool,
    continuity: NumericalContinuityOptions<'_>,
    environment: &RecoveryEnvironmentFeed,
) -> Result<NumericalContinuityResult, NumericalError> {
    solve_distributed_lanczos_inner(
        matrix,
        job,
        offers,
        transport,
        cancellation,
        continuity,
        RecoveryPolicy::Environmental(environment),
    )
    .await
}

/// Opt-in conservative standby readiness planning at safe round boundaries.
/// Forecasts may prepare one already-admitted standby per at-risk partition;
/// only confirmed TCP refusal can use a still-fresh plan, never a forecast alone.
pub async fn solve_distributed_lanczos_with_prediction<T: NumericalTransport>(
    matrix: NumericalCsr<'_>,
    job: &DistributedEigenJob,
    offers: &[WorkerOffer],
    transport: &T,
    cancellation: &AtomicBool,
    continuity: NumericalContinuityOptions<'_>,
    prediction: PredictiveRecoveryOptions<'_>,
) -> Result<NumericalContinuityResult, NumericalError> {
    prediction.validate()?;
    solve_distributed_lanczos_inner(
        matrix,
        job,
        offers,
        transport,
        cancellation,
        continuity,
        RecoveryPolicy::Predictive(prediction),
    )
    .await
}

enum RecoveryPolicy<'a> {
    Default,
    Environmental(&'a RecoveryEnvironmentFeed),
    Predictive(PredictiveRecoveryOptions<'a>),
}

async fn solve_distributed_lanczos_inner<T: NumericalTransport>(
    matrix: NumericalCsr<'_>,
    job: &DistributedEigenJob,
    offers: &[WorkerOffer],
    transport: &T,
    cancellation: &AtomicBool,
    continuity: NumericalContinuityOptions<'_>,
    policy: RecoveryPolicy<'_>,
) -> Result<NumericalContinuityResult, NumericalError> {
    let (environment, prediction) = match policy {
        RecoveryPolicy::Default => (None, None),
        RecoveryPolicy::Environmental(feed) => (Some(feed), None),
        RecoveryPolicy::Predictive(options) => (Some(options.environment), Some(options)),
    };
    let NumericalContinuityOptions {
        solve: options,
        checkpoint,
        standbys,
    } = continuity;
    if (environment.is_some() && standbys.is_empty())
        || job.max_iterations > MAX_NUMERICAL_ITERATIONS
        || job.rows != matrix.rows
        || job.nonzeros != matrix.values.len() as u64
        || options.timeout.is_zero()
        || options.timeout > MAX_NUMERICAL_TIMEOUT
        || options.max_coordinator_workspace_bytes == 0
        || options.max_coordinator_workspace_bytes > MAX_COORDINATOR_WORKSPACE_BYTES
        || !(2..=MAX_DISTRIBUTED_NODES).contains(&offers.len())
        || offers.iter().any(|offer| !valid_node(&offer.node_id))
    {
        return Err(NumericalError::InvalidConfiguration);
    }
    let deadline = Instant::now() + options.timeout;
    job.validate()?;
    check_stop(cancellation, deadline)?;
    let digest = matrix.digest()?;
    if !job
        .matrix_digest_sha256
        .eq_ignore_ascii_case(&matrix_digest_hex(&digest))
    {
        return Err(NumericalError::InvalidMatrix);
    }
    let plan = PartitionPlan::build(job, matrix.row_offsets, offers)?;
    let accelerator = transport.reserves_accelerator_workspace();
    let mut coordinator = check_budget(
        job,
        &plan,
        offers,
        options,
        checkpoint.is_some(),
        accelerator,
    )?;
    // Additional bounded ranking/decision storage, only for the opt-in path.
    // The collector owns its separate bounded feed; no feed work occurs on
    // normal requests. Account for the extra invocation-local audit records.
    if environment.is_some() {
        const RECOVERY_RESERVE: u64 = MAX_DISTRIBUTED_NODES as u64 * 512 + 8 * 1024;
        // A separate bounded allowance for two-node trends, matching scratch,
        // one-readiness-plan reporting, and any use records; no remote lease.
        const PREDICTIVE_RESERVE: u64 = 64 * 1024;
        coordinator = coordinator
            .checked_add(
                RECOVERY_RESERVE
                    + if prediction.is_some() {
                        PREDICTIVE_RESERVE
                    } else {
                        0
                    },
            )
            .filter(|&bytes| {
                bytes <= options.max_coordinator_workspace_bytes
                    && bytes <= MAX_COORDINATOR_WORKSPACE_BYTES
            })
            .ok_or(NumericalError::Budget)?;
    }
    let failover = if standbys.is_empty() {
        None
    } else {
        Some(FailoverState::admit(
            job,
            &plan,
            standbys,
            coordinator,
            accelerator,
        )?)
    };
    let attempt = *Uuid::new_v4().as_bytes();
    let mut context = SolveContext {
        matrix,
        plan: &plan,
        attempt,
        digest,
        transport,
        cancellation,
        deadline,
        failover,
        recovery_ranker: environment.map(|feed| RecoveryRanker::new(feed, job.seed)),
        predictor: prediction.map(PredictivePlanner::new),
    };

    let steps = job.max_iterations.min(matrix.rows);
    let (session, restored) = match checkpoint {
        Some(config) => {
            let (session, restored) =
                checkpoint::Session::open(config, job, &plan, digest, cancellation, deadline)
                    .await?;
            (Some(session), restored)
        }
        None => (None, None),
    };
    let mut state = match restored {
        Some(state) => state,
        None => LanczosState::initial(job, steps)?,
    };
    for iteration in state.alphas.len()..steps {
        check_stop(cancellation, deadline)?;
        if let (Some(failover), Some(predictor)) = (&context.failover, &mut context.predictor) {
            failover.prepare_prediction(
                iteration as u32,
                predictor,
                deadline.saturating_duration_since(Instant::now()),
            );
        }
        let q = &state.basis[iteration];
        let mut work = context.global_spmv(iteration as u32, q).await?;
        let alpha = dot(q, &work)?;
        subtract_scaled(&mut work, q, alpha);
        if iteration > 0 {
            subtract_scaled(
                &mut work,
                &state.basis[iteration - 1],
                state.betas[iteration - 1],
            );
        }
        state.alphas.push(alpha);
        for _ in 0..2 {
            for vector in &state.basis {
                check_stop(cancellation, deadline)?;
                let projection = dot(vector, &work)?;
                subtract_scaled(&mut work, vector, projection);
            }
        }
        let beta = norm(&work)?;
        if iteration + 1 == steps || beta <= job.tolerance * alpha.abs().max(1.0) {
            break;
        }
        state.betas.push(beta);
        for value in &mut work {
            *value /= beta;
        }
        state.basis.push(work);
        if let Some(session) = &session {
            session.save(&state, cancellation, deadline).await?;
        }
    }

    let LanczosState {
        basis,
        alphas,
        betas,
    } = state;
    let dimension = alphas.len();
    let mut tridiagonal = vec![0.0; dimension * dimension];
    for (index, &alpha) in alphas.iter().enumerate() {
        tridiagonal[index * dimension + index] = alpha;
    }
    for (index, &beta) in betas.iter().enumerate() {
        tridiagonal[index * dimension + index + 1] = beta;
        tridiagonal[(index + 1) * dimension + index] = beta;
    }
    check_stop(cancellation, deadline)?;
    let ritz = symmetric_eigen_decomposition_with_options(
        &tridiagonal,
        dimension,
        (job.tolerance * 0.1).clamp(8.0 * f64::EPSILON, 1.0e-12),
        128,
    )?;
    let largest = dimension - 1;
    let eigenvalue = ritz.eigenvalues[largest];
    let mut eigenvector = vec![0.0; matrix.rows];
    for (index, vector) in basis.iter().enumerate() {
        subtract_scaled(
            &mut eigenvector,
            vector,
            -ritz.eigenvectors[index * dimension + largest],
        );
    }
    normalize(&mut eigenvector)?;
    let residual_norm = verify_residual(matrix, &eigenvector, eigenvalue, cancellation, deadline)?;
    if !eigenvalue.is_finite() || residual_norm > job.tolerance * eigenvalue.abs().max(1.0) {
        return Err(NumericalError::NotConverged);
    }
    check_stop(cancellation, deadline)?;
    Ok(NumericalContinuityResult {
        eigenpair: NumericalEigenpair {
            attempt: context.attempt,
            matrix_digest: digest,
            eigenvalue,
            eigenvector,
            residual_norm,
            iterations: dimension,
        },
        failovers: context.failover.map_or_else(Vec::new, |state| state.events),
        predictive_readiness: context.predictor.map(PredictivePlanner::finish),
    })
}

#[cfg(test)]
mod tests {
    mod recovery;
    mod worker_failover;
    use super::*;

    #[test]
    fn backend_profile_is_strict_and_duplicate_safe() {
        use reqwest::header::{HeaderMap, HeaderValue};
        use NumericalBackend::{CpuFp64, CudaFp64};
        let mut headers = HeaderMap::new();
        assert!(check_backend_header(&headers, None).is_ok());
        assert!(check_backend_header(&headers, Some(CpuFp64)).is_err());
        assert!(check_backend_header(&headers, Some(CudaFp64)).is_err());
        headers.insert(BACKEND_HEADER, HeaderValue::from_static("cpu-fp64"));
        assert!(check_backend_header(&headers, None).is_ok());
        assert!(check_backend_header(&headers, Some(CpuFp64)).is_ok());
        assert!(check_backend_header(&headers, Some(CudaFp64)).is_err());
        headers.insert(BACKEND_HEADER, HeaderValue::from_static("cuda-fp64"));
        assert!(check_backend_header(&headers, Some(CudaFp64)).is_ok());
        assert!(check_backend_header(&headers, None).is_err());
        headers.append(BACKEND_HEADER, HeaderValue::from_static("cuda-fp64"));
        assert!(check_backend_header(&headers, Some(CudaFp64)).is_err());
        headers.insert(BACKEND_HEADER, HeaderValue::from_static("npu-fp64"));
        assert!(check_backend_header(&headers, Some(CudaFp64)).is_err());
    }

    struct FixtureTransport {
        corrupt: bool,
    }

    fn read_u32(bytes: &[u8], index: usize) -> usize {
        u32::from_be_bytes(bytes[index..index + 4].try_into().unwrap()) as usize
    }

    fn read_f64(bytes: &[u8], index: usize) -> f64 {
        f64::from_be_bytes(bytes[index..index + 8].try_into().unwrap())
    }

    impl NumericalTransport for FixtureTransport {
        async fn exchange<'a>(
            &'a self,
            _node: &'a str,
            request: Vec<u8>,
        ) -> Result<Vec<u8>, NumericalError> {
            let columns = read_u32(&request, 64);
            let rows = read_u32(&request, 72);
            let nnz = read_u32(&request, 76);
            let indices_start = HEADER_BYTES + (rows + 1) * 4;
            let values_start = indices_start + nnz * 4;
            let input_start = values_start + nnz * 8;
            assert_eq!(request.len(), input_start + columns * 8);

            let mut result = request[..HEADER_BYTES].to_vec();
            result[4] = 2;
            result.extend_from_slice(&Sha256::digest(&request));
            for row in 0..rows {
                let start = read_u32(&request, HEADER_BYTES + row * 4);
                let end = read_u32(&request, HEADER_BYTES + (row + 1) * 4);
                let value = (start..end)
                    .map(|index| {
                        let col = read_u32(&request, indices_start + index * 4);
                        read_f64(&request, values_start + index * 8)
                            * read_f64(&request, input_start + col * 8)
                    })
                    .sum::<f64>();
                result.extend_from_slice(&value.to_be_bytes());
            }
            if self.corrupt {
                result[HEADER_BYTES] ^= 1;
            }
            Ok(result)
        }
    }

    struct ZeroTransport;

    impl NumericalTransport for ZeroTransport {
        async fn exchange<'a>(
            &'a self,
            _node: &'a str,
            request: Vec<u8>,
        ) -> Result<Vec<u8>, NumericalError> {
            let rows = read_u32(&request, 72);
            let mut response = request[..HEADER_BYTES].to_vec();
            response[4] = 2;
            response.extend_from_slice(&Sha256::digest(&request));
            response.resize(HEADER_BYTES + 32 + rows * 8, 0);
            Ok(response)
        }
    }

    struct StalledTransport;

    impl NumericalTransport for StalledTransport {
        async fn exchange<'a>(
            &'a self,
            _node: &'a str,
            _request: Vec<u8>,
        ) -> Result<Vec<u8>, NumericalError> {
            std::future::pending().await
        }
    }

    fn matrix() -> NumericalCsr<'static> {
        NumericalCsr {
            rows: 3,
            row_offsets: &[0, 2, 4, 5],
            column_indices: &[0, 1, 0, 1, 2],
            values: &[3.0, 1.0, 1.0, 3.0, 1.0],
        }
    }

    fn job() -> DistributedEigenJob {
        let matrix = matrix();
        DistributedEigenJob {
            job_id: "reference".into(),
            matrix_digest_sha256: matrix_digest_hex(&matrix.digest().unwrap()),
            rows: matrix.rows,
            nonzeros: matrix.values.len() as u64,
            symmetric: true,
            max_iterations: 3,
            tolerance: 1.0e-10,
            seed: 7,
            max_workspace_bytes_per_node: 2 * 1024 * 1024,
            max_total_workspace_bytes: 8 * 1024 * 1024,
        }
    }

    fn offers() -> Vec<WorkerOffer> {
        ["node-a", "node-b"]
            .into_iter()
            .map(|node| WorkerOffer {
                node_id: node.into(),
                max_rows: 3,
                max_nonzeros: 5,
                max_workspace_bytes: 2 * 1024 * 1024,
                compute_weight: 1,
            })
            .collect()
    }

    fn options() -> NumericalSolveOptions {
        NumericalSolveOptions {
            timeout: Duration::from_secs(2),
            max_coordinator_workspace_bytes: 1024 * 1024,
        }
    }

    #[tokio::test]
    async fn complete_reference_lanczos_and_fresh_recovery() {
        let cancellation = AtomicBool::new(false);
        let transport = FixtureTransport { corrupt: false };
        let first = solve_distributed_lanczos(
            matrix(),
            &job(),
            &offers(),
            &transport,
            &cancellation,
            options(),
        )
        .await
        .unwrap();
        let mut reversed = offers();
        reversed.reverse();
        let second = solve_distributed_lanczos(
            matrix(),
            &job(),
            &reversed,
            &transport,
            &cancellation,
            options(),
        )
        .await
        .unwrap();
        assert!((first.eigenvalue - 4.0).abs() < 1.0e-10);
        assert!(first.residual_norm < 1.0e-10);
        assert_eq!(first.eigenvector, second.eigenvector);
        assert_ne!(first.attempt, second.attempt);
    }

    #[tokio::test]
    async fn rejects_corrupt_binding_and_untrusted_digest() {
        let cancellation = AtomicBool::new(false);
        let corrupt = FixtureTransport { corrupt: true };
        assert!(matches!(
            solve_distributed_lanczos(
                matrix(),
                &job(),
                &offers(),
                &corrupt,
                &cancellation,
                options(),
            )
            .await,
            Err(NumericalError::Wire)
        ));
        let mut invalid = job();
        invalid.matrix_digest_sha256 = "a".repeat(64);
        assert!(matches!(
            solve_distributed_lanczos(
                matrix(),
                &invalid,
                &offers(),
                &corrupt,
                &cancellation,
                options(),
            )
            .await,
            Err(NumericalError::InvalidMatrix)
        ));
    }

    #[tokio::test]
    async fn independent_residual_rejects_finite_but_false_worker_results() {
        let cancellation = AtomicBool::new(false);
        assert!(matches!(
            solve_distributed_lanczos(
                matrix(),
                &job(),
                &offers(),
                &ZeroTransport,
                &cancellation,
                options(),
            )
            .await,
            Err(NumericalError::NotConverged)
        ));
    }

    #[tokio::test]
    async fn cancellation_and_deadline_never_publish_a_partial_result() {
        let cancellation = AtomicBool::new(false);
        let job = job();
        let offers = offers();
        let solve = solve_distributed_lanczos(
            matrix(),
            &job,
            &offers,
            &StalledTransport,
            &cancellation,
            options(),
        );
        // Drive cancellation independently while the transport is pending.
        let cancel = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            cancellation.store(true, Ordering::Release);
        };
        let (result, ()) = tokio::join!(solve, cancel);
        assert!(matches!(result, Err(NumericalError::Cancelled)));
        cancellation.store(false, Ordering::Release);
        let mut short = options();
        short.timeout = Duration::from_millis(20);
        assert!(matches!(
            solve_distributed_lanczos(
                matrix(),
                &job,
                &offers,
                &StalledTransport,
                &cancellation,
                short,
            )
            .await,
            Err(NumericalError::Deadline)
        ));
    }

    #[tokio::test]
    async fn accounting_rejects_extra_full_vector_and_wire_storage() {
        let cancellation = AtomicBool::new(false);
        let mut limited = job();
        limited.max_total_workspace_bytes = 1024;
        let result = solve_distributed_lanczos(
            matrix(),
            &limited,
            &offers(),
            &FixtureTransport { corrupt: false },
            &cancellation,
            options(),
        )
        .await;
        assert!(matches!(
            result,
            Err(NumericalError::Budget) | Err(NumericalError::Planning(_))
        ));
    }

    #[test]
    fn wire_matches_overhauled_reference_fixture() {
        let data = NumericalCsr {
            rows: 3,
            row_offsets: &[0, 0, 2, 3],
            column_indices: &[0, 2, 1],
            values: &[2.0, -1.0, 3.0],
        };
        let partition = RowPartition {
            partition_id: 1,
            node_id: "node-b".into(),
            row_start: 1,
            row_end: 3,
            nonzero_start: 0,
            nonzero_end: 3,
            workspace_bytes: 0,
        };
        let (request, binding) = encode_request(
            data,
            &partition,
            [0x11; 16],
            [0x22; 32],
            3,
            &[4.0, 5.0, 6.0],
        )
        .unwrap();
        assert_eq!(
            matrix_digest_hex(&binding.digest),
            "f500e66fb893d2ab1ec94c5af5ff3bd6de119357b12e694fcf4276b107239124"
        );
        let mut response = binding.header.to_vec();
        response.extend_from_slice(&Sha256::digest(&request));
        response.extend_from_slice(&2.0_f64.to_be_bytes());
        response.extend_from_slice(&15.0_f64.to_be_bytes());
        assert_eq!(
            decode_response(&response, &binding).unwrap(),
            vec![2.0, 15.0]
        );
        response.push(0);
        assert!(matches!(
            decode_response(&response, &binding),
            Err(NumericalError::Wire)
        ));
    }
}
