// SPDX-License-Identifier: GPL-3.0-only
//! Coordinator-local, authenticated snapshots of complete Lanczos rounds.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
};

use ring::hmac;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::time::Instant;

use super::{
    check_stop, norm, wait_cancel, DistributedEigenJob, LanczosState, NumericalError, PartitionPlan,
};

/// A new solve never overwrites a committed snapshot. Resume never falls back
/// to a fresh solve if the snapshot is missing, incompatible or corrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointMode {
    Create,
    Resume,
}

/// Use a dedicated, private, existing local directory per job. Keep the
/// independently generated 32-byte authentication key outside that directory.
/// The snapshot contains plaintext numerical data. Use a unique job ID per run.
pub struct LanczosCheckpoint<'a> {
    pub directory: &'a Path,
    pub key: &'a [u8; 32],
    pub mode: CheckpointMode,
}

#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("another coordinator holds the Lanczos checkpoint lock")]
    Busy,
    #[error("Lanczos checkpoint or pending file already exists, use resume or a new directory")]
    Exists,
    #[error("invalid, unauthenticated or incompatible Lanczos checkpoint")]
    Invalid,
    #[error("Lanczos checkpoint I/O failed: {0}")]
    Io(#[from] io::Error),
}

const MAGIC: &[u8; 8] = b"YLC1\0\0\0\0";
const HEADER: usize = MAGIC.len() + 32 + 1;
const TAG: usize = 32;
const SNAPSHOT: &str = "lanczos.chk";
const STAGING: &str = "lanczos.pending";
const LOCK: &str = "lanczos.lock";

// Only called with admitted job bounds (rows <= 4096, steps <= 64).
fn encoded_size(rows: usize, completed: usize) -> usize {
    HEADER + 8 * (2 * completed + rows * (completed + 1)) + TAG
}

pub(super) fn buffer_size(rows: usize, steps: usize) -> usize {
    // Include one sentinel byte to reject oversized files without reading to EOF.
    encoded_size(rows, steps - 1) + 1
}

// Bind the mathematical problem and the canonical worker plan. Admission
// budgets and timeouts are checked anew, independently of the saved state.
fn binding(job: &DistributedEigenJob, plan: &PartitionPlan, digest: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(MAGIC);
    hash.update(digest);
    hash.update((job.job_id.len() as u64).to_le_bytes());
    hash.update(job.job_id.as_bytes());
    hash.update(job.seed.to_le_bytes());
    hash.update(job.tolerance.to_le_bytes());
    hash.update((job.max_iterations as u64).to_le_bytes());
    for part in &plan.partitions {
        hash.update((part.node_id.len() as u64).to_le_bytes());
        hash.update(part.node_id.as_bytes());
        hash.update((part.row_end as u64).to_le_bytes());
    }
    hash.finalize().into()
}

struct Codec {
    key: hmac::Key,
    binding: [u8; 32],
    rows: usize,
    steps: usize,
    tolerance: f64,
}

impl Codec {
    fn encode(&self, state: &LanczosState) -> Vec<u8> {
        let completed = state.alphas.len();
        let mut bytes = Vec::with_capacity(encoded_size(self.rows, completed));
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.binding);
        bytes.push(completed as u8);
        for value in state
            .alphas
            .iter()
            .chain(&state.betas)
            .chain(state.basis.iter().flatten())
        {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        let tag = hmac::sign(&self.key, &bytes);
        bytes.extend_from_slice(tag.as_ref());
        bytes
    }

    fn decode(&self, bytes: &[u8]) -> Result<LanczosState, CheckpointError> {
        use CheckpointError::Invalid;
        let (body, tag) = bytes.split_last_chunk::<TAG>().ok_or(Invalid)?;
        hmac::verify(&self.key, body, tag).map_err(|_| Invalid)?;
        let (header, data) = body.split_first_chunk::<HEADER>().ok_or(Invalid)?;
        let completed = usize::from(header[HEADER - 1]);
        if !header.starts_with(MAGIC)
            || header[MAGIC.len()..HEADER - 1] != self.binding
            || !(1..self.steps).contains(&completed)
            || bytes.len() != encoded_size(self.rows, completed)
        {
            return Err(Invalid);
        }

        // Decode directly into the admitted buffers. No file-supplied length
        // can trigger a larger allocation or an unchecked slice.
        let (coefficients, vectors) = data.as_chunks::<8>().0.split_at(2 * completed);
        let mut alphas = Vec::with_capacity(self.steps);
        let mut betas = Vec::with_capacity(self.steps - 1);
        for k in 0..completed {
            let alpha = f64::from_le_bytes(coefficients[k]);
            let beta = f64::from_le_bytes(coefficients[k + completed]);
            if !alpha.is_finite()
                || !beta.is_finite()
                || beta <= self.tolerance * alpha.abs().max(1.0)
            {
                return Err(Invalid);
            }
            alphas.push(alpha);
            betas.push(beta);
        }
        let mut basis = Vec::with_capacity(self.steps);
        for row in vectors.chunks_exact(self.rows) {
            let vector: Vec<_> = row.iter().copied().map(f64::from_le_bytes).collect();
            if (norm(&vector).map_err(|_| Invalid)? - 1.0).abs() > 1e-10 {
                return Err(Invalid);
            }
            basis.push(vector);
        }
        Ok(LanczosState {
            basis,
            alphas,
            betas,
        })
    }
}

// File I/O and fsync run off the async executor. If the caller stops waiting,
// an in-flight commit retains the lock until the blocking operation finishes.
async fn blocking<T: Send + 'static>(
    cancellation: &AtomicBool,
    deadline: Instant,
    operation: impl FnOnce() -> Result<T, CheckpointError> + Send + 'static,
) -> Result<T, NumericalError> {
    check_stop(cancellation, deadline)?;
    let task = tokio::task::spawn_blocking(operation);
    let result = tokio::select! {
        biased;
        _ = wait_cancel(cancellation) => return Err(NumericalError::Cancelled),
        _ = tokio::time::sleep_until(deadline) => return Err(NumericalError::Deadline),
        output = task => output.map_err(|e| CheckpointError::Io(io::Error::other(e)))?,
    };
    check_stop(cancellation, deadline)?;
    Ok(result?)
}

pub(super) struct Session {
    directory: PathBuf,
    _lock: File,
    codec: Codec,
}

fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

impl Session {
    pub(super) async fn open(
        config: LanczosCheckpoint<'_>,
        job: &DistributedEigenJob,
        plan: &PartitionPlan,
        digest: [u8; 32],
        cancellation: &AtomicBool,
        deadline: Instant,
    ) -> Result<(Arc<Self>, Option<LanczosState>), NumericalError> {
        let directory = config.directory.to_owned();
        let mode = config.mode;
        let codec = Codec {
            key: hmac::Key::new(hmac::HMAC_SHA256, config.key),
            binding: binding(job, plan, digest),
            rows: job.rows,
            steps: job.max_iterations.min(job.rows),
            tolerance: job.tolerance,
        };
        blocking(cancellation, deadline, move || {
            let directory = fs::canonicalize(directory)?;
            let lock = private_file()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(directory.join(LOCK))?;
            if !lock.metadata()?.is_file() {
                return Err(CheckpointError::Invalid);
            }
            match lock.try_lock() {
                Ok(()) => {}
                Err(fs::TryLockError::WouldBlock) => return Err(CheckpointError::Busy),
                Err(fs::TryLockError::Error(e)) => return Err(e.into()),
            }
            let session = Arc::new(Self {
                directory,
                _lock: lock,
                codec,
            });
            let path = session.directory.join(SNAPSHOT);
            let state = match mode {
                CheckpointMode::Create => {
                    for reserved in [path, session.directory.join(STAGING)] {
                        match fs::symlink_metadata(reserved) {
                            Ok(_) => return Err(CheckpointError::Exists),
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                    None
                }
                CheckpointMode::Resume => {
                    let file = private_file().read(true).open(path)?;
                    let limit = buffer_size(session.codec.rows, session.codec.steps);
                    let metadata = file.metadata()?;
                    if !metadata.is_file() || metadata.len() >= limit as u64 {
                        return Err(CheckpointError::Invalid);
                    }
                    let mut bytes = Vec::with_capacity(limit);
                    file.take(limit as u64).read_to_end(&mut bytes)?;
                    let restored = session.codec.decode(&bytes)?;
                    // Only a verified resume may discard an interrupted write
                    // in this job's reserved scratch slot.
                    match fs::remove_file(session.directory.join(STAGING)) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                    Some(restored)
                }
            };
            Ok((session, state))
        })
        .await
    }

    pub(super) async fn save(
        self: &Arc<Self>,
        state: &LanczosState,
        cancellation: &AtomicBool,
        deadline: Instant,
    ) -> Result<(), NumericalError> {
        check_stop(cancellation, deadline)?;
        let bytes = self.codec.encode(state);
        let session = Arc::clone(self);
        blocking(cancellation, deadline, move || session.commit(&bytes)).await
    }

    fn commit(&self, bytes: &[u8]) -> Result<(), CheckpointError> {
        let pending = self.directory.join(STAGING);
        let mut file = private_file().write(true).create_new(true).open(&pending)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(pending, self.directory.join(SNAPSHOT))?;
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn even_authenticated_records_must_describe_a_valid_next_round() {
        let codec = Codec {
            key: hmac::Key::new(hmac::HMAC_SHA256, &[5; 32]),
            binding: [9; 32],
            rows: 2,
            steps: 2,
            tolerance: 1e-10,
        };
        let valid = codec.encode(&LanczosState {
            basis: vec![vec![1., 0.], vec![0., 1.]],
            alphas: vec![3.],
            betas: vec![1.],
        });
        assert!(codec.decode(&valid).is_ok());
        let mut body = valid[..valid.len() - TAG].to_vec();
        let reject = |mut bytes: Vec<u8>| {
            let tag = hmac::sign(&codec.key, &bytes);
            bytes.extend_from_slice(tag.as_ref());
            assert!(matches!(
                codec.decode(&bytes),
                Err(CheckpointError::Invalid)
            ));
        };
        for (offset, value) in [(0, 0), (HEADER - 1, 0), (HEADER - 1, 2), (HEADER - 1, 255)] {
            let mut bytes = body.clone();
            bytes[offset] = value;
            reject(bytes);
        }
        for (index, value) in [
            (0, f64::NAN),
            (1, 0.0),
            (1, f64::INFINITY),
            (2, 2.0),
            (4, f64::NAN),
        ] {
            let mut bytes = body.clone();
            let offset = HEADER + index * 8;
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            reject(bytes);
        }
        reject(body[..body.len() - 8].to_vec());
        body.push(0);
        reject(body);
    }
}
