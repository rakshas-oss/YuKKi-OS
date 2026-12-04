//! Process-supervised execution for authenticated WASM handoff artifacts.
//!
//! The supervisor never executes transferred bytes in the YuKKi-OS process.
//! It starts a dedicated worker, sends one bounded digest-bound frame, and
//! kills the worker if the wall-clock deadline expires. The worker applies
//! Wasmtime fuel, stack and linear-memory limits. Operators must still run the
//! worker under an OS sandbox (dedicated UID, filesystem/network policy and
//! cgroup/job-object limits) before accepting hostile multi-tenant workloads.

use std::{path::PathBuf, process::Stdio, sync::Arc, time::Duration};

use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

pub const WORKER_PROTOCOL_MAGIC: &[u8; 4] = b"YKSW";
pub const WORKER_PROTOCOL_VERSION: u8 = 1;
pub const MAX_WORKER_MODULE_BYTES: usize = 64 * 1024 * 1024;
const FRAME_HEADER_BYTES: usize = 52;

#[derive(Debug, Error)]
pub enum WasmWorkerError {
    #[error("invalid worker configuration: {0}")]
    InvalidConfig(String),
    #[error("WASM module rejected: {0}")]
    InvalidModule(String),
    #[error("worker capacity is saturated")]
    Saturated,
    #[error("worker process failed: {0}")]
    Process(String),
    #[error("worker execution deadline exceeded")]
    DeadlineExceeded,
    #[error("worker returned an invalid response")]
    InvalidResponse,
}

#[derive(Clone, Debug)]
pub struct WasmWorkerConfig {
    pub executable: PathBuf,
    pub max_concurrent_workers: usize,
    pub max_module_bytes: usize,
    pub max_fuel: u64,
    pub wall_time: Duration,
}

impl WasmWorkerConfig {
    pub fn validate(&self) -> Result<(), WasmWorkerError> {
        if self.executable.as_os_str().is_empty()
            || self.max_concurrent_workers == 0
            || self.max_concurrent_workers > 64
            || self.max_module_bytes == 0
            || self.max_module_bytes > MAX_WORKER_MODULE_BYTES
            || self.max_fuel == 0
            || self.wall_time.is_zero()
            || self.wall_time > Duration::from_secs(3600)
        {
            return Err(WasmWorkerError::InvalidConfig(
                "executable, concurrency (1..=64), module bound, fuel and wall deadline are required"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Bounded worker-process pool. Each call starts a fresh process so a trap,
/// panic, allocator failure or poisoned runtime cannot contaminate another
/// deployment. No broker/crawler executor is used for this work.
pub struct WasmWorkerSupervisor {
    config: WasmWorkerConfig,
    slots: Arc<Semaphore>,
}

impl WasmWorkerSupervisor {
    pub fn new(config: WasmWorkerConfig) -> Result<Self, WasmWorkerError> {
        config.validate()?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(config.max_concurrent_workers)),
            config,
        })
    }

    pub fn available_slots(&self) -> usize {
        self.slots.available_permits()
    }

    pub async fn execute(&self, wasm: &[u8]) -> Result<i32, WasmWorkerError> {
        if !(8..=self.config.max_module_bytes).contains(&wasm.len())
            || !wasm.starts_with(b"\0asm")
            || wasm.get(4..8) != Some(&[1, 0, 0, 0][..])
        {
            return Err(WasmWorkerError::InvalidModule(
                "expected a bounded WebAssembly core module".into(),
            ));
        }

        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| WasmWorkerError::Saturated)?;

        let config = self.config.clone();
        let bytes = wasm.to_vec();
        let operation = async move {
            let _permit: OwnedSemaphorePermit = permit;
            run_worker(config, bytes).await
        };

        timeout(self.config.wall_time, operation)
            .await
            .map_err(|_| WasmWorkerError::DeadlineExceeded)?
    }
}

async fn run_worker(config: WasmWorkerConfig, wasm: Vec<u8>) -> Result<i32, WasmWorkerError> {
    let mut child = Command::new(&config.executable)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| WasmWorkerError::Process(format!("spawn failed: {error}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| WasmWorkerError::Process("worker stdin was not piped".into()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| WasmWorkerError::Process("worker stdout was not piped".into()))?;

    let digest = Sha256::digest(&wasm);
    let mut header = [0u8; FRAME_HEADER_BYTES];
    header[..4].copy_from_slice(WORKER_PROTOCOL_MAGIC);
    header[4] = WORKER_PROTOCOL_VERSION;
    header[8..16].copy_from_slice(&config.max_fuel.to_be_bytes());
    header[16..20].copy_from_slice(&(wasm.len() as u32).to_be_bytes());
    header[20..52].copy_from_slice(&digest);

    stdin
        .write_all(&header)
        .await
        .map_err(|error| WasmWorkerError::Process(format!("write header failed: {error}")))?;
    stdin
        .write_all(&wasm)
        .await
        .map_err(|error| WasmWorkerError::Process(format!("write module failed: {error}")))?;
    // The worker validates that the request has no trailing bytes by reading
    // to EOF. Explicitly drop the pipe handle here; relying on AsyncWrite::shutdown
    // for child-pipe EOF is not portable across Tokio/platform implementations.
    drop(stdin);

    let mut response = [0u8; 4];
    stdout
        .read_exact(&mut response)
        .await
        .map_err(|error| WasmWorkerError::Process(format!("worker response failed: {error}")))?;
    let mut trailing = [0u8; 1];
    if stdout
        .read(&mut trailing)
        .await
        .map_err(|error| WasmWorkerError::Process(format!("worker output check failed: {error}")))?
        != 0
    {
        return Err(WasmWorkerError::InvalidResponse);
    }

    let status = child
        .wait()
        .await
        .map_err(|error| WasmWorkerError::Process(format!("worker wait failed: {error}")))?;
    if !status.success() {
        return Err(WasmWorkerError::Process(format!(
            "worker exited with status {status}"
        )));
    }
    Ok(i32::from_be_bytes(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> WasmWorkerConfig {
        WasmWorkerConfig {
            executable: PathBuf::from("/usr/bin/yukki_wasm_worker"),
            max_concurrent_workers: 2,
            max_module_bytes: 1024,
            max_fuel: 10_000,
            wall_time: Duration::from_secs(2),
        }
    }

    #[test]
    fn worker_config_rejects_unbounded_or_zero_limits() {
        let mut config = valid_config();
        config.max_concurrent_workers = 0;
        assert!(config.validate().is_err());
        config.max_concurrent_workers = 2;
        config.max_fuel = 0;
        assert!(config.validate().is_err());
        config.max_fuel = 10_000;
        config.max_module_bytes = MAX_WORKER_MODULE_BYTES + 1;
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn supervisor_rejects_bad_modules_before_spawning() {
        let supervisor = WasmWorkerSupervisor::new(valid_config()).unwrap();
        assert!(matches!(
            supervisor.execute(b"not wasm").await,
            Err(WasmWorkerError::InvalidModule(_))
        ));
        assert_eq!(supervisor.available_slots(), 2);
    }

    #[test]
    fn worker_protocol_header_has_fixed_offsets() {
        assert_eq!(FRAME_HEADER_BYTES, 4 + 1 + 3 + 8 + 4 + 32);
        assert_eq!(WORKER_PROTOCOL_MAGIC, b"YKSW");
    }
}
