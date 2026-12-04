//! Process-supervised execution for authenticated WASM handoff artifacts.
//!
//! The supervisor never executes transferred bytes in the YuKKi-OS process.
//! It starts a dedicated worker, sends one bounded digest-bound frame, and
//! kills the worker if the wall-clock deadline expires. The default constructor
//! is an unsandboxed development/test path. Production callers must use the
//! platform-specific sandboxed constructor (Linux cgroups/Landlock/seccomp,
//! Windows AppContainer/Job Object, or macOS Seatbelt).

use std::{path::PathBuf, process::Stdio, sync::Arc, time::Duration};

#[cfg(target_os = "macos")]
pub use crate::macos_worker_sandbox::MacOsWorkerSandboxLimits;
#[cfg(target_os = "windows")]
pub use crate::windows_worker_sandbox::WindowsWorkerSandboxConfig;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::fs::PermissionsExt;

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

/// Explicit host limits required by the Linux fail-closed worker launcher.
#[cfg(target_os = "linux")]
/// The service must already be placed in a cgroup-v2 whose effective limits
/// are at least as strict as these values.
#[derive(Clone, Debug)]
pub struct LinuxWorkerSandboxConfig {
    /// Pre-provisioned delegated cgroup-v2 directory, such as /sys/fs/cgroup/yukki-workers.
    pub cgroup_root: PathBuf,
    pub memory_bytes: u64,
    pub cpu_seconds: u64,
    pub cpu_quota_micros: u64,
    pub cpu_period_micros: u64,
    pub pids_limit: u64,
}

#[cfg(target_os = "linux")]
impl LinuxWorkerSandboxConfig {
    fn validate(&self) -> Result<(), WasmWorkerError> {
        if !self.cgroup_root.is_absolute()
            || self.memory_bytes < 64 * 1024 * 1024
            || self.cpu_seconds == 0
            || self.cpu_seconds > 3600
            || self.cpu_quota_micros == 0
            || self.cpu_period_micros == 0
            || self.cpu_quota_micros > self.cpu_period_micros.saturating_mul(64)
            || self.pids_limit == 0
            || self.pids_limit > 128
        {
            return Err(WasmWorkerError::InvalidConfig(
                "Linux sandbox requires finite memory (>=64 MiB), CPU, quota, period and PID limits"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Bounded worker-process pool. Each call starts a fresh process so a trap,
/// panic, allocator failure or poisoned runtime cannot contaminate another
/// deployment. No broker/crawler executor is used for this work.
#[derive(Clone)]
enum WorkerSandboxPolicy {
    #[cfg(target_os = "linux")]
    Linux(LinuxWorkerSandboxConfig),
    #[cfg(target_os = "windows")]
    Windows(crate::windows_worker_sandbox::WindowsWorkerSandboxConfig),
    #[cfg(target_os = "macos")]
    MacOs(crate::macos_worker_sandbox::MacOsWorkerSandboxLimits),
}

pub struct WasmWorkerSupervisor {
    config: WasmWorkerConfig,
    slots: Arc<Semaphore>,
    sandbox: Option<WorkerSandboxPolicy>,
}

impl WasmWorkerSupervisor {
    pub fn new(config: WasmWorkerConfig) -> Result<Self, WasmWorkerError> {
        config.validate()?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(config.max_concurrent_workers)),
            config,
            sandbox: None,
        })
    }

    /// Construct a supervisor that refuses to start a worker unless Linux
    /// Landlock, network-denying seccomp, non-root identity and finite cgroup-v2
    /// limits can all be installed and verified in the child.
    #[cfg(target_os = "linux")]
    pub fn new_linux_sandboxed(
        config: WasmWorkerConfig,
        sandbox: LinuxWorkerSandboxConfig,
    ) -> Result<Self, WasmWorkerError> {
        config.validate()?;
        sandbox.validate()?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(config.max_concurrent_workers)),
            config,
            sandbox: Some(WorkerSandboxPolicy::Linux(sandbox)),
        })
    }

    /// Construct a supervisor that requires macOS Seatbelt confinement and
    /// finite memory/CPU limits for each worker.
    #[cfg(target_os = "macos")]
    pub fn new_macos_sandboxed(
        config: WasmWorkerConfig,
        sandbox: crate::macos_worker_sandbox::MacOsWorkerSandboxLimits,
    ) -> Result<Self, WasmWorkerError> {
        config.validate()?;
        sandbox
            .validate()
            .map_err(|error| WasmWorkerError::InvalidConfig(error.to_string()))?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(config.max_concurrent_workers)),
            config,
            sandbox: Some(WorkerSandboxPolicy::MacOs(sandbox)),
        })
    }

    /// Construct a supervisor under a capability-free Windows AppContainer.
    /// The worker inherits that token and receives per-worker Job Object caps.
    #[cfg(target_os = "windows")]
    pub fn new_windows_sandboxed(
        config: WasmWorkerConfig,
        sandbox: crate::windows_worker_sandbox::WindowsWorkerSandboxConfig,
    ) -> Result<Self, WasmWorkerError> {
        config.validate()?;
        sandbox.validate().map_err(WasmWorkerError::InvalidConfig)?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(config.max_concurrent_workers)),
            config,
            sandbox: Some(WorkerSandboxPolicy::Windows(sandbox)),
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
        let sandbox = self.sandbox.clone();
        let bytes = wasm.to_vec();
        let operation = async move {
            let _permit: OwnedSemaphorePermit = permit;
            run_worker(config, bytes, sandbox).await
        };

        timeout(self.config.wall_time, operation)
            .await
            .map_err(|_| WasmWorkerError::DeadlineExceeded)?
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct WorkerWorkspace(PathBuf);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl WorkerWorkspace {
    fn create() -> Result<Self, WasmWorkerError> {
        let path = std::env::temp_dir().join(format!("yukki-wasm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).map_err(|error| {
            WasmWorkerError::Process(format!("create worker workspace: {error}"))
        })?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).map_err(
            |error| WasmWorkerError::Process(format!("secure worker workspace: {error}")),
        )?;
        let canonical = path.canonicalize().map_err(|error| {
            WasmWorkerError::Process(format!("canonicalize worker workspace: {error}"))
        })?;
        Ok(Self(canonical))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for WorkerWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
struct WorkerCgroup(PathBuf);

#[cfg(target_os = "linux")]
impl WorkerCgroup {
    fn create(policy: &LinuxWorkerSandboxConfig) -> Result<Self, WasmWorkerError> {
        let root = policy.cgroup_root.canonicalize().map_err(|error| {
            WasmWorkerError::Process(format!("resolve delegated cgroup root: {error}"))
        })?;
        if !root.starts_with("/sys/fs/cgroup") || !root.join("cgroup.controllers").is_file() {
            return Err(WasmWorkerError::InvalidConfig(
                "cgroup_root must be a delegated cgroup-v2 directory under /sys/fs/cgroup".into(),
            ));
        }
        let path = root.join(format!("worker-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path)
            .map_err(|error| WasmWorkerError::Process(format!("create worker cgroup: {error}")))?;
        let result = (|| {
            std::fs::write(path.join("memory.max"), policy.memory_bytes.to_string())?;
            std::fs::write(
                path.join("cpu.max"),
                format!("{} {}", policy.cpu_quota_micros, policy.cpu_period_micros),
            )?;
            std::fs::write(path.join("pids.max"), policy.pids_limit.to_string())?;
            if path.join("memory.swap.max").exists() {
                std::fs::write(path.join("memory.swap.max"), "0")?;
            }
            Ok::<(), std::io::Error>(())
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_dir(&path);
            return Err(WasmWorkerError::Process(format!(
                "configure worker cgroup (enable memory, cpu and pids controllers in the delegated subtree): {error}"
            )));
        }
        Ok(Self(path))
    }

    fn attach(&self, pid: u32) -> Result<(), WasmWorkerError> {
        std::fs::write(self.0.join("cgroup.procs"), pid.to_string()).map_err(|error| {
            WasmWorkerError::Process(format!("attach worker to bounded cgroup: {error}"))
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for WorkerCgroup {
    fn drop(&mut self) {
        if self.0.join("cgroup.kill").exists() {
            let _ = std::fs::write(self.0.join("cgroup.kill"), "1");
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}

#[cfg(not(target_os = "windows"))]
async fn run_worker(
    config: WasmWorkerConfig,
    wasm: Vec<u8>,
    sandbox: Option<WorkerSandboxPolicy>,
) -> Result<i32, WasmWorkerError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let workspace = if sandbox.is_some() {
        Some(WorkerWorkspace::create()?)
    } else {
        None
    };

    #[cfg(target_os = "linux")]
    let cgroup = match sandbox.as_ref() {
        Some(WorkerSandboxPolicy::Linux(policy)) => Some(WorkerCgroup::create(policy)?),
        _ => None,
    };

    let mut command = Command::new(&config.executable);
    #[cfg(target_os = "macos")]
    if let Some(WorkerSandboxPolicy::MacOs(_)) = sandbox.as_ref() {
        let workspace = workspace.as_ref().expect("sandbox workspace created");
        let executable = config.executable.canonicalize().map_err(|error| {
            WasmWorkerError::InvalidConfig(format!("resolve macOS worker executable: {error}"))
        })?;
        let profile = crate::macos_worker_sandbox::seatbelt_profile(&workspace.0, &executable)
            .map_err(|error| WasmWorkerError::InvalidConfig(error.to_string()))?;
        let sandbox_exec = PathBuf::from("/usr/bin/sandbox-exec");
        if !sandbox_exec.is_file() {
            return Err(WasmWorkerError::InvalidConfig(
                "macOS sandbox-exec is unavailable; refusing unsandboxed worker launch".into(),
            ));
        }
        command = Command::new(sandbox_exec);
        command
            .arg("-p")
            .arg(profile)
            .arg(executable)
            .current_dir(&workspace.0);
    }
    command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    match sandbox.as_ref() {
        #[cfg(target_os = "linux")]
        Some(WorkerSandboxPolicy::Linux(policy)) => {
            let workspace = workspace.as_ref().expect("sandbox workspace created");
            command
                .env("YUKKI_WORKER_SANDBOX", "linux-landlock-seccomp-v1")
                .env("YUKKI_WORKER_WORKSPACE", &workspace.0)
                .env("YUKKI_WORKER_MEMORY_BYTES", policy.memory_bytes.to_string())
                .env("YUKKI_WORKER_CPU_SECONDS", policy.cpu_seconds.to_string())
                .env(
                    "YUKKI_WORKER_CPU_QUOTA_US",
                    policy.cpu_quota_micros.to_string(),
                )
                .env(
                    "YUKKI_WORKER_CPU_PERIOD_US",
                    policy.cpu_period_micros.to_string(),
                )
                .env("YUKKI_WORKER_PIDS_LIMIT", policy.pids_limit.to_string());
        }
        #[cfg(target_os = "windows")]
        Some(WorkerSandboxPolicy::Windows(policy)) => {
            let workspace = workspace.as_ref().expect("sandbox workspace created");
            command
                .env("YUKKI_WORKER_SANDBOX", "windows-appcontainer-job-v1")
                .env("YUKKI_WORKER_WORKSPACE", &workspace.0)
                .env("YUKKI_WORKER_MEMORY_BYTES", policy.memory_bytes.to_string())
                .env(
                    "YUKKI_WORKER_CPU_RATE_PERCENT",
                    policy.cpu_rate_percent.to_string(),
                );
        }
        #[cfg(target_os = "macos")]
        Some(WorkerSandboxPolicy::MacOs(policy)) => {
            let workspace = workspace.as_ref().expect("sandbox workspace created");
            command
                .env("YUKKI_WORKER_SANDBOX", "macos-seatbelt-v1")
                .env("YUKKI_WORKER_WORKSPACE", &workspace.0)
                // Keep runtime scratch files inside the only writable path
                // admitted by the Seatbelt profile.
                .env("TMPDIR", &workspace.0)
                .env("YUKKI_WORKER_MEMORY_BYTES", policy.memory_bytes.to_string())
                .env("YUKKI_WORKER_CPU_SECONDS", policy.cpu_seconds.to_string());
        }
        None => {}
    }

    let mut child = command
        .spawn()
        .map_err(|error| WasmWorkerError::Process(format!("spawn failed: {error}")))?;

    #[cfg(target_os = "linux")]
    if let Some(cgroup) = cgroup.as_ref() {
        let pid = child
            .id()
            .ok_or_else(|| WasmWorkerError::Process("worker PID is unavailable".into()))?;
        if let Err(error) = cgroup.attach(pid) {
            let _ = child.kill().await;
            return Err(error);
        }
    }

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
    if let Err(error) = stdout.read_exact(&mut response).await {
        let status = child.wait().await.ok();
        let mut diagnostic = Vec::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_end(&mut diagnostic).await;
        }
        let detail = String::from_utf8_lossy(&diagnostic);
        return Err(WasmWorkerError::Process(format!(
            "worker response failed: {error}; exit={status:?}; stderr={}",
            if detail.trim().is_empty() {
                "<empty>"
            } else {
                detail.trim()
            }
        )));
    }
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

#[cfg(target_os = "windows")]
async fn run_worker(
    config: WasmWorkerConfig,
    wasm: Vec<u8>,
    sandbox: Option<WorkerSandboxPolicy>,
) -> Result<i32, WasmWorkerError> {
    match sandbox {
        Some(WorkerSandboxPolicy::Windows(policy)) => {
            let mut child = crate::windows_worker_sandbox::WindowsAppContainerWorker::spawn(
                &config.executable,
                &policy,
            )
            .map_err(WasmWorkerError::Process)?;
            let mut stdin = child.take_stdin().ok_or_else(|| {
                WasmWorkerError::Process("AppContainer worker stdin missing".into())
            })?;
            let mut stdout = child.take_stdout().ok_or_else(|| {
                WasmWorkerError::Process("AppContainer worker stdout missing".into())
            })?;
            let header = worker_header(&config, &wasm);
            stdin.write_all(&header).await.map_err(|error| {
                WasmWorkerError::Process(format!("write worker header: {error}"))
            })?;
            stdin.write_all(&wasm).await.map_err(|error| {
                WasmWorkerError::Process(format!("write worker module: {error}"))
            })?;
            drop(stdin);

            let mut response = [0u8; 4];
            stdout.read_exact(&mut response).await.map_err(|error| {
                WasmWorkerError::Process(format!("AppContainer worker response: {error}"))
            })?;
            let mut trailing = [0u8; 1];
            if stdout.read(&mut trailing).await.map_err(|error| {
                WasmWorkerError::Process(format!("AppContainer worker output check: {error}"))
            })? != 0
            {
                return Err(WasmWorkerError::InvalidResponse);
            }
            let exit_code = child.wait().await.map_err(WasmWorkerError::Process)?;
            if exit_code != 0 {
                return Err(WasmWorkerError::Process(format!(
                    "AppContainer worker exited with code {exit_code}"
                )));
            }
            Ok(i32::from_be_bytes(response))
        }
        None => run_worker_unrestricted_windows(config, wasm).await,
    }
}

#[cfg(target_os = "windows")]
async fn run_worker_unrestricted_windows(
    config: WasmWorkerConfig,
    wasm: Vec<u8>,
) -> Result<i32, WasmWorkerError> {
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
        .ok_or_else(|| WasmWorkerError::Process("worker stdin missing".into()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| WasmWorkerError::Process("worker stdout missing".into()))?;
    let header = worker_header(&config, &wasm);
    stdin
        .write_all(&header)
        .await
        .map_err(|error| WasmWorkerError::Process(format!("write worker header: {error}")))?;
    stdin
        .write_all(&wasm)
        .await
        .map_err(|error| WasmWorkerError::Process(format!("write worker module: {error}")))?;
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

#[cfg(target_os = "windows")]
fn worker_header(config: &WasmWorkerConfig, wasm: &[u8]) -> [u8; FRAME_HEADER_BYTES] {
    let digest = Sha256::digest(wasm);
    let mut header = [0u8; FRAME_HEADER_BYTES];
    header[..4].copy_from_slice(WORKER_PROTOCOL_MAGIC);
    header[4] = WORKER_PROTOCOL_VERSION;
    header[8..16].copy_from_slice(&config.max_fuel.to_be_bytes());
    header[16..20].copy_from_slice(&(wasm.len() as u32).to_be_bytes());
    header[20..52].copy_from_slice(&digest);
    header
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

    #[cfg(target_os = "linux")]
    #[test]
    fn sandboxed_supervisor_accepts_bounded_host_limits() {
        let sandbox = LinuxWorkerSandboxConfig {
            cgroup_root: PathBuf::from("/sys/fs/cgroup/yukki-workers"),
            memory_bytes: 512 * 1024 * 1024,
            cpu_seconds: 60,
            cpu_quota_micros: 100_000,
            cpu_period_micros: 100_000,
            pids_limit: 16,
        };
        let cloned = sandbox.clone();
        let supervisor = WasmWorkerSupervisor::new_linux_sandboxed(valid_config(), cloned).unwrap();
        assert_eq!(supervisor.available_slots(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sandboxed_supervisor_rejects_unbounded_host_limits() {
        let invalid = LinuxWorkerSandboxConfig {
            cgroup_root: PathBuf::from("/sys/fs/cgroup/yukki-workers"),
            memory_bytes: 0,
            cpu_seconds: 60,
            cpu_quota_micros: 100_000,
            cpu_period_micros: 100_000,
            pids_limit: 16,
        };
        assert!(WasmWorkerSupervisor::new_linux_sandboxed(valid_config(), invalid).is_err());
    }

    #[test]
    fn worker_protocol_header_has_fixed_offsets() {
        assert_eq!(FRAME_HEADER_BYTES, 4 + 1 + 3 + 8 + 4 + 32);
        assert_eq!(WORKER_PROTOCOL_MAGIC, b"YKSW");
    }
}
