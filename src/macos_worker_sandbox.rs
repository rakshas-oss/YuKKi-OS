//! macOS Seatbelt confinement for one supervised WASM worker.
//!
//! The worker receives a private workspace, a Wasmtime-enforced guest-memory
//! ceiling, CPU/file/descriptor limits, and a deny-by-default Seatbelt profile.
//! macOS does not provide a usable RLIMIT_RSS hard cap; this policy does not
//! claim to bound the complete host process RSS. Network and process creation
//! remain denied.

use std::{
    env, fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum MacOsSandboxError {
    #[error("invalid macOS sandbox policy: {0}")]
    InvalidPolicy(String),
    #[error("macOS sandbox setup failed: {0}")]
    Setup(String),
}

#[derive(Clone, Debug)]
pub struct MacOsWorkerSandboxLimits {
    pub memory_bytes: u64,
    pub cpu_seconds: u64,
}

impl MacOsWorkerSandboxLimits {
    pub fn validate(&self) -> Result<(), MacOsSandboxError> {
        if !(64 * 1024..=512 * 1024 * 1024).contains(&self.memory_bytes)
            || self.cpu_seconds == 0
            || self.cpu_seconds > 3600
        {
            return Err(MacOsSandboxError::InvalidPolicy(
                "macOS sandbox requires a 64 KiB..=512 MiB guest-memory limit and a finite 1..=3600 second CPU limit"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Return a deny-by-default Seatbelt profile for the specified worker.
/// The supervisor runs the worker through /usr/bin/sandbox-exec; this wrapper
/// applies the profile before the worker process begins executing.
pub fn seatbelt_profile(workspace: &Path, executable: &Path) -> Result<String, MacOsSandboxError> {
    let workspace = validate_private_workspace(workspace)?;
    let executable = executable.canonicalize().map_err(|error| {
        MacOsSandboxError::Setup(format!("canonicalize worker executable: {error}"))
    })?;
    let workspace_text = safe_profile_path(&workspace)?;
    let executable_text = safe_profile_path(&executable)?;

    Ok(format!(
        r#"(version 1)
(deny default)
; Path lookup needs metadata on ancestor directories. This exposes metadata
; only; file contents remain limited to the explicit read-only roots below.
(allow file-read-metadata)
(allow file-read-data (literal "/"))
(allow file-read* (subpath "/System") (subpath "/System/Volumes/Preboot/Cryptexes/OS") (subpath "/System/Volumes/Preboot/Cryptexes/App") (subpath "/usr/lib") (subpath "/usr/libexec") (subpath "/usr/share") (subpath "/Library/Apple/System/Library") (subpath "/private/etc") (subpath "/private/var/db/dyld") (subpath "/private/var/db/timezone") (subpath "/private/var/folders") (literal "/dev/null") (literal "/dev/zero") (literal "/dev/urandom") (literal "{executable_text}") (subpath "{workspace_text}"))
(allow file-write* (subpath "{workspace_text}"))
(allow file-map-executable)
(allow sysctl-read)
(allow process-exec (literal "{executable_text}"))
(deny network*)
(deny process-fork)
"#,
    ))
}

/// The Seatbelt profile is installed by sandbox-exec before the worker starts.
/// This function performs the remaining per-process resource limits and
/// independently checks the private workspace before Wasmtime initialization.
pub fn apply_from_environment() -> Result<(), MacOsSandboxError> {
    if env::var("YUKKI_WORKER_SANDBOX").as_deref() != Ok("macos-seatbelt-v1") {
        return Err(MacOsSandboxError::InvalidPolicy(
            "macOS sandbox marker is missing or invalid".into(),
        ));
    }
    let workspace = env::var_os("YUKKI_WORKER_WORKSPACE")
        .map(PathBuf::from)
        .ok_or_else(|| MacOsSandboxError::InvalidPolicy("worker workspace is missing".into()))?;
    let memory_bytes = env_u64("YUKKI_WORKER_MEMORY_BYTES")?;
    let cpu_seconds = env_u64("YUKKI_WORKER_CPU_SECONDS")?;
    apply_resource_limits(
        &workspace,
        MacOsWorkerSandboxLimits {
            memory_bytes,
            cpu_seconds,
        },
    )
}

fn env_u64(name: &str) -> Result<u64, MacOsSandboxError> {
    env::var(name)
        .map_err(|_| MacOsSandboxError::InvalidPolicy(format!("{name} is missing")))?
        .parse::<u64>()
        .map_err(|_| MacOsSandboxError::InvalidPolicy(format!("{name} is not an integer")))
}

fn validate_private_workspace(workspace: &Path) -> Result<PathBuf, MacOsSandboxError> {
    let metadata = fs::symlink_metadata(workspace)
        .map_err(|error| MacOsSandboxError::Setup(format!("workspace metadata: {error}")))?;
    let canonical = workspace
        .canonicalize()
        .map_err(|error| MacOsSandboxError::Setup(format!("canonicalize workspace: {error}")))?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || canonical != workspace
    {
        return Err(MacOsSandboxError::InvalidPolicy(
            "workspace must be a canonical mode-0700 directory owned by the worker identity".into(),
        ));
    }
    Ok(canonical)
}

fn safe_profile_path(path: &Path) -> Result<String, MacOsSandboxError> {
    let value = path
        .to_str()
        .ok_or_else(|| MacOsSandboxError::InvalidPolicy("profile path is not UTF-8".into()))?;
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
    {
        return Err(MacOsSandboxError::InvalidPolicy(
            "profile path contains characters unsafe for Seatbelt profile interpolation".into(),
        ));
    }
    Ok(value.to_string())
}

fn apply_resource_limits(
    workspace: &Path,
    limits: MacOsWorkerSandboxLimits,
) -> Result<(), MacOsSandboxError> {
    limits.validate()?;
    let _ = validate_private_workspace(workspace)?;
    // Darwin's RLIMIT_RSS is not a usable hard memory limit: setrlimit()
    // returns EINVAL on supported CI runners. The configured memory_bytes
    // value is propagated to Wasmtime and enforced against guest linear memory
    // before instantiation. This does not cap host runtime/JIT RSS.
    let _guest_memory_limit = limits.memory_bytes;
    set_limit(libc::RLIMIT_CPU, limits.cpu_seconds)?;
    set_limit(libc::RLIMIT_FSIZE, 8 * 1024 * 1024)?;
    set_limit(libc::RLIMIT_NOFILE, 64)?;
    set_limit(libc::RLIMIT_CORE, 0)?;
    Ok(())
}

fn set_limit(resource: libc::c_int, value: u64) -> Result<(), MacOsSandboxError> {
    let limit = libc::rlimit {
        rlim_cur: value as libc::rlim_t,
        rlim_max: value as libc::rlim_t,
    };
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(MacOsSandboxError::Setup(format!(
            "setrlimit({resource}) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn macos_limits_reject_unbounded_values() {
        assert!(MacOsWorkerSandboxLimits {
            memory_bytes: 1,
            cpu_seconds: 60,
        }
        .validate()
        .is_err());
        assert!(MacOsWorkerSandboxLimits {
            memory_bytes: 256 * 1024 * 1024,
            cpu_seconds: 0,
        }
        .validate()
        .is_err());
        assert!(MacOsWorkerSandboxLimits {
            memory_bytes: 256 * 1024 * 1024,
            cpu_seconds: 60,
        }
        .validate()
        .is_ok());
        assert!(MacOsWorkerSandboxLimits {
            memory_bytes: 512 * 1024 * 1024 + 1,
            cpu_seconds: 60,
        }
        .validate()
        .is_err());
    }

    #[test]
    fn seatbelt_profile_denies_network_and_process_creation() {
        let workspace =
            std::env::temp_dir().join(format!("yukki-seatbelt-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&workspace).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
        // temp_dir() can contain a symlinked prefix on hosted macOS runners.
        // Pass the canonical path because production validation deliberately
        // rejects non-canonical workspace paths.
        let workspace = workspace.canonicalize().unwrap();

        let executable = std::env::current_exe().unwrap();
        let profile = seatbelt_profile(&workspace, &executable).unwrap();
        assert!(profile.contains("(allow file-read-metadata)"));
        assert!(profile.contains("(allow file-read-data (literal \"/\"))"));
        assert!(profile.contains("(subpath \"/usr/share\")"));
        assert!(profile.contains("(subpath \"/private/var/folders\")"));
        assert!(profile.contains("(literal \"/dev/null\")"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(deny process-fork)"));
        assert!(profile.contains("(allow process-exec"));
        assert!(profile.contains("(allow file-write*"));

        std::fs::remove_dir_all(workspace).unwrap();
    }

    #[test]
    fn seatbelt_profile_rejects_unquoted_path_characters() {
        assert!(safe_profile_path(Path::new("/tmp/unsafe worker")).is_err());
    }
}
