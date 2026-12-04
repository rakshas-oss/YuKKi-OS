//! Linux fail-closed confinement for one supervised WASM worker.
//!
//! This module is deliberately opt-in. It requires a non-root service identity,
//! a pre-existing cgroup-v2 with finite memory/CPU/PID limits, Landlock support,
//! and seccomp. It does not create or silently weaken host cgroups.

use std::{
    env,
    ffi::CString,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use thiserror::Error;

const LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const LANDLOCK_ADD_RULE: libc::c_long = 445;
const LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;

#[cfg(target_arch = "x86_64")]
const SECCOMP_AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const SECCOMP_AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(target_arch = "arm")]
const SECCOMP_AUDIT_ARCH: u32 = 0x4000_0028;
#[cfg(target_arch = "x86")]
const SECCOMP_AUDIT_ARCH: u32 = 0x4000_0003;
#[cfg(target_arch = "riscv64")]
const SECCOMP_AUDIT_ARCH: u32 = 0xc000_00f3;
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "x86",
    target_arch = "riscv64"
)))]
const SECCOMP_AUDIT_ARCH: u32 = 0;

const ACCESS_EXECUTE: u64 = 1 << 0;
const ACCESS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_READ_FILE: u64 = 1 << 2;
const ACCESS_READ_DIR: u64 = 1 << 3;
const ACCESS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_MAKE_REG: u64 = 1 << 8;
const ACCESS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_REFER: u64 = 1 << 13;
const ACCESS_TRUNCATE: u64 = 1 << 14;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
    reserved: u32,
}

#[derive(Debug, Error)]
pub enum LinuxSandboxError {
    #[error("invalid Linux sandbox policy: {0}")]
    InvalidPolicy(String),
    #[error("required Linux sandbox facility unavailable: {0}")]
    Unsupported(String),
    #[error("Linux sandbox setup failed: {0}")]
    Setup(String),
}

#[derive(Clone, Copy, Debug)]
pub struct LinuxWorkerSandboxLimits {
    pub memory_bytes: u64,
    pub cpu_seconds: u64,
    pub cpu_quota_micros: u64,
    pub cpu_period_micros: u64,
    pub pids_limit: u64,
}

impl LinuxWorkerSandboxLimits {
    pub fn validate(&self) -> Result<(), LinuxSandboxError> {
        if self.memory_bytes < 64 * 1024 * 1024
            || self.cpu_seconds == 0
            || self.cpu_seconds > 3600
            || self.cpu_quota_micros == 0
            || self.cpu_period_micros == 0
            || self.cpu_quota_micros > self.cpu_period_micros.saturating_mul(64)
            || self.pids_limit == 0
            || self.pids_limit > 128
        {
            return Err(LinuxSandboxError::InvalidPolicy(
                "memory must be >=64 MiB; CPU, quota, period and PID limits must be finite and bounded"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Apply confinement after the worker has received and verified its one request,
/// but before Wasmtime is initialized or untrusted module bytes are executed.
pub fn apply_from_environment() -> Result<(), LinuxSandboxError> {
    if env::var("YUKKI_WORKER_SANDBOX").ok().as_deref() != Some("linux-landlock-seccomp-v1") {
        return Err(LinuxSandboxError::InvalidPolicy(
            "sandbox mode was not explicitly enabled by the supervisor".into(),
        ));
    }
    let workspace = env::var_os("YUKKI_WORKER_WORKSPACE")
        .map(PathBuf::from)
        .ok_or_else(|| LinuxSandboxError::InvalidPolicy("worker workspace is missing".into()))?;
    let limits = LinuxWorkerSandboxLimits {
        memory_bytes: env_u64("YUKKI_WORKER_MEMORY_BYTES")?,
        cpu_seconds: env_u64("YUKKI_WORKER_CPU_SECONDS")?,
        cpu_quota_micros: env_u64("YUKKI_WORKER_CPU_QUOTA_US")?,
        cpu_period_micros: env_u64("YUKKI_WORKER_CPU_PERIOD_US")?,
        pids_limit: env_u64("YUKKI_WORKER_PIDS_LIMIT")?,
    };
    apply(&workspace, limits)
}

fn env_u64(name: &str) -> Result<u64, LinuxSandboxError> {
    env::var(name)
        .map_err(|_| LinuxSandboxError::InvalidPolicy(format!("{name} is missing")))?
        .parse::<u64>()
        .map_err(|_| LinuxSandboxError::InvalidPolicy(format!("{name} is not an integer")))
}

fn apply(workspace: &Path, limits: LinuxWorkerSandboxLimits) -> Result<(), LinuxSandboxError> {
    limits.validate()?;
    if unsafe { libc::geteuid() } == 0 {
        return Err(LinuxSandboxError::Setup(
            "worker must run as a dedicated non-root service identity".into(),
        ));
    }

    let metadata = fs::symlink_metadata(workspace)
        .map_err(|error| LinuxSandboxError::Setup(format!("workspace metadata: {error}")))?;
    let canonical_workspace = workspace
        .canonicalize()
        .map_err(|error| LinuxSandboxError::Setup(format!("canonicalize workspace: {error}")))?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || canonical_workspace != workspace
    {
        return Err(LinuxSandboxError::Setup(
            "workspace must be a canonical, private directory owned by the worker identity (mode 0700)"
                .into(),
        ));
    }

    verify_cgroup_v2(limits)?;
    set_resource_limits(limits)?;
    env::set_current_dir(workspace)
        .map_err(|error| LinuxSandboxError::Setup(format!("set worker directory: {error}")))?;
    apply_landlock(workspace)?;
    apply_seccomp()
}

fn verify_cgroup_v2(limits: LinuxWorkerSandboxLimits) -> Result<(), LinuxSandboxError> {
    let cgroups = fs::read_to_string("/proc/self/cgroup").map_err(|error| {
        LinuxSandboxError::Unsupported(format!("cgroup-v2 membership: {error}"))
    })?;
    let relative = cgroups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| LinuxSandboxError::Unsupported("unified cgroup-v2 is required".into()))?;
    let directory = PathBuf::from("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    let memory = read_limit(&directory.join("memory.max"))?;
    let pids = read_limit(&directory.join("pids.max"))?;
    let cpu = fs::read_to_string(directory.join("cpu.max"))
        .map_err(|error| LinuxSandboxError::Unsupported(format!("cgroup cpu.max: {error}")))?;
    let mut fields = cpu.split_whitespace();
    let quota = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| LinuxSandboxError::Unsupported("cgroup CPU quota must be finite".into()))?;
    let period = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| LinuxSandboxError::Unsupported("cgroup CPU period is invalid".into()))?;

    if memory > limits.memory_bytes
        || pids > limits.pids_limit
        || (quota as u128) * (limits.cpu_period_micros as u128)
            > (limits.cpu_quota_micros as u128) * (period as u128)
    {
        return Err(LinuxSandboxError::Setup(
            "worker cgroup limits exceed the requested sandbox policy".into(),
        ));
    }
    Ok(())
}

fn read_limit(path: &Path) -> Result<u64, LinuxSandboxError> {
    let value = fs::read_to_string(path)
        .map_err(|error| LinuxSandboxError::Unsupported(format!("{}: {error}", path.display())))?;
    value.trim().parse::<u64>().map_err(|_| {
        LinuxSandboxError::Unsupported(format!(
            "{} must contain a finite numeric limit",
            path.display()
        ))
    })
}

fn set_resource_limits(limits: LinuxWorkerSandboxLimits) -> Result<(), LinuxSandboxError> {
    set_limit(libc::RLIMIT_AS, limits.memory_bytes)?;
    set_limit(libc::RLIMIT_CPU, limits.cpu_seconds)?;
    set_limit(libc::RLIMIT_FSIZE, 8 * 1024 * 1024)?;
    set_limit(libc::RLIMIT_NOFILE, 64)?;
    set_limit(libc::RLIMIT_CORE, 0)?;
    Ok(())
}

fn set_limit<R>(resource: R, value: u64) -> Result<(), LinuxSandboxError>
where
    R: TryInto<libc::c_int> + std::fmt::Display + Copy,
{
    // glibc exposes RLIMIT_* as an unsigned internal alias, while musl exposes
    // an integer type. Convert the public constants through a checked boundary
    // instead of depending on libc's private platform-specific alias.
    let resource: libc::c_int = resource.try_into().map_err(|_| {
        LinuxSandboxError::InvalidPolicy("rlimit resource identifier is out of range".into())
    })?;
    let limit = libc::rlimit {
        rlim_cur: value as libc::rlim_t,
        rlim_max: value as libc::rlim_t,
    };
    if unsafe { libc::setrlimit(resource as _, &limit) } != 0 {
        return Err(LinuxSandboxError::Setup(format!(
            "setrlimit({resource}) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn apply_landlock(workspace: &Path) -> Result<(), LinuxSandboxError> {
    let abi = unsafe {
        libc::syscall(
            LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 1 {
        return Err(LinuxSandboxError::Unsupported(format!(
            "Landlock ABI v1 or newer is required: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut handled = ACCESS_EXECUTE
        | ACCESS_WRITE_FILE
        | ACCESS_READ_FILE
        | ACCESS_READ_DIR
        | ACCESS_REMOVE_DIR
        | ACCESS_REMOVE_FILE
        | ACCESS_MAKE_CHAR
        | ACCESS_MAKE_DIR
        | ACCESS_MAKE_REG
        | ACCESS_MAKE_SOCK
        | ACCESS_MAKE_FIFO
        | ACCESS_MAKE_BLOCK
        | ACCESS_MAKE_SYM;
    if abi >= 2 {
        handled |= ACCESS_REFER;
    }
    if abi >= 3 {
        handled |= ACCESS_TRUNCATE;
    }
    let ruleset_attr = RulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            LANDLOCK_CREATE_RULESET,
            &ruleset_attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        ) as libc::c_int
    };
    if ruleset_fd < 0 {
        return Err(LinuxSandboxError::Setup(format!(
            "create Landlock ruleset: {}",
            std::io::Error::last_os_error()
        )));
    }

    let path = CString::new(workspace.as_os_str().as_encoded_bytes())
        .map_err(|_| LinuxSandboxError::InvalidPolicy("workspace path contains NUL".into()))?;
    let path_fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if path_fd < 0 {
        unsafe { libc::close(ruleset_fd) };
        return Err(LinuxSandboxError::Setup(format!(
            "open workspace for Landlock: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut workspace_access = ACCESS_WRITE_FILE
        | ACCESS_READ_FILE
        | ACCESS_READ_DIR
        | ACCESS_REMOVE_DIR
        | ACCESS_REMOVE_FILE
        | ACCESS_MAKE_DIR
        | ACCESS_MAKE_REG;
    if abi >= 2 {
        workspace_access |= ACCESS_REFER;
    }
    if abi >= 3 {
        workspace_access |= ACCESS_TRUNCATE;
    }
    let rule = PathBeneathAttr {
        allowed_access: workspace_access,
        parent_fd: path_fd,
        reserved: 0,
    };
    let add_result = unsafe {
        libc::syscall(
            LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule,
            0u32,
        )
    };
    unsafe { libc::close(path_fd) };
    if add_result != 0 {
        unsafe { libc::close(ruleset_fd) };
        return Err(LinuxSandboxError::Setup(format!(
            "add Landlock workspace rule: {}",
            std::io::Error::last_os_error()
        )));
    }

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe { libc::syscall(LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) } != 0
    {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(ruleset_fd) };
        return Err(LinuxSandboxError::Setup(format!(
            "restrict with Landlock: {error}"
        )));
    }
    unsafe { libc::close(ruleset_fd) };
    Ok(())
}

fn apply_seccomp() -> Result<(), LinuxSandboxError> {
    let denied = [
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
        libc::SYS_shutdown,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
    ];
    #[cfg(target_arch = "x86")]
    let denied = {
        let mut syscalls = denied.to_vec();
        syscalls.push(libc::SYS_socketcall);
        syscalls
    };
    if SECCOMP_AUDIT_ARCH == 0 {
        return Err(LinuxSandboxError::Unsupported(
            "seccomp syscall architecture is not explicitly supported".into(),
        ));
    }
    let mut filter = Vec::with_capacity(denied.len() * 2 + 8);
    // Reject ABI changes and x32 syscalls before evaluating syscall numbers;
    // otherwise an alternate syscall ABI could bypass the network deny list.
    filter.push(libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: 4,
    });
    filter.push(libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: 1,
        jf: 0,
        k: SECCOMP_AUDIT_ARCH,
    });
    filter.push(libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_KILL_PROCESS,
    });
    filter.push(libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: 0,
    });
    #[cfg(target_arch = "x86_64")]
    {
        filter.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        filter.push(libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_KILL_PROCESS,
        });
    }
    for syscall in denied {
        filter.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: syscall as u32,
        });
        filter.push(libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: (libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        });
    }
    filter.push(libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    });
    let mut program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &mut program as *mut libc::sock_fprog,
            )
        } != 0
    {
        return Err(LinuxSandboxError::Setup(format!(
            "install network-denying seccomp filter: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_limits_reject_unbounded_or_excessive_values() {
        let good = LinuxWorkerSandboxLimits {
            memory_bytes: 512 * 1024 * 1024,
            cpu_seconds: 60,
            cpu_quota_micros: 100_000,
            cpu_period_micros: 100_000,
            pids_limit: 16,
        };
        assert!(good.validate().is_ok());
        let mut bad = good;
        bad.pids_limit = 129;
        assert!(bad.validate().is_err());
        bad = good;
        bad.memory_bytes = 1;
        assert!(bad.validate().is_err());
    }
}
