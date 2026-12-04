//! Windows containment for the supervised WASM worker.
//!
//! The YuKKi service must itself run in a dedicated AppContainer with no
//! capabilities. Child workers inherit that restricted token; this module
//! additionally assigns each child to a hard-limited Job Object.

use std::{ffi::c_void, io, mem, ptr};

type Handle = *mut c_void;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_IS_APP_CONTAINER: u32 = 29;
const TOKEN_CAPABILITIES: u32 = 30;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
const JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION: u32 = 15;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0008;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0100;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0200;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_CPU_RATE_CONTROL_ENABLE: u32 = 0x1;
const JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP: u32 = 0x4;

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct BasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct ExtendedLimitInformation {
    basic_limit_information: BasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct CpuRateControlInformation {
    control_flags: u32,
    cpu_rate: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(
        job: Handle,
        info_class: u32,
        info: *const c_void,
        info_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
    fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        info_class: u32,
        info: *mut c_void,
        info_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[derive(Clone, Debug)]
pub struct WindowsWorkerSandboxConfig {
    pub memory_bytes: u64,
    /// Hard CPU cap as a percentage of one logical processor, 1 through 100.
    pub cpu_rate_percent: u8,
}

impl WindowsWorkerSandboxConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.memory_bytes < 64 * 1024 * 1024
            || usize::try_from(self.memory_bytes).is_err()
            || !(1..=100).contains(&self.cpu_rate_percent)
        {
            return Err(
                "Windows sandbox requires >=64 MiB memory and a 1..=100% CPU hard cap".into(),
            );
        }
        Ok(())
    }
}

/// Require a capability-free AppContainer identity. AppContainer networking
/// is opt-in through capabilities; requiring an empty capability list keeps
/// internetClient/privateNetworkClientServer absent by construction.
pub fn verify_current_process_appcontainer() -> Result<(), String> {
    verify_appcontainer_token()
}

pub fn apply_from_environment() -> Result<(), String> {
    if std::env::var("YUKKI_WORKER_SANDBOX").as_deref()
        != Ok("windows-appcontainer-job-v1")
    {
        return Err("Windows worker sandbox marker is missing or invalid".into());
    }
    verify_appcontainer_token()?;
    let mut in_job = 0;
    if unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut in_job) } == 0
        || in_job == 0
    {
        return Err("worker is not running in its bounded Windows Job Object".into());
    }
    Ok(())
}

fn verify_appcontainer_token() -> Result<(), String> {
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(format!(
            "OpenProcessToken failed: {}",
            io::Error::last_os_error()
        ));
    }
    let result = (|| {
        let mut is_appcontainer = 0u32;
        let mut returned = 0u32;
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_IS_APP_CONTAINER,
                &mut is_appcontainer as *mut u32 as *mut c_void,
                mem::size_of::<u32>() as u32,
                &mut returned,
            )
        } == 0
            || is_appcontainer == 0
        {
            return Err(
                "supervisor and worker must run under a dedicated Windows AppContainer".into(),
            );
        }

        let mut required = 0u32;
        unsafe {
            GetTokenInformation(
                token,
                TOKEN_CAPABILITIES,
                ptr::null_mut(),
                0,
                &mut required,
            );
        }
        if required < mem::size_of::<u32>() as u32 {
            return Err("could not inspect AppContainer capability list".into());
        }
        let mut storage = vec![0usize; required.div_ceil(mem::size_of::<usize>() as u32) as usize];
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_CAPABILITIES,
                storage.as_mut_ptr() as *mut c_void,
                required,
                &mut returned,
            )
        } == 0
        {
            return Err(format!(
                "query AppContainer capabilities failed: {}",
                io::Error::last_os_error()
            ));
        }
        let capability_count = unsafe { *(storage.as_ptr() as *const u32) };
        if capability_count != 0 {
            return Err(
                "AppContainer must have zero capabilities; network and broker capabilities are not permitted"
                    .into(),
            );
        }
        Ok(())
    })();
    unsafe {
        CloseHandle(token);
    }
    result
}

pub struct WindowsWorkerJob {
    handle: Handle,
}

// A Job Object HANDLE is process-wide kernel state and may be closed from any
// thread. Keeping the guard in the async supervisor future bounds its lifetime.
unsafe impl Send for WindowsWorkerJob {}

impl WindowsWorkerJob {
    pub fn create_and_assign(
        process: Handle,
        policy: &WindowsWorkerSandboxConfig,
    ) -> Result<Self, String> {
        policy.validate()?;
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(format!(
                "CreateJobObjectW failed: {}",
                io::Error::last_os_error()
            ));
        }
        let job = Self { handle };
        let mut limits: ExtendedLimitInformation = unsafe { mem::zeroed() };
        limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.basic_limit_information.active_process_limit = 1;
        limits.process_memory_limit = policy.memory_bytes as usize;
        limits.job_memory_limit = policy.memory_bytes as usize;

        if unsafe {
            SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                &limits as *const ExtendedLimitInformation as *const c_void,
                mem::size_of::<ExtendedLimitInformation>() as u32,
            )
        } == 0
        {
            return Err(format!(
                "configure Windows Job Object limits failed: {}",
                io::Error::last_os_error()
            ));
        }

        let cpu = CpuRateControlInformation {
            control_flags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            cpu_rate: u32::from(policy.cpu_rate_percent) * 100,
        };
        if unsafe {
            SetInformationJobObject(
                handle,
                JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
                &cpu as *const CpuRateControlInformation as *const c_void,
                mem::size_of::<CpuRateControlInformation>() as u32,
            )
        } == 0
        {
            return Err(format!(
                "configure Windows Job Object CPU hard cap failed: {}",
                io::Error::last_os_error()
            ));
        }

        if unsafe { AssignProcessToJobObject(handle, process) } == 0 {
            return Err(format!(
                "assign worker to Windows Job Object failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(job)
    }
}

impl Drop for WindowsWorkerJob {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE terminates the worker and
                // any descendants before the handle is released.
                CloseHandle(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_policy_rejects_unbounded_limits() {
        assert!(WindowsWorkerSandboxConfig {
            memory_bytes: 1,
            cpu_rate_percent: 50,
        }
        .validate()
        .is_err());
        assert!(WindowsWorkerSandboxConfig {
            memory_bytes: 512 * 1024 * 1024,
            cpu_rate_percent: 0,
        }
        .validate()
        .is_err());
        assert!(WindowsWorkerSandboxConfig {
            memory_bytes: 512 * 1024 * 1024,
            cpu_rate_percent: 100,
        }
        .validate()
        .is_ok());
    }
}
