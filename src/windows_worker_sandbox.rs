//! Per-worker Windows AppContainer and Job Object containment.
//!
//! The network-capable supervisor stays in its normal service context. Only
//! the worker is created with an AppContainer token, and its explicit handle
//! allowlist prevents accidental inheritance of unrelated service handles.

use std::{
    ffi::{c_void, OsStr},
    io, mem,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::FromRawHandle,
    },
    path::{Path, PathBuf},
    ptr,
};
use tokio::fs::File as TokioFile;

type Handle = *mut c_void;
type Sid = *mut c_void;

const TOKEN_QUERY: u32 = 8;
const TOKEN_IS_APP_CONTAINER: u32 = 29;
const TOKEN_CAPABILITIES: u32 = 30;
const JOB_EXTENDED_LIMITS: u32 = 9;
const JOB_CPU_RATE: u32 = 15;
const JOB_LIMIT_ACTIVE_PROCESS: u32 = 0x8;
const JOB_LIMIT_PROCESS_MEMORY: u32 = 0x100;
const JOB_LIMIT_JOB_MEMORY: u32 = 0x200;
const JOB_LIMIT_KILL_ON_CLOSE: u32 = 0x2000;
const JOB_CPU_ENABLE: u32 = 1;
const JOB_CPU_HARD_CAP: u32 = 4;
const ATTR_HANDLE_LIST: usize = 0x0002_0002;
const ATTR_SECURITY_CAPABILITIES: usize = 0x0002_0009;
const CREATE_SUSPENDED: u32 = 4;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x80000;
const CREATE_NO_WINDOW: u32 = 0x08000000;
const STARTF_USESTDHANDLES: u32 = 0x100;
const HANDLE_FLAG_INHERIT: u32 = 1;
const GENERIC_WRITE: u32 = 0x40000000;
const FILE_SHARE_WRITE: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const DUPLICATE_SAME_ACCESS: u32 = 2;
const INFINITE: u32 = 0xffff_ffff;
const WAIT_OBJECT_0: u32 = 0;
const HRESULT_ALREADY_EXISTS: u32 = 0x800700b7;
const APP_CONTAINER_NAME: &str = "YuKKiOS.WasmWorker";

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}
#[repr(C)]
struct SidAndAttributes {
    sid: Sid,
    attributes: u32,
}
#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: Sid,
    capabilities: *mut SidAndAttributes,
    capability_count: u32,
    reserved: u32,
}
#[repr(C)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_chars: u32,
    y_chars: u32,
    fill: u32,
    flags: u32,
    show: u16,
    reserved2_size: u16,
    reserved2: *mut u8,
    stdin: Handle,
    stdout: Handle,
    stderr: Handle,
}
#[repr(C)]
struct StartupInfoExW {
    startup: StartupInfoW,
    attributes: *mut c_void,
}
#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}
#[repr(C)]
struct IoCounters {
    read_ops: u64,
    write_ops: u64,
    other_ops: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
}
#[repr(C)]
struct BasicLimitInformation {
    process_time: i64,
    job_time: i64,
    flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_processes: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}
#[repr(C)]
struct ExtendedLimitInformation {
    basic: BasicLimitInformation,
    io: IoCounters,
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}
#[repr(C)]
struct CpuRateInformation {
    flags: u32,
    rate: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(job: Handle, class: u32, info: *const c_void, length: u32) -> i32;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
    fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
    fn CreatePipe(
        read_pipe: *mut Handle,
        write_pipe: *mut Handle,
        attributes: *const SecurityAttributes,
        size: u32,
    ) -> i32;
    fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        attributes: *const SecurityAttributes,
        creation: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *mut c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        app: *const u16,
        command: *mut u16,
        process_attrs: *const c_void,
        thread_attrs: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const u16,
        cwd: *const u16,
        startup: *const StartupInfoW,
        info: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(thread: Handle) -> u32;
    fn TerminateProcess(process: Handle, code: u32) -> i32;
    fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
    fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn DuplicateHandle(
        source_process: Handle,
        source: Handle,
        target_process: Handle,
        target: *mut Handle,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn FreeSid(sid: Sid) -> Sid;
    fn ConvertSidToStringSidW(sid: Sid, string_sid: *mut *mut u16) -> i32;
}
#[link(name = "userenv")]
unsafe extern "system" {
    fn CreateAppContainerProfile(
        name: *const u16,
        display: *const u16,
        description: *const u16,
        capabilities: *const SidAndAttributes,
        count: u32,
        sid: *mut Sid,
    ) -> i32;
    fn DeriveAppContainerSidFromAppContainerName(name: *const u16, sid: *mut Sid) -> i32;
    fn GetAppContainerFolderPath(sid_string: *const u16, path: *mut *mut u16) -> i32;
}
#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(memory: *mut c_void);
}

#[derive(Clone, Debug)]
pub struct WindowsWorkerSandboxConfig {
    pub memory_bytes: u64,
    /// Hard CPU cap as a percentage of one logical processor (1..=100).
    pub cpu_rate_percent: u8,
}
impl WindowsWorkerSandboxConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.memory_bytes < 64 * 1024 * 1024
            || usize::try_from(self.memory_bytes).is_err()
            || !(1..=100).contains(&self.cpu_rate_percent)
        {
            return Err("Windows sandbox requires >=64 MiB memory and a 1..=100% CPU cap".into());
        }
        Ok(())
    }
}

struct KernelHandle(Handle);
unsafe impl Send for KernelHandle {}
impl KernelHandle {
    fn new(handle: Handle) -> Result<Self, String> {
        if handle.is_null() || handle as isize == -1 {
            Err(format!(
                "invalid Windows handle: {}",
                io::Error::last_os_error()
            ))
        } else {
            Ok(Self(handle))
        }
    }
    fn raw(&self) -> Handle {
        self.0
    }
    fn close(&mut self) {
        if !self.0.is_null() && self.0 as isize != -1 {
            unsafe { CloseHandle(self.0) };
            self.0 = ptr::null_mut();
        }
    }
    fn into_raw(mut self) -> Handle {
        let h = self.0;
        self.0 = ptr::null_mut();
        h
    }
}
impl Drop for KernelHandle {
    fn drop(&mut self) {
        self.close();
    }
}

struct AppContainerSid(Sid);
impl Drop for AppContainerSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeSid(self.0) };
        }
    }
}

struct AttributeList {
    ptr: *mut c_void,
    _storage: Vec<usize>,
}
impl AttributeList {
    fn create(security: &SecurityCapabilities, handles: &[Handle]) -> Result<Self, String> {
        let mut bytes = 0usize;
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), 2, 0, &mut bytes);
        }
        if bytes == 0 {
            return Err(format!(
                "size process attribute list: {}",
                io::Error::last_os_error()
            ));
        }
        let mut storage = vec![0usize; bytes.div_ceil(mem::size_of::<usize>())];
        let list_ptr = storage.as_mut_ptr() as *mut c_void;
        if unsafe { InitializeProcThreadAttributeList(list_ptr, 2, 0, &mut bytes) } == 0 {
            return Err(format!(
                "initialize process attributes: {}",
                io::Error::last_os_error()
            ));
        }
        let list = Self {
            ptr: list_ptr,
            _storage: storage,
        };
        if unsafe {
            UpdateProcThreadAttribute(
                list_ptr,
                0,
                ATTR_SECURITY_CAPABILITIES,
                security as *const _ as *mut c_void,
                mem::size_of::<SecurityCapabilities>(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(format!(
                "set AppContainer process attribute: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe {
            UpdateProcThreadAttribute(
                list_ptr,
                0,
                ATTR_HANDLE_LIST,
                handles.as_ptr() as *mut c_void,
                mem::size_of_val(handles),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(format!(
                "restrict inherited handles: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(list)
    }
}
impl Drop for AttributeList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.ptr) };
    }
}

pub struct WindowsAppContainerWorker {
    stdin: Option<TokioFile>,
    stdout: Option<TokioFile>,
    process: KernelHandle,
    job: KernelHandle,
    _workspace: AppContainerWorkspace,
}
unsafe impl Send for WindowsAppContainerWorker {}

impl WindowsAppContainerWorker {
    pub fn spawn(executable: &Path, policy: &WindowsWorkerSandboxConfig) -> Result<Self, String> {
        policy.validate()?;
        if !executable.is_file() {
            return Err(format!(
                "worker executable not found: {}",
                executable.display()
            ));
        }
        let sid = create_or_derive_sid()?;
        let workspace = AppContainerWorkspace(create_private_workspace(sid.0)?);
        let staged_exe = workspace.0.join(
            executable
                .file_name()
                .ok_or("worker executable has no file name")?,
        );
        std::fs::copy(executable, &staged_exe)
            .map_err(|error| format!("stage worker in AppContainer: {error}"))?;

        let sa = SecurityAttributes {
            length: mem::size_of::<SecurityAttributes>() as u32,
            descriptor: ptr::null_mut(),
            inherit: 1,
        };
        let (child_in, parent_in) = create_pipe(&sa)?;
        let parent_in = KernelHandle::new(parent_in)?;
        let child_in = KernelHandle::new(child_in)?;
        let (parent_out, child_out) = create_pipe(&sa)?;
        let parent_out = KernelHandle::new(parent_out)?;
        let child_out = KernelHandle::new(child_out)?;
        if unsafe { SetHandleInformation(parent_in.raw(), HANDLE_FLAG_INHERIT, 0) } == 0
            || unsafe { SetHandleInformation(parent_out.raw(), HANDLE_FLAG_INHERIT, 0) } == 0
        {
            return Err(format!(
                "mark parent pipe handles non-inheritable: {}",
                io::Error::last_os_error()
            ));
        }
        let nul = wide("NUL");
        let stderr = KernelHandle::new(unsafe {
            CreateFileW(
                nul.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_WRITE,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        })?;
        let job = create_job(policy)?;
        let security = SecurityCapabilities {
            app_container_sid: sid.0,
            capabilities: ptr::null_mut(),
            capability_count: 0,
            reserved: 0,
        };
        let inherited = [child_in.raw(), child_out.raw(), stderr.raw()];
        let attributes = AttributeList::create(&security, &inherited)?;
        let startup = StartupInfoExW {
            startup: StartupInfoW {
                cb: mem::size_of::<StartupInfoExW>() as u32,
                reserved: ptr::null_mut(),
                desktop: ptr::null_mut(),
                title: ptr::null_mut(),
                x: 0,
                y: 0,
                x_size: 0,
                y_size: 0,
                x_chars: 0,
                y_chars: 0,
                fill: 0,
                flags: STARTF_USESTDHANDLES,
                show: 0,
                reserved2_size: 0,
                reserved2: ptr::null_mut(),
                stdin: child_in.raw(),
                stdout: child_out.raw(),
                stderr: stderr.raw(),
            },
            attributes: attributes.ptr,
        };
        let app = wide_path(&staged_exe);
        let cwd = wide_path(&workspace.0);
        let env = environment_block(&workspace.0)?;
        let mut pi: ProcessInformation = unsafe { mem::zeroed() };
        if unsafe {
            CreateProcessW(
                app.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                1,
                CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT
                    | EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_NO_WINDOW,
                env.as_ptr(),
                cwd.as_ptr(),
                &startup.startup,
                &mut pi,
            )
        } == 0
        {
            return Err(format!(
                "create per-worker AppContainer process: {}",
                io::Error::last_os_error()
            ));
        }
        let process = KernelHandle::new(pi.process)?;
        let thread = KernelHandle::new(pi.thread)?;
        if unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } == 0 {
            unsafe { TerminateProcess(process.raw(), 1) };
            return Err(format!(
                "assign worker Job Object: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
            unsafe { TerminateProcess(process.raw(), 1) };
            return Err(format!(
                "resume AppContainer worker: {}",
                io::Error::last_os_error()
            ));
        }
        drop(child_in);
        drop(child_out);
        drop(stderr);
        let input = unsafe { std::fs::File::from_raw_handle(parent_in.into_raw() as _) };
        let output = unsafe { std::fs::File::from_raw_handle(parent_out.into_raw() as _) };
        Ok(Self {
            stdin: Some(TokioFile::from_std(input)),
            stdout: Some(TokioFile::from_std(output)),
            process,
            job,
            _workspace: workspace,
        })
    }

    pub fn take_stdin(&mut self) -> Option<TokioFile> {
        self.stdin.take()
    }
    pub fn take_stdout(&mut self) -> Option<TokioFile> {
        self.stdout.take()
    }

    pub async fn wait(&self) -> Result<u32, String> {
        let mut duplicate = ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.process.raw(),
                GetCurrentProcess(),
                &mut duplicate,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(format!(
                "duplicate worker handle: {}",
                io::Error::last_os_error()
            ));
        }
        // Raw Windows HANDLEs are pointer-shaped, but the opaque value is
        // safe to transfer to the blocking waiter as an integer. Reconstruct
        // the handle wrapper only after the closure starts on its worker thread.
        let duplicate = duplicate as usize;
        tokio::task::spawn_blocking(move || {
            let process = KernelHandle::new(duplicate as Handle)?;
            if unsafe { WaitForSingleObject(process.raw(), INFINITE) } != WAIT_OBJECT_0 {
                return Err(format!("wait for worker: {}", io::Error::last_os_error()));
            }
            let mut code = 1u32;
            if unsafe { GetExitCodeProcess(process.raw(), &mut code) } == 0 {
                return Err(format!(
                    "get worker exit code: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(code)
        })
        .await
        .map_err(|e| format!("join worker wait: {e}"))?
    }
}
impl Drop for WindowsAppContainerWorker {
    fn drop(&mut self) {
        self.job.close(); // KILL_ON_JOB_CLOSE terminates the worker on cancellation.
        if !self.process.raw().is_null() {
            // Wait for process teardown before deleting the staged executable;
            // Windows may otherwise keep its image file locked.
            unsafe { WaitForSingleObject(self.process.raw(), INFINITE) };
        }
        self.process.close();
    }
}

fn create_pipe(sa: &SecurityAttributes) -> Result<(Handle, Handle), String> {
    let mut read = ptr::null_mut();
    let mut write = ptr::null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, sa, 0) } == 0 {
        Err(format!(
            "create worker pipe: {}",
            io::Error::last_os_error()
        ))
    } else {
        Ok((read, write))
    }
}
fn create_job(policy: &WindowsWorkerSandboxConfig) -> Result<KernelHandle, String> {
    let job = KernelHandle::new(unsafe { CreateJobObjectW(ptr::null(), ptr::null()) })?;
    let mut limits: ExtendedLimitInformation = unsafe { mem::zeroed() };
    limits.basic.flags = JOB_LIMIT_KILL_ON_CLOSE
        | JOB_LIMIT_ACTIVE_PROCESS
        | JOB_LIMIT_PROCESS_MEMORY
        | JOB_LIMIT_JOB_MEMORY;
    limits.basic.active_processes = 1;
    limits.process_memory = policy.memory_bytes as usize;
    limits.job_memory = policy.memory_bytes as usize;
    if unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_EXTENDED_LIMITS,
            &limits as *const _ as *const c_void,
            mem::size_of::<ExtendedLimitInformation>() as u32,
        )
    } == 0
    {
        return Err(format!(
            "set Windows Job Object memory limits: {}",
            io::Error::last_os_error()
        ));
    }
    let cpu = CpuRateInformation {
        flags: JOB_CPU_ENABLE | JOB_CPU_HARD_CAP,
        rate: u32::from(policy.cpu_rate_percent) * 100,
    };
    if unsafe {
        SetInformationJobObject(
            job.raw(),
            JOB_CPU_RATE,
            &cpu as *const _ as *const c_void,
            mem::size_of::<CpuRateInformation>() as u32,
        )
    } == 0
    {
        return Err(format!(
            "set Windows Job Object CPU cap: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(job)
}
fn create_or_derive_sid() -> Result<AppContainerSid, String> {
    let name = wide(APP_CONTAINER_NAME);
    let display = wide("YuKKi-OS WASM Worker");
    let description = wide("No-capability worker for untrusted WebAssembly");
    let mut created_sid = ptr::null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            description.as_ptr(),
            ptr::null(),
            0,
            &mut created_sid,
        )
    };
    if hr != 0 && hr as u32 != HRESULT_ALREADY_EXISTS {
        return Err(format!(
            "create AppContainer profile failed (HRESULT 0x{:08x})",
            hr as u32
        ));
    }

    // Always derive the SID from the registered profile name. The SID output
    // from CreateAppContainerProfile is only meaningful on the creation path;
    // deriving it again gives both new and pre-existing profiles the same
    // canonical SID representation for GetAppContainerFolderPath.
    if !created_sid.is_null() {
        unsafe { FreeSid(created_sid) };
    }
    let mut sid = ptr::null_mut();
    let derive_hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if derive_hr != 0 || sid.is_null() {
        return Err(format!(
            "derive registered AppContainer SID failed (HRESULT 0x{:08x})",
            derive_hr as u32
        ));
    }
    Ok(AppContainerSid(sid))
}
struct AppContainerWorkspace(PathBuf);
impl Drop for AppContainerWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_private_workspace(sid: Sid) -> Result<PathBuf, String> {
    let mut sid_string = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_string) } == 0 || sid_string.is_null() {
        return Err(format!(
            "convert AppContainer SID to string failed: {}",
            io::Error::last_os_error()
        ));
    }
    let mut raw = ptr::null_mut();
    let hr = unsafe { GetAppContainerFolderPath(sid_string, &mut raw) };
    unsafe { LocalFree(sid_string as *mut c_void) };
    if hr != 0 || raw.is_null() {
        return Err(format!(
            "get AppContainer folder failed (HRESULT 0x{:08x})",
            hr as u32
        ));
    }
    let root = unsafe {
        let mut n = 0usize;
        while *raw.add(n) != 0 {
            n += 1;
        }
        let path = PathBuf::from(std::ffi::OsString::from_wide(std::slice::from_raw_parts(
            raw, n,
        )));
        CoTaskMemFree(raw as *mut c_void);
        path
    };
    let temp = root.join("Temp");
    std::fs::create_dir_all(&temp)
        .map_err(|e| format!("create AppContainer temp directory: {e}"))?;
    let workspace = temp.join(format!("yukki-wasm-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&workspace).map_err(|e| format!("create AppContainer workspace: {e}"))?;
    Ok(workspace)
}
fn environment_block(workspace: &Path) -> Result<Vec<u16>, String> {
    let root = std::env::var_os("SystemRoot").ok_or("Windows SystemRoot is unavailable")?;
    let root_path = PathBuf::from(&root);
    // AppContainer process creation requires LOCALAPPDATA to resolve to the
    // container's profile directory. Derive it from the workspace we created
    // beneath <profile>\\Temp\\<worker>, rather than guessing a profile path.
    let temp_dir = workspace
        .parent()
        .filter(|path| path.file_name() == Some(OsStr::new("Temp")))
        .ok_or("AppContainer workspace is not beneath its Temp directory")?;
    let profile_root = temp_dir
        .parent()
        .ok_or("AppContainer Temp directory has no profile root")?;
    let values = [
        (
            "LOCALAPPDATA",
            profile_root.to_string_lossy().into_owned(),
        ),
        (
            "PATH",
            root_path.join("System32").to_string_lossy().into_owned(),
        ),
        ("SYSTEMROOT", root.to_string_lossy().into_owned()),
        ("TEMP", workspace.to_string_lossy().into_owned()),
        ("TMP", workspace.to_string_lossy().into_owned()),
        ("WINDIR", root.to_string_lossy().into_owned()),
        ("YUKKI_WORKER_SANDBOX", "windows-appcontainer-job-v1".into()),
        (
            "YUKKI_WORKER_WORKSPACE",
            workspace.to_string_lossy().into_owned(),
        ),
    ];
    let mut entries = values
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>();
    entries.sort_by_key(|s| s.to_ascii_uppercase());
    let mut block = Vec::new();
    for entry in entries {
        block.extend(wide(&entry));
    }
    // Each entry already has one UTF-16 NUL; append the second NUL required
    // to terminate a Unicode CreateProcess environment block.
    block.push(0);
    Ok(block)
}
fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(Some(0)).collect()
}
fn wide_path(value: &Path) -> Vec<u16> {
    value.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Called by the worker before Wasmtime initialization.
pub fn apply_from_environment() -> Result<(), String> {
    if std::env::var("YUKKI_WORKER_SANDBOX").as_deref() != Ok("windows-appcontainer-job-v1") {
        return Err("Windows worker sandbox marker missing or invalid".into());
    }
    verify_appcontainer_token()?;
    let mut in_job = 0;
    if unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut in_job) } == 0
        || in_job == 0
    {
        return Err("worker is not in its bounded Windows Job Object".into());
    }
    Ok(())
}
fn verify_appcontainer_token() -> Result<(), String> {
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(format!("OpenProcessToken: {}", io::Error::last_os_error()));
    }
    let check = (|| {
        let mut is_container = 0u32;
        let mut returned = 0u32;
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_IS_APP_CONTAINER,
                &mut is_container as *mut _ as *mut c_void,
                4,
                &mut returned,
            )
        } == 0
            || is_container == 0
        {
            return Err("worker token is not an AppContainer".into());
        }
        let mut required = 0u32;
        unsafe {
            GetTokenInformation(token, TOKEN_CAPABILITIES, ptr::null_mut(), 0, &mut required);
        }
        if required < 4 {
            return Err("could not query AppContainer capabilities".into());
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
                "query AppContainer capabilities: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { *(storage.as_ptr() as *const u32) } != 0 {
            return Err(
                "AppContainer has capabilities; network/broker capability access is forbidden"
                    .into(),
            );
        }
        Ok(())
    })();
    unsafe {
        CloseHandle(token);
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_environment_block_supplies_appcontainer_localappdata() {
        let workspace = PathBuf::from(
            r"C:\Users\runner\AppData\Local\Packages\YuKKiOS.WasmWorker\AC\Temp\worker",
        );
        let block = environment_block(&workspace).expect("valid AppContainer workspace");
        let decoded = String::from_utf16(&block).expect("valid UTF-16 environment block");

        assert!(decoded.contains(
            "LOCALAPPDATA=C:\\Users\\runner\\AppData\\Local\\Packages\\YuKKiOS.WasmWorker\\AC\0"
        ));
        assert!(decoded.contains(
            "TEMP=C:\\Users\\runner\\AppData\\Local\\Packages\\YuKKiOS.WasmWorker\\AC\\Temp\\worker\0"
        ));
        assert!(block.ends_with(&[0, 0]));
    }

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
