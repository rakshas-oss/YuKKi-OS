#![cfg(target_os = "linux")]

use std::{env, path::PathBuf, time::Duration};

use yukkios::wasm_supervisor::{LinuxWorkerSandboxConfig, WasmWorkerConfig, WasmWorkerSupervisor};

#[tokio::test]
async fn sandboxed_worker_executes_with_landlock_seccomp_and_cgroup_limits() {
    let Some(cgroup_root) = env::var_os("YUKKI_TEST_CGROUP_ROOT") else {
        eprintln!(
            "YUKKI_TEST_CGROUP_ROOT is unset; host sandbox integration is provisioned by CI"
        );
        return;
    };

    let supervisor = WasmWorkerSupervisor::new_linux_sandboxed(
        WasmWorkerConfig {
            executable: PathBuf::from(env!("CARGO_BIN_EXE_yukki_wasm_worker")),
            max_concurrent_workers: 1,
            max_module_bytes: 1024 * 1024,
            max_fuel: 100_000,
            wall_time: Duration::from_secs(30),
        },
        LinuxWorkerSandboxConfig {
            cgroup_root: PathBuf::from(cgroup_root),
            memory_bytes: 512 * 1024 * 1024,
            cpu_seconds: 60,
            cpu_quota_micros: 100_000,
            cpu_period_micros: 100_000,
            pids_limit: 16,
        },
    )
    .expect("bounded Linux sandbox configuration");

    let wasm = wat::parse_str("(module (func (export \"main\") (result i32) i32.const 42))")
        .expect("valid test module");
    assert_eq!(supervisor.execute(&wasm).await.unwrap(), 42);
    assert_eq!(supervisor.available_slots(), 1);
}
