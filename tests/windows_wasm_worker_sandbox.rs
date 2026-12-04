#![cfg(target_os = "windows")]

use std::{path::PathBuf, time::Duration};

use yukkios::wasm_supervisor::{
    WasmWorkerConfig, WasmWorkerSupervisor, WindowsWorkerSandboxConfig,
};

#[tokio::test]
async fn windows_worker_executes_inside_capability_free_appcontainer_job() {
    let supervisor = WasmWorkerSupervisor::new_windows_sandboxed(
        WasmWorkerConfig {
            executable: PathBuf::from(env!("CARGO_BIN_EXE_yukki_wasm_worker")),
            max_concurrent_workers: 1,
            max_module_bytes: 1024 * 1024,
            max_fuel: 100_000,
            wall_time: Duration::from_secs(60),
        },
        WindowsWorkerSandboxConfig {
            memory_bytes: 512 * 1024 * 1024,
            cpu_rate_percent: 50,
        },
    )
    .expect("bounded Windows AppContainer policy");

    let wasm = wat::parse_str("(module (func (export \"main\") (result i32) i32.const 42))")
        .expect("valid test module");
    assert_eq!(supervisor.execute(&wasm).await.unwrap(), 42);
    assert_eq!(supervisor.available_slots(), 1);
}
