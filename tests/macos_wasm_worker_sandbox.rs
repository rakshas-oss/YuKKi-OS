#![cfg(target_os = "macos")]

use std::{path::PathBuf, time::Duration};

use yukkios::wasm_supervisor::{MacOsWorkerSandboxLimits, WasmWorkerConfig, WasmWorkerSupervisor};

#[tokio::test]
async fn macos_worker_runs_inside_seatbelt_with_bounded_resources() {
    let supervisor = WasmWorkerSupervisor::new_macos_sandboxed(
        WasmWorkerConfig {
            executable: PathBuf::from(env!("CARGO_BIN_EXE_yukki_wasm_worker")),
            max_concurrent_workers: 1,
            max_module_bytes: 1024 * 1024,
            max_fuel: 100_000,
            wall_time: Duration::from_secs(30),
        },
        MacOsWorkerSandboxLimits {
            memory_bytes: 512 * 1024 * 1024,
            cpu_seconds: 60,
        },
    )
    .expect("bounded macOS sandbox configuration");

    let wasm = wat::parse_str("(module (func (export \"main\") (result i32) i32.const 42))")
        .expect("valid test module");
    assert_eq!(supervisor.execute(&wasm).await.unwrap(), 42);
    assert_eq!(supervisor.available_slots(), 1);
}
