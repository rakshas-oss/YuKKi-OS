//! Adversarial integration tests for the YKSW worker boundary.
#![cfg(not(target_arch = "wasm32"))]

use std::{path::PathBuf, process::Stdio, time::Duration};

use sha2::{Digest, Sha256};
use tokio::{io::AsyncWriteExt, process::Command};
use yukkios::wasm_supervisor::{
    WasmWorkerConfig, WasmWorkerError, WasmWorkerSupervisor, WORKER_PROTOCOL_MAGIC,
    WORKER_PROTOCOL_VERSION,
};

const HEADER_BYTES: usize = 52;
const MAX_MODULE_BYTES: usize = 64 * 1024 * 1024;

fn worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_yukki_wasm_worker"))
}

fn config(concurrency: usize, wall_time: Duration) -> WasmWorkerConfig {
    WasmWorkerConfig {
        executable: worker_path(),
        max_concurrent_workers: concurrency,
        max_module_bytes: 1024 * 1024,
        max_fuel: 100_000,
        wall_time,
    }
}

fn wasm_returning(value: i32) -> Vec<u8> {
    wat::parse_str(format!(
        "(module (func (export \"main\") (result i32) i32.const {value}))"
    ))
    .expect("valid test WAT")
}

fn frame(wasm: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; HEADER_BYTES];
    bytes[..4].copy_from_slice(WORKER_PROTOCOL_MAGIC);
    bytes[4] = WORKER_PROTOCOL_VERSION;
    bytes[8..16].copy_from_slice(&100_000u64.to_be_bytes());
    bytes[16..20].copy_from_slice(&(wasm.len() as u32).to_be_bytes());
    bytes[20..52].copy_from_slice(&Sha256::digest(wasm));
    bytes.extend_from_slice(wasm);
    bytes
}

async fn run_worker(input: Vec<u8>) -> std::process::ExitStatus {
    let mut child = Command::new(worker_path())
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("worker binary starts");
    child.stdin.take().unwrap().write_all(&input).await.unwrap();
    child.stdin.take();
    child.wait().await.unwrap()
}

#[tokio::test]
async fn valid_module_executes_in_fresh_worker() {
    // Wasmtime's first Engine initialization can be slow on cold CI runners.
    let supervisor = WasmWorkerSupervisor::new(config(1, Duration::from_secs(30))).unwrap();
    assert_eq!(supervisor.execute(&wasm_returning(42)).await.unwrap(), 42);
    assert_eq!(supervisor.available_slots(), 1);
}

#[tokio::test]
async fn digest_tampering_is_rejected() {
    let wasm = wasm_returning(7);
    let mut input = frame(&wasm);
    input[20] ^= 0x80;
    assert!(!run_worker(input).await.success());
}

#[tokio::test]
async fn malformed_header_is_rejected() {
    let mut input = frame(&wasm_returning(1));
    input[0] ^= 0xff;
    assert!(!run_worker(input).await.success());
}

#[tokio::test]
async fn trailing_request_bytes_are_rejected() {
    let mut input = frame(&wasm_returning(3));
    input.push(0xa5);
    assert!(!run_worker(input).await.success());
}

#[tokio::test]
async fn oversized_module_length_is_rejected_before_body_read() {
    let mut input = vec![0u8; HEADER_BYTES];
    input[..4].copy_from_slice(WORKER_PROTOCOL_MAGIC);
    input[4] = WORKER_PROTOCOL_VERSION;
    input[8..16].copy_from_slice(&100_000u64.to_be_bytes());
    input[16..20].copy_from_slice(&((MAX_MODULE_BYTES as u32) + 1).to_be_bytes());
    assert!(!run_worker(input).await.success());
}

#[tokio::test]
async fn trapped_worker_releases_capacity_and_next_request_succeeds() {
    let supervisor = WasmWorkerSupervisor::new(config(1, Duration::from_secs(30))).unwrap();
    let trapped = wat::parse_str("(module (func (export \"main\") (result i32) unreachable))")
        .expect("valid trapping test module");

    assert!(supervisor.execute(&trapped).await.is_err());
    assert_eq!(supervisor.available_slots(), 1);
    assert_eq!(supervisor.execute(&wasm_returning(99)).await.unwrap(), 99);
    assert_eq!(supervisor.available_slots(), 1);
}

#[tokio::test]
async fn fuel_exhaustion_fails_inside_worker_without_poisoning_supervisor() {
    // Keep the budget high enough for the follow-up module while the loop
    // consumes the full allowance and proves that fuel exhaustion is bounded.
    let supervisor = WasmWorkerSupervisor::new(config(1, Duration::from_secs(30))).unwrap();
    let compute = wat::parse_str(
        "(module (func (export \"main\") (result i32) (loop $forever br $forever) i32.const 0))",
    )
    .expect("valid fuel-exhaustion test module");

    assert!(supervisor.execute(&compute).await.is_err());
    assert_eq!(supervisor.available_slots(), 1);
    assert_eq!(supervisor.execute(&wasm_returning(11)).await.unwrap(), 11);
    assert_eq!(supervisor.available_slots(), 1);
}

#[tokio::test]
async fn invalid_module_does_not_consume_worker_capacity() {
    let supervisor = WasmWorkerSupervisor::new(config(2, Duration::from_secs(30))).unwrap();
    assert!(matches!(
        supervisor.execute(b"not a wasm module").await,
        Err(WasmWorkerError::InvalidModule(_))
    ));
    assert_eq!(supervisor.available_slots(), 2);
}
