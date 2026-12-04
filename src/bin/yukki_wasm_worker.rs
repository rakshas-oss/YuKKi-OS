//! Isolated child process for one authenticated WASM handoff execution.
//! Input is one bounded YKSW v1 frame; stdout is exactly one big-endian i32.

use std::io::{Read, Write};

use sha2::{Digest, Sha256};
use yukkios::wasm_sandbox::RustasmSandbox;

const HEADER_BYTES: usize = 52;
const MAX_MODULE_BYTES: usize = 64 * 1024 * 1024;

fn main() {
    if let Err(error) = run() {
        eprintln!("yukki wasm worker rejected request: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut stdin = std::io::stdin().lock();
    let mut header = [0u8; HEADER_BYTES];
    stdin.read_exact(&mut header)?;
    if &header[..4] != b"YKSW" || header[4] != 1 || header[5..8] != [0, 0, 0] {
        return Err("invalid worker protocol header".into());
    }

    let fuel = u64::from_be_bytes(header[8..16].try_into()?);
    let module_len = u32::from_be_bytes(header[16..20].try_into()?) as usize;
    if fuel == 0 || !(8..=MAX_MODULE_BYTES).contains(&module_len) {
        return Err("worker resource limits are invalid".into());
    }

    let mut wasm = vec![0u8; module_len];
    stdin.read_exact(&mut wasm)?;
    let mut extra = [0u8; 1];
    if stdin.read(&mut extra)? != 0 {
        return Err("trailing bytes after worker request".into());
    }
    if Sha256::digest(&wasm).as_slice() != &header[20..52] {
        wasm.fill(0);
        return Err("module digest mismatch".into());
    }

    // Apply native host confinement only after the bounded frame and digest
    // are verified, but before Wasmtime initializes or executes untrusted bytes.
    match std::env::var("YUKKI_WORKER_SANDBOX") {
        Ok(policy) if policy == "linux-landlock-seccomp-v1" => {
            #[cfg(target_os = "linux")]
            yukkios::linux_worker_sandbox::apply_from_environment()?;
            #[cfg(not(target_os = "linux"))]
            return Err("Linux sandbox requested on a non-Linux host".into());
        }
        Ok(policy) if policy == "windows-appcontainer-job-v1" => {
            #[cfg(target_os = "windows")]
            yukkios::windows_worker_sandbox::apply_from_environment()?;
            #[cfg(not(target_os = "windows"))]
            return Err("Windows sandbox requested on a non-Windows host".into());
        }
        Ok(policy) if policy == "macos-seatbelt-v1" => {
            #[cfg(target_os = "macos")]
            yukkios::macos_worker_sandbox::apply_from_environment()?;
            #[cfg(not(target_os = "macos"))]
            return Err("macOS sandbox requested on a non-macOS host".into());
        }
        Ok(_) => return Err("unknown worker sandbox policy".into()),
        Err(std::env::VarError::NotPresent) => {}
        Err(error) => return Err(format!("read worker sandbox policy: {error}").into()),
    }

    let sandbox = if matches!(
        std::env::var("YUKKI_WORKER_SANDBOX").as_deref(),
        Ok("macos-seatbelt-v1")
    ) {
        // macOS cannot enforce RLIMIT_RSS as a process memory ceiling. Apply
        // the supervisor's configured budget to Wasmtime's guest memories.
        let memory_bytes = std::env::var("YUKKI_WORKER_MEMORY_BYTES")?
            .parse::<usize>()
            .map_err(|error| format!("invalid worker memory limit: {error}"))?;
        RustasmSandbox::with_max_fuel_and_memory(fuel, memory_bytes)
    } else {
        RustasmSandbox::with_max_fuel(fuel)
    }
    .map_err(|error| format!("sandbox initialization failed: {error}"))?;
    let result = sandbox
        .execute(&wasm)
        .map_err(|error| format!("WASM execution failed: {error}"))?;
    wasm.fill(0);

    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&result.to_be_bytes())?;
    stdout.flush()?;
    Ok(())
}
