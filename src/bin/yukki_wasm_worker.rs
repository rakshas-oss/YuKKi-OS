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

    // Apply host confinement only after the bounded frame and digest are
    // verified, but before Wasmtime initializes or executes untrusted bytes.
    if std::env::var_os("YUKKI_WORKER_SANDBOX").is_some() {
        #[cfg(target_os = "linux")]
        yukkios::linux_worker_sandbox::apply_from_environment()?;
        #[cfg(not(target_os = "linux"))]
        return Err("Linux sandbox requested on a non-Linux host".into());
    }

    let sandbox = RustasmSandbox::with_max_fuel(fuel)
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
