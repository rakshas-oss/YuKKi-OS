//! Shared process-wide Wasmtime trap-handler configuration.
//!
//! Wasmtime selects its macOS trap-handler backend once per process. Every
//! engine created by YuKKi-OS must therefore use the same backend, including
//! engines used only for validation or crawler transforms.

pub(crate) fn configure(config: &mut wasmtime::Config) {
    #[cfg(target_os = "macos")]
    {
        // Prefer POSIX signal traps to Mach exception ports. This mode is
        // supported by Wasmtime on macOS and avoids requiring Mach service
        // capabilities inside the deny-by-default Seatbelt worker.
        config.macos_use_mach_ports(false);
    }

    #[cfg(not(target_os = "macos"))]
    let _ = config;
}
