# YuKKi-OS v6.24.0

> **Coordinate the system. Connect the workload. Keep execution flexible.**
>
> YuKKi-OS is a Rust platform for coordinating peers, streams, and sandboxed workloads. It supplies the control-plane and host-runtime pieces; compatible execution backends can be connected when a workload needs them.

> **Latest release:** [v6.24.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.24.0) · Published 2026-12-01. The Git tag and GitHub source archives are available; this does not imply crates.io or OCI registry publication.

YuKKi-OS brings together authenticated peer networking, workload coordination, bounded stream processing, WebAssembly execution, spatial and multivariate data paths, and interoperability with the separate [Overhauled](https://github.com/rakshas-oss/overhauled) broker. It is a distributed systems platform—not just an MPMC microkernel.

## Native browser

The optional native desktop browser uses Wry/Tao with the operating-system WebView: Microsoft Edge WebView2 on Windows/MSVC, WKWebView on macOS, and WebKitGTK on Linux (native Wayland, X11, and XWayland). It includes tabs, navigation, bookmarks, and a bounded Crawler utility that opens extracted page summaries in the main browsing tab. Windows builds require the MSVC toolchain and the WebView2 Evergreen Runtime. See [Native browser runtime](docs/BROWSER_RUNTIME.md) and [platform support](docs/PLATFORM_SUPPORT.md).

## What YuKKi-OS does

- **Coordinates:** authenticated peer sessions, broker discovery, workload directives, and runtime services.
- **Processes:** bounded streams and spatial data; the optional crawler collects allowlisted static HTML and can pass results to an explicitly selected, resource-limited WebAssembly processor.
- **Browses crawler discoveries:** the native browser has a dedicated Crawler utility tab with live result hyperlinks; selecting a result opens its extracted page summary in the main browsing tab, with a separate link to the original HTML.
- **Adopts crawler metrics in browser WASM:** optionally publish bounded numeric observations through the node's existing authenticated gateway, then discover and validate them in the control-plane browser workspace.
- **Hosts:** native Wasmtime composition and supported WebAssembly guest paths, with explicit resource limits and lifecycle boundaries.
- **Interoperates:** authenticated WASM handoff uses a single monotonic deadline and cooperative cancellation across prepare, chunk transfer, and activation; BRK1/BRK2 broker requests connect YuKKi-OS policy to Overhauled execution and placement services.

## Build the native browser

From a Visual Studio Developer PowerShell on Windows:

```powershell
cargo test --manifest-path browser-runtime/Cargo.toml --locked
cargo build --manifest-path browser-runtime/Cargo.toml --release --locked --bin yukki-browser
.\browser-runtime\target\release\yukki-browser.exe https://example.com
```

The WebView2 Evergreen Runtime must be installed on the machine. The browser uses the system-managed runtime; it does not bundle or install WebView2. Linux and macOS build instructions are in [BROWSER_RUNTIME.md](docs/BROWSER_RUNTIME.md).

## How YuKKi-OS and Overhauled fit together

YuKKi-OS owns the peer/control plane, workload meaning, stream and spatial semantics, and host-side WebAssembly composition. Overhauled is a separate C++ broker and execution tier: it owns broker admission, worker queues, process-local CPU/NUMA placement, and CPU/GPU/NPU backend selection. A requested accelerator or locality preference is not proof that hardware execution or physical placement occurred; inspect the broker response and telemetry.

## Documentation

- [Architecture and implementation map](docs/ARCHITECTURE.md) · [API reference](docs/API.md) · [Platform support](docs/PLATFORM_SUPPORT.md)
- [Native browser runtime](docs/BROWSER_RUNTIME.md) · [Browser WASM gateway workspace](docs/BROWSER_WASM.md)
- [WASM Crawler Fabric](docs/WASM_CRAWLER.md) · [WASM program composition](docs/WASM_PROGRAM_COMPOSITION.md)
- [Overhauled broker interoperability](docs/OVERHAULED_INTEROP.md) · [Versioning](docs/VERSIONING.md) · [Changelog](docs/CHANGELOG.md)

## License

GPL-3.0-only. See [LICENSE](LICENSE).
