# YuKKi Browser Runtime

## Purpose

The existing `browser-wasm` application is a responsive gateway workspace for authenticated YuKKi streams and local spatiotemporal tools. It is not an HTML browser engine. This document describes the separate native runtime that adds a real page-rendering surface without replacing the WASM workspace.

The native shell uses [Wry](https://docs.rs/wry/latest/wry/) as the engine adapter and [Tao](https://docs.rs/tao/latest/tao/) for the native window/event loop. Wry selects the operating-system WebView:
- Windows (MSVC): Microsoft Edge WebView2
- macOS: WKWebView / WebKit
- Linux: WebKitGTK

This is an OS-WebView browser, not a bundled Chromium/CEF distribution. Engine version, codecs, GPU behavior, permissions, and feature availability follow the installed platform runtime.

## Windows MSVC backend

The Windows implementation is a native peer of the Linux Wayland/X11/XWayland and macOS paths. It uses Tao's Windows window host and Wry's WebView2 integration; browser chrome and website content remain separate WebView surfaces. No GTK/X11 compatibility layer is involved on Windows.

Requirements:
- Windows 10 or 11, x86_64.
- Visual Studio 2022 Build Tools (MSVC C++ workload and Windows SDK).
- Rust target `x86_64-pc-windows-msvc`.
- Microsoft Edge WebView2 Evergreen Runtime. Windows 11 and many Windows 10 installations already include it; managed or stripped-down images may need the Evergreen Runtime installed by the administrator.

Build and launch from a Visual Studio Developer PowerShell:

```powershell
rustup target add x86_64-pc-windows-msvc
cargo test --manifest-path browser-runtime/Cargo.toml --locked
cargo build --manifest-path browser-runtime/Cargo.toml --release --locked --bin yukki-browser
.rowser-runtime\target\release\yukki-browser.exe https://example.com
```

The executable uses the installed WebView2 Runtime; it does not download, install, or silently update that runtime. If WebView2 is absent or cannot initialize, startup fails with the underlying Wry/WebView2 error rather than falling back to an embedded engine. Enterprise deployments should manage Evergreen Runtime servicing centrally. The MSVC CI workflow compiles and tests this target; an actual interactive desktop smoke test still requires a Windows session with WebView2 available.

## Runtime contract and proof of concept

The `yukki-browser-runtime` crate defines a narrow `EngineAdapter` contract for navigation, back/forward, reload, and history capability. The Wry adapter implements that contract. Browser chrome runs in a separate, bundled toolbar WebView; website pages are rendered in their own WebView surfaces hosted by the native window. On Linux, both surfaces use GTK containers (`gtk::Fixed`) through Wry's `build_gtk` integration so they work on native Wayland and X11/XWayland. Windows uses Wry's native WebView2 window integration; macOS uses its native WebKit integration.

The native toolbar exposes a **Crawler** utility tab. It runs the existing allowlist-constrained native crawler inside the browser process and streams completed page records into that utility view. The utility is a separate tab: selecting a result opens a YuKKi-generated, text-only page summary in the last active main browsing tab. That summary includes an **Open original HTML** hyperlink and a small set of validated discovered links. The utility tab stays open so users can return to the result list and choose another page.

The preview is an extractive text excerpt (up to 480 characters), not an AI-generated semantic summary. Raw HTML is kept on the native host and is not broadcast into the utility or summary view. Browser events carry the URL, title, preview, fetch metadata and at most eight short discovered links.

Start the proof of concept from the repository root:

```sh
# Linux (Debian/Ubuntu)
sudo apt install libwebkit2gtk-4.1-dev
cargo test --manifest-path browser-runtime/Cargo.toml
cargo run --manifest-path browser-runtime/Cargo.toml -- https://example.com
```

The native runtime targets Windows MSVC, macOS, and Linux. Linux uses WebKitGTK hosted in GTK containers, which is the Wry-supported integration for native Wayland and X11/XWayland. The Windows backend uses WebView2. The existing `browser-wasm` target remains independently built and deployable as a static web application.

### Enable the crawler utility

Build the standalone YCR1 extraction guest and give its path to the browser process. The utility does not download or select executable modules from crawled pages.

```sh
rustup target add wasm32-unknown-unknown
cargo build --manifest-path crawler-wasm/Cargo.toml --target wasm32-unknown-unknown --release
export YUKKI_CRAWLER_WASM="$PWD/crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm"
cargo run --manifest-path browser-runtime/Cargo.toml -- https://example.com
```

Open **Crawler** from the browser toolbar. Enter one or more seed URLs and the DNS domains the crawler is allowed to access. The utility can request up to 1,000 pages per run; the underlying crawler retains its normal host allowlist, robots.txt, public-DNS pinning, per-domain pacing, concurrency, timeout and byte-budget controls. Only one browser-initiated crawl runs at a time.

Completed records appear incrementally in the utility tab. Selecting a result opens its extracted summary in the main page tab; selecting **Open original HTML** navigates that main tab to the source URL. The crawler utility remains available as a separate tab. The browser-side event queue is bounded to 16 pending records; each result event includes at most eight links of at most 1,024 bytes each, and the text preview is limited to 480 characters. A slow UI therefore backpressures event delivery rather than accumulating an unbounded queue.

#### Optional browser-WASM data-stream publishing

The Crawler utility includes one **Publish this crawl's metrics for browser-WASM adoption** checkbox. This is plug-and-play with the node's existing control-plane configuration; the utility does not ask for a second gateway URL or token.

The native browser reads `YUKKI_GATEWAY_TOKEN` from its process environment. It discovers the local gateway using `YUKKI_GATEWAY_LISTEN`, then `YUKKI_GATEWAY_ENDPOINT`, defaulting to `127.0.0.1:7670`. Wildcard listen addresses are converted to loopback for the local client. For a remote HTTPS gateway, configure `YUKKI_GATEWAY_URL` (and keep the same existing token available to the browser process). A remote plain-HTTP endpoint is rejected. The browser process must inherit the node's existing gateway environment. Without usable gateway configuration or a reachable gateway, the crawl still runs locally and the utility reports that publishing was skipped.

When enabled, the browser host publishes batches of 16 schema-v1 numeric observations to the authenticated `/v1/data-streams/{id}/observations` endpoint. Each page contributes depth, HTTP status, document bytes, fetch and extraction time, link count, title/preview lengths, and a failure flag. URL, title text, extracted text, raw HTML and page contents are not sent. Publishing failure stops the publish attempt but does not cancel the crawl or local result feed.

The gateway retains at most 128 data streams, 512 observations per stream, and 16,384 observations total in bounded in-memory storage. The browser-WASM workspace lists these separately from YKMC media streams and adopts selected ranges through the Rust WASM schema-v1 validator. This data-observation surface is node-local and in-memory; it does not imply peer-mesh replication or durable storage.

### Linux display selection

By default, `YUKKI_BROWSER_DISPLAY_BACKEND=auto` leaves display selection to GTK/GDK. In a Wayland desktop session GTK normally selects the native Wayland display; on an Xorg session it selects X11. An explicit `GDK_BACKEND` setting is preserved in auto mode.

You can select a backend explicitly before launching:

```sh
YUKKI_BROWSER_DISPLAY_BACKEND=auto cargo run --manifest-path browser-runtime/Cargo.toml -- https://example.com
YUKKI_BROWSER_DISPLAY_BACKEND=wayland cargo run --manifest-path browser-runtime/Cargo.toml -- https://example.com
YUKKI_BROWSER_DISPLAY_BACKEND=x11 cargo run --manifest-path browser-runtime/Cargo.toml -- https://example.com
YUKKI_BROWSER_DISPLAY_BACKEND=xwayland cargo run --manifest-path browser-runtime/Cargo.toml -- https://example.com
```

`x11` and `xwayland` are deliberately distinct modes. Both select GTK's X11 client backend; `x11` requires a non-empty `DISPLAY`, while `xwayland` additionally verifies a Wayland session through `WAYLAND_DISPLAY` or `XDG_SESSION_TYPE=wayland`. Native `wayland` requires a non-empty `WAYLAND_DISPLAY`. Auto mode leaves `GDK_BACKEND` untouched so GTK can honor the desktop session. Explicit modes set `GDK_BACKEND` before GTK initialization. The Linux host uses a shared GTK container path for Wayland, X11, and XWayland rather than child-window embedding.

The address bar accepts HTTP(S) URLs, hostnames (upgraded to HTTPS), and search terms. The shell includes navigation, reload, tabs, bounded history, and bookmarks. The runtime caps the number of resident tabs at eight. Per-tab top-level page-load timings are exposed in the tab tooltip and status line as an initial performance baseline; they do not measure GPU work or whole-page resource costs. The toolbar probes whether WebGL 2 and a WebGPU adapter are available in the platform WebView and reports the APIs detected. This is capability detection only: it does not prove hardware acceleration, driver stability, or YuKKi GPU/NPU scheduling.

YuKKi's own history and bookmarks are stored separately under the user's XDG state directory (or `~/.local/state` fallback). The state file is capped at 1 MiB, history/bookmarks at 200 entries each, URLs at 2,048 bytes, and the Unix state directory/file are restricted to mode 0700/0600. The stored history includes page URL paths and query strings. WebView page storage is configured for private sessions, but YuKKi's own history/bookmarks remain persistent. Windows profile storage and ACL behavior follow the Wry/WebView2 host defaults unless separately configured by the deployment.

## Security and resource boundaries

The initial policy:
- permits only HTTP and HTTPS top-level navigation;
- limits address and navigation URLs to 2,048 bytes;
- rejects embedded URL credentials, active/local schemes, obvious local/internal hostnames, and private/loopback/link-local/reserved IP literals;
- denies pop-up windows by default and routes valid `window.open` requests into a bounded tab;
- delegates page permission prompts to the native WebView default prompt;
- disables browser downloads in this proof of concept rather than silently allowing unbounded disk writes;
- bounds toolbar IPC messages to 4 KiB, crawler-utility IPC messages to 16 KiB, resident tabs to eight, and the host history/bookmark lists to 200 entries each. Crawler events use a bounded 16-record channel; raw HTML is never sent to the browser UI.

### Optional outbound proxy

Set `YUKKI_BROWSER_PROXY` to an HTTP CONNECT or SOCKS5 endpoint to route page WebViews through that proxy. Proxy URLs must include an explicit port and cannot include credentials, paths, queries, or fragments. The runtime does not start or manage the proxy, authenticate to it, or prove that it filters private destinations. The Wry macOS proxy integration requires macOS 14 or later.

**Important limitation:** the URL policy is a top-level navigation guard, not a network egress firewall. Wry does not provide one uniform cross-platform hook here for filtering every subresource request and DNS result. A hostile page may cause its engine to request subresources or attempt connections outside the top-level navigation callback. Private-network and mesh isolation therefore still requires a host-enforced egress proxy/firewall before this runtime is treated as a hardened browsing environment. The runtime does not expose YuKKi mesh APIs, bearer tokens, stream credentials, NPU/GPU controls, or filesystem paths to page JavaScript.

The initial version also does not impose hard per-page CPU, memory, or download-byte quotas. The optional WebView proxy is a routing control, not an enforceable egress policy; use an OS firewall or a trusted policy-enforcing proxy with DNS resolution and private-network denial for that boundary. WebRTC and other platform networking paths also need to be included in the host-level egress policy. Eight tabs is a count limit, not a substitute for OS-enforced process/resource limits. WebGL/WebGPU and hardware acceleration are provided only to the extent supported and enabled by the underlying WebView runtime; YuKKi does not yet schedule browser rendering on its NPU or expose deterministic GPU allocation controls.

The default private WebView mode avoids intentionally persisting website cookies/storage, while YuKKi's own bookmarks/history remain persistent. Permission handling is delegated to the host engine's default prompt behavior, which varies by OS and permission type. Per-origin permission management is a follow-up requirement.

## Phases and current implementation status

| Capability | Status |
|---|---|
| Engine adapter and page-rendering proof of concept | Implemented |
| Separate browser chrome and site-rendering surfaces | Implemented |
| Windows MSVC WebView2 backend | Implemented through Wry; MSVC CI build/test qualification added |
| URL scheme/credential/local-target checks | Implemented for top-level navigation only; address/IPC length bounded |
| Optional HTTP CONNECT / SOCKS5 page proxy | Implemented through Wry where supported; no proxy is started or enforced by default |
| Tabs, navigation history, bookmarks | Implemented with an eight-tab cap |
| Crawler utility tab, bounded live result feed, main-tab page summaries | Implemented |
| Native permission prompt delegation | Basic engine default; per-origin settings pending |
| Downloads | Disabled pending bounded download storage and quota enforcement |
| Whole-request egress mediation / mesh isolation | Not complete; requires OS proxy/firewall integration |
| Hard CPU/memory quotas and robust site/process isolation | Not complete |
| Native Wayland, standalone X11, and XWayland GTK container integration | Implemented through Wry GTK hosts |
| Page-load timing baseline | Implemented per tab; measures Wry page-load event duration only |
| Browser graphics acceleration benchmarking | Not complete; platform engine defaults apply |

## Relationship to the browser-WASM workspace

Keep `browser-wasm` as the portable stream/spatiotemporal client and preserve its existing WASM verifier, authenticated gateway behavior, bounded stream reads, and responsive layout. The native runtime is an optional desktop page-rendering host; it does not replace or change the browser-WASM deployment artifact.

## References

- [Wry crate documentation](https://docs.rs/wry/latest/wry/)
- [Tao crate documentation](https://docs.rs/tao/latest/tao/)
- [Wry platform and Linux dependency notes](https://docs.rs/crate/wry/latest)

