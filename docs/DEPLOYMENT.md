# YuKKi-OS — Deployment Guide

## Release status

The latest published baseline is [v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) (2026-12-25); the v6.33.0 candidate adds opt-in boot Hypercompiler preparation and the offline update bridge (merged PR #336). See [how to hypercompile on boot](HYPERCOMPILE_BOOT_HOWTO.md), [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md), [SYSADMIN_HOWTO.md](SYSADMIN_HOWTO.md), and [VERSIONING.md](VERSIONING.md). At last verification v6.32.0 offered generated source archives, without manually attached binary archives or SHA256SUMS; verify the live release assets.

## Authenticated artifact handoff

The `yukkios::wasm_handoff` sender is an embedding-library API, not a `yukki_core_node` CLI command or HTTP deployment route. An application must supply deployment and publisher Ed25519 signers, a pinned receiver-receipt verifier and a `HandoffTransport` implementation using mTLS 1.3 or an equivalent authenticated protected channel. The transport identity must be bound to the signed sender; the client must not downgrade to plaintext TCP.

The paired Overhauled `HandoffReceiver` is not connected to the ordinary BRK1/BRK2 listener. Deployment therefore requires a separate receiver-side transport/schema adapter and durable replay/staging services where restart-safe behavior is required. See [WASM_AUTHENTICATED_HANDOFF.md](WASM_AUTHENTICATED_HANDOFF.md) and [SYSADMIN_HOWTO.md](SYSADMIN_HOWTO.md). Do not treat the broker discovery record or the mesh PSK as authorization to deploy executable artifacts.

Ordinary untrusted media/geospatial streams remain independent of WASM publisher authorization. Keep their own bounded storage, frame, gateway, rate and backpressure controls; use upstream DDoS mitigation for volumetric attacks.
## Supported runtime shape

Current CLI supports:

- `bootstrap <bind-address>`
- `node <bootstrap-address> <advertised-address> [--hypercompile-boot]` (boot flag requires the merged v6.33.0 candidate source; ordinary node behavior remains default)
- `gateway [listen-address] [--insecure-dev]`

No interactive in-process command console is implemented.

## Platform requirements

- Linux x86_64 recommended
- Rust toolchain `1.98.1` (repo pin)
- C99 compiler (`gcc` or `clang`)
- `cargo`

## Build

```bash
cargo build --release --locked
```

Output:

- `target/release/yukki_core_node`

Optional static target:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl --locked
```

## Required environment

```bash
export YUKKI_PSK_HEX="<64-hex-characters>"
```

`YUKKI_PSK_HEX` must be exactly 64 hex characters.

## Optional environment

```bash
export RUST_LOG=info
export YUKKI_GATEWAY_TOKEN="<bearer-token>"
export YUKKI_GATEWAY_LISTEN=127.0.0.1:7670
export YUKKI_BROKER_ENDPOINT=127.0.0.1:9000
export YUKKI_BROKER_CONNECT_TIMEOUT_MS=3000
export YUKKI_BROKER_REQUEST_TIMEOUT_MS=5000
export YUKKI_BROKER_MAX_FRAME_BYTES=65536
export YUKKI_BROKER_TRANSPORT_SECURITY=authenticated-proxy
```

The gateway token is required by default. The optional node gateway shares
the node's in-memory store; a standalone gateway owns a separate store. The
`/dashboard` page is public, while stream APIs require the bearer token unless
`--insecure-dev` bypasses that check for local development only.

`YUKKI_BROKER_CONNECT_TIMEOUT_MS` and `YUKKI_BROKER_REQUEST_TIMEOUT_MS` must
each be greater than `0` and no more than `600000` (10 minutes); values
outside this range fail config validation at startup rather than being
silently accepted.

## Browser dashboard deployment

The browser client is a separate static site built from `browser-wasm/`.
Build it using the commands in [BROWSER_WASM.md](BROWSER_WASM.md), then
publish its four output files over HTTPS. Serve the app and gateway on the same
origin through a reverse proxy when possible. For a different static-site
origin, set `YUKKI_GATEWAY_CORS_ORIGINS` to a comma-separated list of exact
origins (scheme, host, and optional port); wildcards are not accepted.
CORS does not authenticate callers. The gateway bearer token remains required.

## Ports and network

- Bootstrap listen port: operator-defined (examples use `7660/tcp`)
- Node advertised address: operator-defined routable endpoint
- Broker endpoint: default `127.0.0.1:9000`

Restrict exposure with firewall/network policy. Broker links should stay loopback/private unless protected by authenticated infrastructure.

## Run

Bootstrap:

```bash
./target/release/yukki_core_node bootstrap 0.0.0.0:7660
```

Peer:

```bash
./target/release/yukki_core_node node 10.0.0.10:7660 10.0.0.21:9999
```

### Hypercompile at native service startup (opt-in)

```bash
./target/release/yukki_core_node node 10.0.0.10:7660 10.0.0.21:9999 --hypercompile-boot
```

Replace the example addresses with your provisioned mesh. Use
[YUKKI_BOOT_CACHE_FILE and optional pinned XPU guest settings](HYPERCOMPILE_BOOT_HOWTO.md#5-prepare-accelerator-facing-wasm-implicitly-at-boot-optional).
See the [dedicated boot walkthrough](HYPERCOMPILE_BOOT_HOWTO.md) for private
cache ownership, offline initial connectivity, Linux systemd and Windows/
macOS native startup. The option neither grants remote execution permission
nor starts a new gateway offline.

## Browser, WASI and platform targets

The browser application (wasm32-unknown-unknown) and isolated WASI guest (wasm32-wasip1) are separate build products, not native-node targets. See [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md), [BROWSER_WASM.md](BROWSER_WASM.md), and [SYSADMIN_HOWTO.md](SYSADMIN_HOWTO.md) for artifact and hosting procedures.

## Health and logging

- Logs are JSON via `tracing_subscriber`
- Use `RUST_LOG=debug` for troubleshooting
- Health checks are process/listener/log based (no HTTP probe endpoint)

## systemd guidance

See [SYSADMIN_HOWTO.md](SYSADMIN_HOWTO.md) for hardened service examples, env file permissions, upgrade, and rollback steps. For a startup service that explicitly does not wait for network-online, use the [boot Hypercompiler systemd example](HYPERCOMPILE_BOOT_HOWTO.md#4-automatically-start-hypercompilation-when-a-linux-host-boots).

## Docker

Build image:

```bash
docker build -t yukkios:6.33.0-candidate .
```

Run bootstrap:

```bash
docker run --rm -e YUKKI_PSK_HEX -p 127.0.0.1:7660:7660 yukkios:6.33.0-candidate bootstrap 0.0.0.0:7660
```

Current limitation: container image does not add TLS/mTLS termination; deploy with external network controls.

## Troubleshooting

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md).


The `6.33.0-candidate` Docker tag above is a local build label, not a registry publication. Provision the cluster secret in the host environment before running the example. For the current published baseline, use v6.32.0 source and verified release-specific assets.


## Bounded crawler deployment

The `yukki_crawl` CLI performs native HTTP/HTTPS fetching and runs the
separate no-std YCR1 extractor in Wasmtime. Provision the guest artifact from
the reviewed repository build; specify allowed domains on every crawl and
apply host/container egress filtering so private service networks and metadata
endpoints are unreachable. The crawler does not follow redirects or execute
JavaScript. See [WASM_CRAWLER.md](WASM_CRAWLER.md) for commands, defaults,
hard ceilings and report semantics.

Crawler reports are local JSON output with page provenance and aggregate
metrics. Do not assume they are persisted, distributed, sent to Overhauled or
used as a source of executable artifact trust.
