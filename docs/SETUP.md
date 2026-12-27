# Guided setup — YuKKi-OS

The same optional setup entry point is available in each Rakshas-OSS repository. It requires Python 3.8+ and the repository's existing build prerequisites, with no additional Python packages. On Windows use `py -3` or `python` instead of `python3`.

## Get started

From a checkout (use a published tag containing this setup script for reproducible source versions):

```sh
python3 scripts/setup.py
```

This makes a local release build using the recommended baseline, without a questionnaire. It never starts a server, crawler, assessment, intelligence sync, or other runtime job. Build tools can resolve/download ordinary build dependencies; setup does not install system packages, generate credentials, change system policy, write runtime configuration, or launch sibling repositories.

## Smart option polls

```sh
python3 scripts/setup.py --advanced
```

The wizard offers build profiles relevant to the detected host OS/architecture, labels missing required PATH tools, explains each profile's prerequisites and recommends the standard profile. It asks for an SDK root only on a profile that needs one, and does not ask to run native tests for cross-target artifacts. Release is the default; debug and local tests are explicit choices. Review the displayed commands before approving the build. Hardware capabilities, drivers, compiler compatibility, SDK versions and security qualification are not inferred from a tool name or platform.

Use these equivalent scriptable commands for CI and automation (no prompts):

```sh
python3 scripts/setup.py --list
python3 scripts/setup.py --profile standard --test --jobs 4
python3 scripts/setup.py --profile standard --dry-run
```

`--dry-run` prints commands without executing them. `--debug` requests a debug build; `--jobs N` limits build jobs (defaults to at most 8). `--advanced` requires a terminal. If a required command is missing or fails, the setup stops; it does not retry with a different backend or modify the selected profile.

## Profile options

| Profile | Build | Prerequisites / boundary |
|---|---|---|
| `standard` | Core runtime (recommended) | Pinned Rust toolchain and native C compiler; no service is started. |
| `dashboard` | Mesh dashboard | Optional mesh dashboard build; no listener is started. |
| `interop-encryption` | Interop encryption | Builds the optional feature; transport configuration remains separate. |
| `native-crypto` | Native cryptography | Requires mbedTLS development headers and link libraries. |
| `crawler-wasm` | Production crawler guest artifact | Requires the wasm32-unknown-unknown Rust target already installed. Does not crawl. |
| `browser-wasm` | Browser Wasm artifact | Requires the wasm32-unknown-unknown Rust target already installed. |
| `guest-worker` | WASI guest worker artifact | Requires wasm32-wasip1 already installed; does not execute guest code. |

## Native tools and runtime configuration

The wizard is an optional build wrapper, not a replacement for Cargo or CMake. `cargo build --release --locked` (the pinned toolchain is in `rust-toolchain.toml`; a native C compiler is also necessary). Use Cargo directly to combine optional features, select other target triples, or configure separate native browser builds. Guest artifacts require an independently installed target; the wizard never runs `rustup target add`.

[Deployment](DEPLOYMENT.md) · [Crawler boundaries](CRAWLER_SYSTEMS_BOUNDARIES.md) · [WASM crawler](WASM_CRAWLER.md) · [Browser runtime](BROWSER_RUNTIME.md) · [Broker interop](OVERHAULED_INTEROP.md) · [Hypercompile on boot](HYPERCOMPILE_BOOT_HOWTO.md) (native v6.33.0 candidate) · [Hypercompiler functions](HYPERCOMPILER_HOWTO.md) · [Unity](../integrations/unity/package/README.md).

The guided setup path does not change runtime scheduling, crawler throughput, wire protocols, authentication, permission checks, or evidence/authorization boundaries. Existing advanced build and deployment guides still apply.

Offline planner checks: `python3 scripts/test_setup.py`. These validate option handling and command generation; they do not qualify native or accelerator builds.
