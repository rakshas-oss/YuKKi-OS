# How to hypercompile YuKKi-OS on boot

> **In plain language:** Start each native YuKKi-OS peer with
> `--hypercompile-boot`. The peer prepares a small, hardware-aware set of
> execution plans, remembers its validated plan recipes across restarts, and
> can wait for the distributed mesh when the network is unavailable. It does
> not recompile the operating system or automatically run downloaded code.

**Source baseline:** [merged PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336),
commit [`65b3309268df`](https://github.com/rakshas-oss/YuKKi-OS/commit/65b3309268dfeb24b710052717ba79420c8083e6).
Included in the v6.33.0 release candidate; until a v6.33.0 tag is published,
use that reviewed merge or a reviewed release-preparation revision. The
published v6.32.0 source does not contain this startup flag.

For engineering limits see [boot Hypercompiler reference](HYPERCOMPILE_BOOT.md);
for composing and actually admitting application functions see
[function-level Hypercompiler how-to](HYPERCOMPILER_HOWTO.md).

## 1. Build a native node

Install the repository-pinned Rust toolchain and native C build tools. A
browser-WASM build or a WASI guest is not the native node. On Linux/macOS, in
a terminal:

```bash
git clone https://github.com/rakshas-oss/YuKKi-OS.git
cd YuKKi-OS
git checkout --detach 65b3309268dfeb24b710052717ba79420c8083e6
cargo build --release --locked --bin yukki_core_node
```

The binary is `target/release/yukki_core_node` on Linux/macOS and
`target\release\yukki_core_node.exe` on Windows. A release build of the
v6.33.0 candidate can instead be made from its reviewed branch checkout.

## 2. First boot: local two-terminal example

Use an isolated test mesh, a random 32-byte cluster pre-shared key (PSK),
and the **same** PSK provisioned to both processes. Keep keys out of
source, command history, logs and screenshots. For an interactive Bash
session, import the provisioned key without echoing it:

```bash
read -r -s -p 'Cluster PSK (64 hex characters): ' YUKKI_PSK_HEX
printf '\n'
export YUKKI_PSK_HEX
```

**Terminal A — bootstrap (loopback only):**

```bash
./target/release/yukki_core_node bootstrap 127.0.0.1:7660
```

**Terminal B — hypercompile peer:** provision the same PSK as above. Create a
private cache directory per peer:

```bash
umask 077
mkdir -p "$HOME/.local/state/yukki-boot-demo"
chmod 700 "$HOME/.local/state/yukki-boot-demo"
export YUKKI_BOOT_CACHE_FILE="$HOME/.local/state/yukki-boot-demo/recipes.json"
export RUST_LOG=info
./target/release/yukki_core_node node 127.0.0.1:7660 127.0.0.1:9999 --hypercompile-boot
```

These loopback addresses are for a single-host demonstration. For distinct
machines, supply your authorized bootstrap address and peer advertised
address; the advertised address is metadata, not a new listener created by
the Hypercompiler. Restrict access to the provisioned mesh.

Boot preparation runs in a separate blocking worker once per process. Look
for the structured log message:

```text
boot hypercompiler prepared advisory local plans; admission remains separate
```

Inspect its `plans`, `topology`, `cache`, `accelerator_intent` and
`host_xpu_guest_compiled` fields. The first boot normally reports
`Rebuilt`; repeating the same boot on unchanged topology and policy should
report `Hit`. An accelerator intent is a proposed route, not measured GPU
or NPU availability. The regular authenticated mesh registration is a
separate log event and may complete before or after local preparation.

## 3. Start while the network is unavailable

1. Stop **only your test** bootstrap process and start the peer as in Step 2.
2. Check that the local preparation message appears and the node reports
   bootstrap unavailability. It waits and retries five seconds after each
   failed connection attempt (connection attempts themselves have a timeout).
3. Start the approved bootstrap using the same PSK. The peer must complete
   the existing authenticated handshake before joining.
4. Stop the peer cleanly, restart it with unchanged cache inputs, and compare
   the cache status. Test a different CPU-only policy to observe revalidation.

Offline preparation does not start a peer gateway, dispatch remote work,
authorize a receiver or execute an application. Wrong credentials or a
failed authentication cause failure, not an offline trust bypass. The
preview waits for its **initial** connection; a later disconnect still
follows the existing node exit behavior. If service policy permits, an
external service supervisor may start a fresh process.

## 4. Automatically start hypercompilation when a Linux host boots

Use a native machine with systemd. Follow [system administration
setup](SYSADMIN_HOWTO.md#3-create-the-service-account-and-protected-configuration)
to create the dedicated `yukki` service user/group and securely provision
`/etc/yukki/cluster.env` with the cluster PSK. Do not regenerate an existing
cluster's key or put it into the unit file. Keep the environment file
restricted and distribute it only to authorized nodes.

Install your reviewed binary:

```bash
sudo install -D -o root -g root -m 0755 target/release/yukki_core_node /usr/local/libexec/yukki/yukki_core_node
```

Create `/etc/systemd/system/yukki-peer.service` (or adapt an existing
peer unit; do not start two competing peer services). Replace the example
private addresses and use a separate cache directory per peer instance:

```ini
[Unit]
Description=YuKKi-OS peer with boot Hypercompiler
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=3

[Service]
Type=simple
User=yukki
Group=yukki
StateDirectory=yukki-hypercompile
StateDirectoryMode=0700
WorkingDirectory=/var/lib/yukki-hypercompile
EnvironmentFile=/etc/yukki/cluster.env
EnvironmentFile=-/etc/yukki/node.env
Environment=YUKKI_BOOT_CACHE_FILE=/var/lib/yukki-hypercompile/recipes.json
Environment=RUST_LOG=info
ExecStart=/usr/local/libexec/yukki/yukki_core_node node 10.0.0.10:7660 10.0.0.21:9999 --hypercompile-boot
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Unlike a conventional network-online-gated unit, this peer intentionally does
**not** require `network-online.target`. The OS service can start local
preparation while the network is unavailable. systemd's state directory is
writable by the service account; any explicitly configured local WASM artifact
must be readable by that account under the unit's containment policy.
Store optional artifact settings in the protected `node.env` file. The
restart policy is bounded by systemd's start limit, not a permission to
retry invalid authentication or repeat an ambiguous update.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now yukki-peer.service
sudo systemctl status yukki-peer.service
sudo journalctl -u yukki-peer.service -b --no-pager
```

After a subsequent authorized host reboot, use the same status and journal
commands to check boot-time preparation and mesh registration. The default
service setup does not run crawlers or activate guest modules at boot.

**Disable:** `sudo systemctl disable --now yukki-peer.service`. To restore
ordinary mesh startup, remove only `--hypercompile-boot` from ExecStart,
reload systemd and restart your peer under the existing operational policy.
The cache remains advisory; delete it only when the owning process is
stopped. It is not the peer's workload data or checkpoint store.

### Windows and macOS

The same native `node ... --hypercompile-boot` arguments apply. For a
PowerShell manual run after privately provisioning the mesh PSK:

```powershell
$env:YUKKI_BOOT_CACHE_FILE = "$env:LOCALAPPDATA\YuKKi-OS\boot-recipes.json"
New-Item -ItemType Directory -Force (Split-Path $env:YUKKI_BOOT_CACHE_FILE) | Out-Null
.\target\release\yukki_core_node.exe node 127.0.0.1:7660 127.0.0.1:9999 --hypercompile-boot
```

Restrict access to that directory using the service account's OS permissions.
On Windows, configure a Task Scheduler startup task or approved service
wrapper with the native executable, arguments, a private working directory
and securely provisioned environment. On macOS, use an appropriate launchd
job with the same arguments and an operator-protected configuration.
Neither platform should embed secrets in a distributed task/plist. Linux
systemd above is a configuration example, not a claim of Windows/macOS
startup-service qualification.

## 5. Prepare accelerator-facing WASM implicitly at boot (optional)

If you have an independently approved core-WASM guest compatible with the
existing XPU-ingest ABI, provision a local regular file and its approved
64-hex SHA-256 digest before starting the peer. Limit: 1 MiB binary.
Example Bash variables (replace the path and enter the approved digest):

```bash
export YUKKI_BOOT_XPU_WASM=/var/lib/yukki-hypercompile/approved-guest.wasm
# Enter YUKKI_BOOT_XPU_SHA256 from your verified artifact manifest.
read -r -p 'Approved artifact SHA-256: ' YUKKI_BOOT_XPU_SHA256
export YUKKI_BOOT_XPU_SHA256
# Do not derive trust in a downloaded file merely by hashing that file.
./target/release/yukki_core_node node 127.0.0.1:7660 127.0.0.1:9999 --hypercompile-boot
```

For a **self-authored local test fixture only**, optionally install WABT's
`wat2wasm` and create this minimal ABI-compatible guest. It returns zero
and does not exercise a device:

```wat
(module
  (import "env" "wasmtime_yield_xpu" (func $xpu (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "execute_inference_pipeline") (param i32 i32 i32) (result i32)
    i32.const 0))
```

Save it as `boot-fixture.wat`, then on Linux:

```bash
wat2wasm boot-fixture.wat -o boot-fixture.wasm
export YUKKI_BOOT_XPU_WASM="$PWD/boot-fixture.wasm"
export YUKKI_BOOT_XPU_SHA256="$(sha256sum "$YUKKI_BOOT_XPU_WASM" | awk '{print $1}')"
./target/release/yukki_core_node node 127.0.0.1:7660 127.0.0.1:9999 --hypercompile-boot
```

On macOS use `shasum -a 256`; on Windows the equivalent digest is
`(Get-FileHash -Algorithm SHA256 $env:YUKKI_BOOT_XPU_WASM).Hash`. Computing a
digest for your own fixture demonstrates the input pin, not publisher trust
for third-party programs.

Expected: `host_xpu_guest_compiled=true` for the approved fixture. The
module is not instantiated, activated, transmitted or executed by boot.
Compilation targets the **host CPU through Wasmtime**, with XPU ABI
validation; the accelerator execution plan is advisory. CUDA, SYCL, QNN and
Ethos-U85 device-side compilation and native-code cache reuse are not part
of this release. A real accelerator requires compatible Overhauled backends
and independent live admission, artifact authorization and qualification.

Set `YUKKI_FORCE_CPU_FALLBACK=true` before a restart to suppress the
accelerator plan. This does not turn a configured host WASM compile into
device execution. Unset both XPU variables to disable optional guest
compilation entirely.

## 6. Inspect and troubleshoot

| Observation | Meaning / action |
| --- | --- |
| `cache=Rebuilt` | First boot or recipe mismatch; a fresh registry/plan set was constructed. |
| `cache=Hit` | Exact advisory recipe match; handles are still generated fresh. |
| `cache=WriteFailed` | Check private parent directory, permissions and disk availability; new plans remain local. |
| `topology=PortableFallback` | Native NUMA evidence was unavailable; no physical NUMA promise. |
| `accelerator_intent=false` | CPU-only policy was selected. |
| `host_xpu_guest_compiled=false` | No configured guest, or missing/invalid artifact/digest/ABI. Read the preceding log. |
| `bootstrap unreachable` | Initial network unavailable; verify the address and authorized network. |
| Authentication failure | Verify authorized PSK provisioning. Never bypass the handshake. |

A cache is limited to 16 KiB and keyed by the recipe schema, package version,
OS/architecture, discovered topology and accelerator policy. Up to 64
plans are retained. No secrets, native executable cache or physical-placement
claim are recovered from this descriptor file.

## 7. Bridge an approved software update to a temporarily offline receiver

Use the [offline bridge API](HYPERCOMPILE_BOOT.md#bridge-updates-to-offline-nodes)
with the existing [authenticated handoff](WASM_AUTHENTICATED_HANDOFF.md) and
[native mTLS transport](WASM_MTLS_TRANSPORT.md). This is an embedding-library
operation, not a new CLI command or an automatic mesh update daemon.

In an authorized embedding application, a provisioned `HandoffSender`
and the approved `WasmArtifact` set can stage a durable intent without
network access:

```rust
use std::path::PathBuf;
use yukkios::offline_bridge::{BridgeError, OfflineBridge};
use yukkios::wasm_handoff::{HandoffSender, WasmArtifact};

fn stage_update(
    journal: PathBuf,
    target_identity: &str,
    sender: &HandoffSender,
    artifacts: &[WasmArtifact],
) -> Result<uuid::Uuid, BridgeError> {
    let mut outbox = OfflineBridge::open(journal)?;
    outbox.stage(target_identity, sender, artifacts)
}
```

The journal records up to 32 exact release intents. Keep the source artifacts
in your approved artifact store. Provision deployment and publisher signers,
a pinned receipt verifier and an authenticated transport for the receiver
**before** authorizing delivery. The target identity must be a provisioned
stable receiver identity, not an ephemeral session UUID.

When the receiver is reachable, select the reviewed pending intent, construct
`BridgeDelivery` with the exact target/recipe, fresh authorization and
deadline-aware authenticated transport, then call:

```rust
use std::path::PathBuf;
use yukkios::offline_bridge::{BridgeDelivery, BridgeError, OfflineBridge};
use yukkios::wasm_handoff::HandoffReceipt;

fn deliver_reviewed_update(
    journal: PathBuf,
    intent: uuid::Uuid,
    delivery: BridgeDelivery<'_>,
) -> Result<HandoffReceipt, BridgeError> {
    let mut outbox = OfflineBridge::open(journal)?;
    outbox.deliver_on_reconnect(intent, delivery)
}
```

These helpers are called by the embedding application after its independent
trust checks; they do not replace signer/key provisioning. The synchronous
mTLS transport must run on a blocking worker. Treat `Attempted` without
`Delivered` as outcome unknown; reconcile the remote receipt/state before
explicit `retire_after_review`. Never blindly replay an attempted update.
A completely disconnected target cannot receive data until connectivity
returns. Automatic reconnect consumption, full offline bundle import and
OS-image updates are not included.

## 8. Validate before deployment

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib hypercompile_boot
cargo test --locked --lib offline_bridge
cargo test --locked --bin yukki_core_node offline_mode
cargo bench --locked --bench variable_context_benchmark -- hypercompile_boot
```

The benchmark is isolated recipe preparation on synthetic topology fixtures,
not a boot-time speedup, network throughput result or physical accelerator
test. Qualify real machine startup/rejoin, security and accelerator behavior
in your own authorized deployment before relying on them. No existing
crawler hot path or Chaos Engine tie-breaking behavior is changed.
