# YuKKi-OS Unity SDK 0.2.0 (preview)

> **Plain-language guide:** SDK means software development kit, UPM is Unity Package Manager, and API/ABI are program interfaces. Physical accelerator and Unity Editor qualification remain separate. See the [glossary of abbreviations and terms](../../../docs/GLOSSARY.md).

Included in the published YuKKi-OS v6.32.0 release (introduced in v6.31.0); the SDK version remains 0.2.0. The v6.30.0 release predates this integration; use a pinned published tag or reviewed commit. The Unity package version is independent of the Rust runtime release.

Unity 2022.3+ package providing schema-v1 multivariate telemetry publication to the existing authenticated YuKKi-OS gateway. No Rust build or crawler hot-path changes are needed. It does not grant mesh membership, execute WASM, or change scheduler eligibility.

## Install

In Unity Package Manager, Add package from git URL:
`https://github.com/rakshas-oss/YuKKi-OS.git?path=/integrations/unity/package`
(use a reviewed commit hash after the URL for reproducible installs). Alternatively select the local package.json.

## Run

Set a deployment-specific YUKKI_GATEWAY_TOKEN and start `cargo run --locked --bin yukki_core_node -- gateway 127.0.0.1:8080`.
Remote installations must use a trusted HTTPS ingress and appropriate authorization; never put production tokens in scenes, scripts, logs, or distributable players. Inject short-lived scoped credentials at runtime where your deployment supports them. WebGL players are not supported.

From a MonoBehaviour coroutine (token provided by your host):

```csharp
var sdk = new Rakshas.Yukki.ObservationClient("http://127.0.0.1:8080", token);
using (var request = sdk.CreateUpload("scene-1", sequence,
    (ulong)System.DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
    new double?[] { transform.position.x, transform.position.y, transform.position.z }))
{
    yield return request.SendWebRequest();
    if (request.responseCode != 202 || request.result != UnityEngine.Networking.UnityWebRequest.Result.Success)
        UnityEngine.Debug.LogWarning("Observation was not confirmed; HTTP " + request.responseCode);
}
```

The gateway requires strictly increasing sequence numbers per source and fixed dimension count; assign a unique source per authorized producer/session, serialize sends, and bound sampling rate. Null means missing, not zero. No auto retry, hidden queue, or background polling. A timeout is ambiguous; do not blindly replay. HTTP success indicates accepted observation, not execution. See the repository's docs/API.md for retention and read APIs.

## Tests

Enable this package as testable in the Unity project manifest (`"testables": ["com.rakshas.yukkios"]`) with Unity Test Framework installed and run EditMode tests. For a live smoke test, publish a single record as above and GET the authenticated data-stream observations route. The package does not embed or redistribute Unity.

## Variable Context Fabric simulation inference

After an Overhauled Unity job completes successfully, encode the caller-owned NativeArray<double>
result into a bounded model-input intent (up to 4096 finite f64 values):

```csharp
// Only after handle.Complete() and a successful native status:
byte[] intent = Rakshas.Yukki.SimulationIntent.Encode(
    "scene-1", 7, Rakshas.Yukki.AcceleratorHint.Gpu, completedValues);
```

Pass the bytes to a trusted, application-owned YuKKi host using its authorized transport.
Do not POST inference intents to the telemetry gateway. There is no new unauthenticated
execution endpoint, implicit GPU/NPU routing, or network operation inside a Unity job.

On the Rust host, use `yukkios::unity_inference`:

1. Authenticate the producer and authorize its model, tenant, task and payload.
   Parse with `UnityInferenceIntent::parse`. Check type_id and inputs against your model.
2. Register or derive a context in a host-owned bounded VariableContextRegistry
   (`register_context` or `derive_context`); supply your own sensitivity mask and
   parent handle. Never send its local handle back to Unity.
3. Call `intent.prepare(&registry, handle, &WorkerDirective::inference())`.
   Bind the policy/profile and fresh eligible candidates on the host. Set
   TaskProfile.is_inference and estimated_bytes to plan.payload_bytes(). The workload
   must support the existing broker's CPU fallback; profile.cpu_retry_safe must be true.
4. Call `plan.submit(UnityInferenceDispatch { client, registry, pool, ledger, admission, priority, timeout_ms })`
   with a trusted numeric loopback BRK2 LifecycleClient (or trusted local authenticated proxy),
   host-scoped permit pool and execution ledger. This uses the existing live generation,
   policy, candidate, backpressure, admission reservation, and broker checks.
   The broker determines actual backend; a CPU-only decision stays local.
5. Retain the tracked execution and returned backend, then use
   `decode_unity_inference_result(&tracked.execution.execution.result)`.
   The model-specific result is a bounded packed big-endian f64 vector; return it using
   your authenticated application transport (the original packed bytes can be decoded with
   `SimulationIntent.DecodeResult(packed, destination)` only after validating/correlating the
   trusted success envelope). Unknown outcome does not justify a blind retry.
   Drain terminal ledger entries and remove unused context handles.

A device hint is advisory; it never grants accelerator eligibility. Input metadata is
not authority. No hardware discovery, NUMA mapping or proof of remote execution is
inferred from Unity. The transport bridge deliberately leaves model configuration,
producer authentication, trusted candidate observations, and local CPU execution to
the host. For real GPU/NPU operations, configure the Overhauled broker's compatible
backend/model and verify CPU fallback semantics. Generic broker inference is not
the same operation as Math Fabric Add/Dot.

Run `cargo test --locked --test test_unity_vcf` for contract, fail-closed stale/ineligible
context, and simulated BRK2 loopback tests. Unity tests cover the same intent fixture.

### One-shot native host example

For an operator-reviewed fixture, write intent bytes to a file (without credentials)
and run from the YuKKi-OS checkout:

```sh
cargo run --locked --example unity_inference_host -- 127.0.0.1:9000 7 gpu --operator-verified < intent.json > result.bin
```

The explicit flag is an operator assertion: verify producer authorization, exact model/type,
input shape, numeric listener trust, live GPU/NPU availability/capacity, deadlines, and
CPU fallback safety before using it. It does not run a hardware or security probe.
The host verifies the type, applies the existing backend policy (including the GPU size
threshold and forced-CPU setting), and attempts at most one request. CPU-only admission,
an unavailable route or a mismatched type fails closed. Pass npu instead of gpu only for
an independently verified compatible NPU model. This demo is not a daemon or an automated
admission authority.

On successful exit, result.bin contains one bounded, finite, big-endian f64 response;
read it into an appropriately sized NativeArray via SimulationIntent.DecodeResult. Correlate
with the original intent in your host; stderr reports requested and independently returned
backend and ledger recording status. If output validation, I/O or the broker times out,
do not replay blindly. Use authorized local CPU handling on a CPU decision.

## Hardware-resident Overhauled simulation

The Overhauled Unity SDK 0.3.0 preview provides a local, opt-in SYCL device-USM session
and bounded completion tickets. Complete Unity jobs before uploading host arrays,
poll and verify the resident operation's terminal numerical status, then explicitly
download only the final simulation result. A successful downloaded NativeArray can be
encoded into the existing SimulationIntent (subject to its 4,096-value bound).
Local device ordinals, memory handles and resident tickets are never serialized to
the VCF or the BRK2 broker. The host continues to supply authentication, exact-model
compatibility, authoritative accelerator admission and fallback policy. There is no
new shared-memory or remote graphics-buffer protocol; resident execution does not
constitute evidence of broker worker placement.
