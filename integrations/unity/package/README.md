# YuKKi-OS Unity SDK (preview)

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
