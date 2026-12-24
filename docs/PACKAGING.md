# YuKKi-OS package distribution

> **Release line:** [v6.30.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.30.0) is the latest published GitHub Release (2026-12-07). Root Cargo, Cargo.lock and OCI metadata are prepared at 6.31.0 for the VCF and Unity integration candidate. The v6.31.0 tag/release, crates.io upload and GHCR publication remain separate; browser-WASM and WASI guest packages remain independently versioned and are not generic crates.io packages.

## Primary Rust package: crates.io

The root Cargo package is `yukkios` and includes the `yukkios` library plus
`yukki_core_node`, `yukki_dataset_bench`, and `yukki_eigensolver_bench`
binaries. The guest-worker and browser-WASM Cargo packages remain
`publish = false`; they are distributed as target-specific release archives,
not as generic host crates.

### Consumer commands

The v6.30.0 GitHub Release provides source archives and runtime/browser/guest/benchmark assets with SHA256SUMS. Until v6.31.0 is tagged, install from the latest published source tag:

```sh
cargo install --git https://github.com/rakshas-oss/YuKKi-OS --tag v6.30.0 \
  --locked --bin yukki_core_node
```

If the desired version is not available on crates.io, depend on the published source tag:

```toml
[dependencies]
yukkios = { git = "https://github.com/rakshas-oss/YuKKi-OS", tag = "v6.30.0" }
```

After crates.io accepts the first upload, consumers can use a registry
dependency such as `yukkios = "6.30.0"`. Do not use that form before the
version is visible in crates.io. Cargo's platform and native build
prerequisites still apply. The optional `native-crypto` feature links system
mbed TLS libraries; it is not enabled by default.

### First publication

A crates.io namespace is globally unique and an uploaded release version
cannot be replaced. The `Cargo Package Validation` workflow packages and
build-verifies the exact crate and enforces the published 10 MB archive limit.

The first crates.io publication needs a crates.io account with a verified
email and a publish-capable API token. Add that token as the repository Actions
secret `CRATES_IO_API_TOKEN`, then run **Actions → Publish yukkios to
crates.io**, selecting the intended reviewed release tag. The current candidate must be approved, merged, tagged and released first; the workflow rejects packaged source drift from the selected tag. Before publishing, the workflow still verifies exact tag ancestry, Cargo version, packaged content, package ownership, and registry version availability. For this first publication, explicitly choose
`auth_method=token`; the workflow will fail closed if the secret is absent.
The workflow checks that the tag is an ancestor of main, that the package
version matches, that packaged source files have not changed after the tag,
and that the crates.io package identity belongs to this repository and the
version is unused. It then runs a locked `cargo package` before publishing.
After the first publication, configure the crates.io Trusted Publisher and
subsequent runs may select `auth_method=trusted` to use short-lived OIDC
credentials. The v6.30.0 GitHub Release is published; crates.io upload remains a separate, explicitly dispatched action and must pass the workflow's publication checks. Do not add the token to a workflow file or commit it.

After the initial crate exists, configure a GitHub Actions trusted publisher in
the crates.io crate settings:
- Provider: GitHub Actions
- Owner: `rakshas-oss`
- Repository: `YuKKi-OS`
- Workflow file: `publish-crates.yml`

For later releases, dispatch the same workflow with `auth_method=trusted`.
It uses `rust-lang/crates-io-auth-action@v1` to obtain a short-lived OIDC
token, which is revoked at job completion. The long-lived API token is then no
longer needed. Trusted Publishing requires the initial manual publication and
a one-time publisher configuration; each crate has its own configuration.
Never publish a version that is already present.

## Native and WebAssembly release artifacts

GitHub Release assets are release-specific and must be verified rather than
assumed. The published v6.30.0 release has native, browser-WASM, WASI, browser/benchmark assets and SHA256SUMS. Verify the checksum for the appropriate asset or build from the published source tag. These artifacts are not generic Cargo crates.

## Unity Package Manager (preview)

`com.rakshas.yukkios` 0.2.0 is an independently versioned, source-only Unity package. Import the [package](../integrations/unity/package/README.md) from a reviewed commit; the v6.30.0 release predates this integration. No Unity registry or binary package publication is implied.

## OCI images

The checked-in Dockerfile is a build recipe, not evidence that an image has
been published. GHCR publishing should be a separate release workflow with
`packages: write`, provenance, and multi-architecture validation before the
image is advertised as available.
