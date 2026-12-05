# Deploy the browser-WASM dashboard without a managed hosting provider

The browser-WASM dashboard is a static site. It can be served by any HTTPS-capable static web server or container platform; it does not require Vercel or a provider-specific build adapter. This repository includes a container image definition using the pinned Rust toolchain and unprivileged Nginx so the same image can run on a VPS, Kubernetes, Nomad, or any OCI-compatible host.

## Build and run locally

Run these commands from the repository root:

```sh
docker build -f browser-wasm/Dockerfile -t yukkios-browser-wasm:local .
docker run --rm -p 8080:8080 yukkios-browser-wasm:local
```

Open <http://localhost:8080>. The `/healthz` endpoint returns `200 OK` for container health checks. The image listens on port `8080` as an unprivileged user; terminate HTTPS at your ingress, reverse proxy, or load balancer for remote deployments.

The image builds the Rust verifier for `wasm32-unknown-unknown` and serves it alongside `index.html`, `app.js`, and `styles.css`. Nginx sets the WebAssembly MIME type and disables caching for app assets so updates are picked up without stale bundles.

## Deploy on another host

Build the image in CI or on a machine with Docker, then publish it to any OCI-compatible registry you control. On the destination host, pull and run that image with the platform's normal container tooling. No provider-specific deployment manifest, credentials, or build integration is required.

Alternatively, use the existing `yukkios-browser-wasm` GitHub Actions artifact and publish its four files (`index.html`, `app.js`, `styles.css`, and `yukki_browser_core.wasm`) to any static web server. The repository's multi-platform workflow assembles this artifact; it is not bound to a particular hosting provider.

## Connect to a gateway

The browser client needs a gateway URL and bearer token entered by the user. For production, serve the dashboard and gateway on the same origin through a reverse proxy when possible. If they use different origins, set `YUKKI_GATEWAY_CORS_ORIGINS` on the gateway to the exact dashboard origin (scheme, host, and optional port). CORS is not authentication: keep the gateway bearer token enabled and use HTTPS for remote traffic. The static container does not contain gateway credentials.

See [BROWSER_WASM.md](BROWSER_WASM.md) for build details and [DEPLOYMENT.md](DEPLOYMENT.md) for gateway and runtime configuration.
