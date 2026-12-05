FROM rust:1.98.1-slim AS build
WORKDIR /workspace

# Use the repository-pinned Rust toolchain and build only the browser verifier.
COPY rust-toolchain.toml ./
COPY browser-wasm/ ./browser-wasm/
RUN rustup target add wasm32-unknown-unknown \
    && cargo build --manifest-path browser-wasm/Cargo.toml \
        --release --locked --target wasm32-unknown-unknown

FROM nginxinc/nginx-unprivileged:alpine
COPY browser-wasm/nginx.conf /etc/nginx/conf.d/default.conf
COPY browser-wasm/index.html browser-wasm/app.js browser-wasm/styles.css /usr/share/nginx/html/
COPY --from=build /workspace/browser-wasm/target/wasm32-unknown-unknown/release/yukki_browser_core.wasm /usr/share/nginx/html/
EXPOSE 8080
