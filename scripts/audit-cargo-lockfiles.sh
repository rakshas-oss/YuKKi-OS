#!/usr/bin/env bash
# Audit every independently resolved Cargo dependency graph in this repository.
# Keep this separate from tests so RustSec results are reported even when a
# platform or behavioral test fails.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lockfiles=(
  "Cargo.lock"
  "guest-worker/Cargo.lock"
  "browser-wasm/Cargo.lock"
  "crawler-wasm/Cargo.lock"
)

for relative_lockfile in "${lockfiles[@]}"; do
  lockfile="${repo_root}/${relative_lockfile}"
  if [[ ! -f "${lockfile}" ]]; then
    echo "Missing expected Cargo lockfile: ${relative_lockfile}" >&2
    exit 1
  fi

  echo "Running RustSec audit for ${relative_lockfile}"
  cargo audit --file "${lockfile}" --deny warnings
done

echo "RustSec audit passed for all checked-in Cargo lockfiles."
