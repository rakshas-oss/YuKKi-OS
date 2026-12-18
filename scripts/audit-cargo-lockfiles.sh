#!/usr/bin/env bash
# Audit every independently resolved Cargo dependency graph and retain JSON
# evidence for each graph, even when one audit fails.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
report_dir="${repo_root}/rustsec-reports"
mkdir -p "${report_dir}"
lockfiles=(
  "Cargo.lock"
  "guest-worker/Cargo.lock"
  "browser-wasm/Cargo.lock"
  "crawler-wasm/Cargo.lock"
)

failed=0
for relative_lockfile in "${lockfiles[@]}"; do
  lockfile="${repo_root}/${relative_lockfile}"
  if [[ ! -f "${lockfile}" ]]; then
    echo "Missing expected Cargo lockfile: ${relative_lockfile}" >&2
    failed=1
    continue
  fi

  report_name="${relative_lockfile//\//-}"
  report_name="${report_name%.lock}.json"
  report_path="${report_dir}/${report_name}"
  echo "Running RustSec audit for ${relative_lockfile}"
  set +e
  cargo audit --file "${lockfile}" --deny warnings --json > "${report_path}"
  status=$?
  set -e
  if [[ "${status}" -ne 0 ]]; then
    echo "::error::RustSec audit failed for ${relative_lockfile} (exit ${status})"
    failed=1
  fi
done

if [[ "${failed}" -ne 0 ]]; then
  echo "One or more RustSec audits failed; see rustsec-reports artifacts." >&2
  exit 1
fi

echo "RustSec audit passed for all checked-in Cargo lockfiles."
