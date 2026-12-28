# Review-first automated security patch production

This opt-in maintenance workflow complements the
[Security Hypercompiler Fabric (SHF)](SECURITY_HYPERCOMPILER.md). It produces
a source-controlled candidate and reproducible review evidence, not a
deployment instruction. The published v6.34.0 SHF remains an independent,
signed host-WebAssembly activation API; this maintenance workflow is
post-v6.34.0 development and does not change startup, the scheduler, the
three crawler paths, Chaos semantics, or the broker protocols.

## Trust and responsibilities

- **Stovecoil** supplies advisory and affected-asset observations. A match,
  risk score, or advisory text is not authorization or a verified fix.
- A maintainer confirms the affected repository, revision, package or source
  expression, and remediation against trusted upstream material. The exact
  reviewed remediation plan is supplied to the producer. The producer never
  interprets advisory text as code or a shell command.
- **YuKKi-OS maintenance tooling** generates the diff off the runtime and
  verifies the exact Git base commit, file hashes, bounded unique source
  anchors and allowed paths.
- Validation builds and tests in a fresh read-only-token CI job. A distinct,
  explicitly selected job can open a draft pull request without executing
  candidate code. Ordinary PR review and required CI still apply. This is
  separate from SHF signing and application authorization; Overhauled and
  the offline bridge receive no automatic deployment requests.

## Two remediation kinds

Python 3.11+ (standard library), Git, and, for dependency repair, the
repository's pinned Rust/Cargo toolchain are required. Use a trusted local
checkout or the repository's hosted workflow; do not execute unknown plans
or builds on a privileged host. The input is JSON schema 1, at most 64 KiB.
Create real base and file digests with `git rev-parse HEAD` and
`sha256sum <file>` (or Python's SHA-256), not values copied from an advisory.
Examples below use placeholders; replace them with the reviewed values.

### Generated Rust source corrections

For an identified overflow hazard in an existing Rust function returning
`Option<integer>`, the approved `checked_arithmetic_option` rule constructs
the exact replacement itself. It converts, for example, `Some(a + b)` to
`a.checked_add(b)`. The supported operations are `add`, `sub`, `mul`,
`div`, and `rem`. For an existing optional slice-returning function,
`checked_slice_option` converts `Some(&buffer[start..end])` to
`buffer.get(start..end)`; its fields are `slice`, `start`, and `end`.
These are narrow lexical rules, not a Rust parser, general semantic repair,
or evidence that every matched expression is vulnerable.

```json
{
  "schema": 1,
  "base": "REPLACE_WITH_EXACT_HEAD_COMMIT",
  "advisory": "INTERNAL-REVIEW-ID",
  "kind": "source",
  "regression": "arithmetic::tests::overflow_returns_none",
  "edits": [
    {
      "path": "src/arithmetic.rs",
      "sha256": "REPLACE_WITH_BASE_FILE_SHA256",
      "rule": "checked_arithmetic_option",
      "lhs": "a",
      "rhs": "b",
      "operation": "add"
    }
  ]
}
```

Use a reviewed exact replacement for source fixes outside these rules,
including adding a focused regression to an existing Rust file. Its fields
are `path`, `sha256`, `before`, and `after`, with the complete original
anchor and replacement as JSON strings. At most eight edits may affect
existing tracked `src/**/*.rs` or `tests/**/*.rs` files. Multiple nonoverlapping
edits to the same file must specify the same original file digest. All
anchors must occur once in the original file, and each snippet is limited
to 8 KiB. No new files, symlinks, manifests, build scripts, workflows,
permissions changes or arbitrary commands are accepted. Source plans must
name an exact, qualified root-library regression test. Add the regression
to an existing source file if it does not exist. A zero-test or ignored-test
run does not count.

### Exact Cargo dependency correction

```json
{
  "schema": 1,
  "base": "REPLACE_WITH_EXACT_HEAD_COMMIT",
  "advisory": "RUSTSEC-REVIEW-ID",
  "kind": "dependency",
  "crate": "reviewed-package",
  "installed": "1.2.3",
  "fixed": "1.2.4",
  "lock_sha256": "REPLACE_WITH_ROOT_CARGO_LOCK_SHA256"
}
```

The producer runs Cargo's actual resolver with the exact approved
`cargo update --package NAME@OLD --precise NEW` for root `Cargo.lock`.
The replacement must be a checksummed crates.io package, and the old
version must disappear. It rejects any additional package changes,
downgrades, ranges, ambiguous or incompatible resolutions, or manifest
edits. Coupled dependency families and pinned manifest changes therefore
remain explicit reviewed maintenance work. No patched registry version is
guessed from an advisory range; independently verify the chosen version.

## Local candidate generation

Obtain the plan from the maintainer's review, then run:

```sh
python3 scripts/patch_production.py produce \
  --plan /trusted/reviewed-plan.json \
  --out /tmp/yukki-patch-candidate
```

The output directory must be new and its parent must exist outside the
checkout. `produce --offline` limits Cargo resolution to its existing local
cache; if that cache cannot resolve the approved version, generation fails.
The producer creates a detached temporary Git worktree based on the exact
commit and does not edit, stage, commit, or deploy changes in your checkout.
It publishes `candidate.diff` (maximum 128 KiB) plus `report.json`, which
records the base, advisory, plan and patch SHA-256, paths, regression name,
and `candidate_only` state. A digest is integrity metadata, not a signature
or authorization. Keep the reviewed plan and bundle in trusted storage.

In a separate clean, disposable checkout of that revision:

```sh
python3 scripts/patch_production.py apply-review --bundle /tmp/yukki-patch-candidate
bash scripts/check-cargo-lockfiles.sh
bash scripts/audit-cargo-lockfiles.sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
python3 scripts/patch_production.py regression --bundle /tmp/yukki-patch-candidate
cargo test --lib --bins --tests --examples --locked
```

Install `cargo-audit` as specified in the existing quality workflow. The
review command stages the diff in the disposable checkout only after
checking its digest, the reviewed base and allowed paths, then verifies
Git can apply it. It is not a component installer. The named regression
checks exactly one successfully executed root-library test for source
plans; the full test suite and RustSec checks remain separate.

## GitHub workflow and draft PR

After this workflow is merged, dispatch **Reviewed security patch
production** on the main branch and provide the reviewed JSON plan, whose
base is the selected main commit. Do not include private data or credentials
in workflow inputs. The default `publish_draft=false` produces a candidate
artifact and runs the fixed validation gates without writing to GitHub.

For an explicitly approved draft PR:

```sh
gh workflow run patch-production.yml --ref main \
  --raw-field plan_json="$(cat /trusted/reviewed-plan.json)" \
  --field publish_draft=true
```

A separate, write-permission job downloads the original generated artifact
only after validation succeeds, verifies the main revision has not advanced,
and creates a new branch and **draft** pull request. It does not build or run
candidate code, sign artifacts, push to main, merge, change branch protection,
or deliver patches to runtime nodes. Repository Actions settings must
permit the automation token to create pull requests. Such token-created
PRs may not trigger normal PR CI automatically; a maintainer must trigger
the required checks and obtain ordinary review before merging. Failed
validation leaves at most the candidate artifact (seven-day retention),
not a production-ready patch or a draft PR.

## Limits and verification

```sh
python3 scripts/test_patch_production.py
```

The tests cover real temporary Git worktrees, generated source rules,
multiple edits, stale bases, wrong digests, duplicate/overlapping anchors,
nonallowed paths, symbolic links, binary/tampered candidates, dirty review
checkouts and exact locked dependency delta checks. Validation uses the
existing Rust tests and audit gates without weakening them. Local and
workflow subprocess deadlines are not hard CPU, memory or compiler sandbox
limits; run builds on a disposable low-privilege runner. No independent
security review, native C++ or accelerator patch production, arbitrary
source-code synthesis, automatic advisory-to-remedy mapping, persistent
deployment ledger, production canary rollout, or actual vulnerability
elimination is claimed. A passing candidate remains subject to maintainer
review. A separately approved WASM artifact and manifest can later be used
with SHF's existing signing and smoke-test boundaries.
