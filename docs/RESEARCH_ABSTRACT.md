# Rakshas-OSS: Research Abstract and Architectural Blueprints

**Author:** Aditya Muralidhar · Independent systems research  
**GitHub companion revision:** 1.2 · 2 January 2027 (original report: 28 December 2026)  
**Publication type:** Author-prepared companion research report; not peer reviewed or independently replicated.

## Abstract

The Rakshas-OSS research program investigates how computers can coordinate, carry out and verify work across different machines and processor types while preserving clear limits on authority and resources. Its approach separates decision-making, computation, observation, remediation and verification rather than merging them into a single autonomous system.

[YuKKi-OS](https://github.com/rakshas-oss/YuKKi-OS) coordinates distributed work, using bounded context metadata and repeatable chaos-assisted choices between equally eligible workers. [Overhauled](https://github.com/rakshas-oss/overhauled) provides the execution layer, including resource admission, memory-locality verification, sparse numerical solvers and optional central processing unit (CPU), graphics processing unit (GPU) and neural processing unit (NPU) backends. [Stovecoil](https://github.com/rakshas-oss/Stovecoil) records and governs security observations, with an opt-in administrator-facing exposure topology in YuKKi-OS. [Smokepack](https://github.com/rakshas-oss/smokepack) extends the program through reproducible defensive tests, provenance-aware advisory review and reviewed remediation artifacts. [Kovert](https://github.com/rakshas-oss/Kovert) documents hardware topology, physical models and provenance across electronic, photonic, nanoscale and atomtronic research.

This companion report maps the three published research records to source-pinned implementations and six architectural blueprints. It proposes experiments testing scheduling efficiency, numerical correctness, distributed scaling, failure containment and reproducibility. The inspected code establishes a technical foundation; independent replication and physical hardware qualification remain open. No general performance advantage, automatic vulnerability repair or laboratory-validated hardware device is claimed.

## Architecture blueprints and current evidence

These six blueprints summarize the original research agenda against the merged implementation. They describe responsibilities and testable relationships, not an always-on pipeline or a promise that every subsystem is deployed together.

| Blueprint | Current implementation and evidence | Important boundary |
| --- | --- | --- |
| A. Five cooperating projects | YuKKi-OS coordinates; Overhauled computes; Stovecoil supplies governed observations; Smokepack evaluates defensive examples and prepares reviewed corrections; Kovert records hardware evidence. The [guided setup](https://github.com/rakshas-oss/YuKKi-OS/pull/334) is optional. | No project inherits another project's authority; the three crawler families remain separate. |
| B. Context-aware scheduling | The Variable Context Fabric provides bounded metadata and dependency-aware preparation; deterministic chaos-assisted selection is restricted to eligible scheduling choices. See the [VCF guide](VARIABLE_CONTEXT_FABRIC.md). | A scheduling preference is not verified physical placement. Chaos remains optional and does not replace resource admission. |
| C. Observation-to-computation | The opt-in authenticated numerical reference worker performs bounded CPU sparse matrix-vector multiplication; the coordinator owns the global vector and Lanczos iteration. See [Overhauled #173](https://github.com/rakshas-oss/overhauled/pull/173). The [Rust migration preview](https://github.com/rakshas-oss/overhauled/blob/main/docs/RUST_MIGRATION.md) adds portable codecs, admission, CPU Lanczos and other components. | C++ remains Overhauled's default; Rust is an opt-in preview, and device-specific interfaces stay native. Physical multi-host and accelerator qualification remain open. |
| D. Security observations to reviewed corrections | Stovecoil correlates active inventory with known vulnerability criteria; YuKKi-OS displays a read-only exposure topology. Smokepack archives reproducible defensive cases and supports local source comparison and reviewed patch export. YuKKi-OS has a separate review-first maintenance workflow. | An affected match is neither proof of exploitability nor authorization; alert selection does not launch assessment, modify a host or deploy a patch. |
| E. Boot preparation and authenticated updates | [Boot Hypercompiler](HYPERCOMPILE_BOOT_HOWTO.md) prepares bounded recipes and supports offline startup. [Security Hypercompiler Fabric (SHF)](SECURITY_HYPERCOMPILER.md) supports an explicitly authorized host-WebAssembly guest lifecycle within a designated slot. | Local recipes are not credentials; reconnected delivery still requires authorization and authenticated transport. SHF is not an OS, kernel or general package installer. |
| F. Physical-domain research | [Kovert](https://github.com/rakshas-oss/Kovert/blob/main/docs/RESEARCH_MOTIVATION.md) documents hardware topology, model assumptions and traceable evidence across distinct physical domains. | A schema or blueprint does not imply hardware fabrication, measurement or operational integration. |

## Recent implementation changes and source evidence

Earlier foundations were reconciled on **29 December 2026**; the next section records the **2 January 2027** source-pinned addenda and supersedes earlier proposal status. Each merged PR below links to its source revision, so future changes to the default branch do not change the evidence referenced here.

| Project and change | Merged source evidence | What readers can conclude |
| --- | --- | --- |
| YuKKi-OS: boot-time Hypercompiler | [#336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) · [65b3309](https://github.com/rakshas-oss/YuKKi-OS/commit/65b3309268dfeb24b710052717ba79420c8083e6) | Opt-in bounded startup recipes, a persistent validated cache and an explicit offline update bridge; not a mesh-wide automatic update daemon. |
| YuKKi-OS: signed host-WASM updates | [#338](https://github.com/rakshas-oss/YuKKi-OS/pull/338) · [a0483f6](https://github.com/rakshas-oss/YuKKi-OS/commit/a0483f61f71d86e5b5da58c771e4b99cce834769) | A signed, target-bound guest replacement is compiled and smoke-tested before activation; restoration requires a fresh approved manifest. |
| YuKKi-OS: reviewed patch production | [#339](https://github.com/rakshas-oss/YuKKi-OS/pull/339) · [7553843](https://github.com/rakshas-oss/YuKKi-OS/commit/7553843583d2fa44521d00fc07e5ea39a972b208) | Rule-based or explicitly reviewed Rust source and dependency candidates undergo bounded validation; optional draft PR publication is separate from merge, signing and deployment. See the [maintenance guide](PATCH_PRODUCTION.md). |
| Stovecoil / YuKKi-OS: administrator alerts | [Stovecoil #85](https://github.com/rakshas-oss/Stovecoil/pull/85) · [1834371](https://github.com/rakshas-oss/Stovecoil/commit/18343710b3f0b6dcb467861e7f3aad8582d7a80d1ed6943f7349fb25ed565898); [YuKKi-OS #345](https://github.com/rakshas-oss/YuKKi-OS/pull/345) · [67b4cdb](https://github.com/rakshas-oss/YuKKi-OS/commit/67b4cdbb09254d208c0c9bb13834f1e22ec27e0e) | A local unsigned, administrator-controlled snapshot presents up to 100 prioritized affected pairs. The native browser has a searchable, filterable, sortable read-only topology and shows failed, missing or expired reports as unavailable. See [browser setup](BROWSER_RUNTIME.md#stovecoil-alert-topology) and [inventory guide](https://github.com/rakshas-oss/Stovecoil/blob/main/docs/ASSET_INVENTORY.md#yukki-browser-topology). |
| Overhauled: Rust migration preview | [#176](https://github.com/rakshas-oss/overhauled/pull/176) · [5f31c62](https://github.com/rakshas-oss/overhauled/commit/5f31c62841709a03d337fbe8dd9556a8decb8391) | Bounded CPU numerical and portable broker/media components are available in an experimental native integration. Neither production-scale performance nor a full Rust cutover is established. |
| Smokepack: evidence archive and native conformance | [#1](https://github.com/rakshas-oss/smokepack/pull/1) · [c8608dd](https://github.com/rakshas-oss/smokepack/commit/c8608dd91a54a42651fd073c091fe59fbd21c572); [#2](https://github.com/rakshas-oss/smokepack/pull/2) · [4e002b1](https://github.com/rakshas-oss/smokepack/commit/4e002b1f0679c89b71f9959eabcfeb0cdf954d68) | Retains validated complete Known Exploited Vulnerabilities (KEV) catalog snapshots and provenance; adds native conformance checks for scoped synthetic evidence and vendor-guided remediation planning. Feed failures are not empty results. |
| Smokepack: initial source and optional OpenAI review (historical) | [#3](https://github.com/rakshas-oss/smokepack/pull/3) · [c340595](https://github.com/rakshas-oss/smokepack/commit/c340595b6c1aeccd9bfc40c9024cf1553917a330) | Bounded local comparison of selected source files; optional OpenAI advisory guidance with separate consent before source upload. [User guide](https://github.com/rakshas-oss/smokepack/blob/main/docs/user-guide.md) and [reviewed patch export](https://github.com/rakshas-oss/smokepack/blob/main/docs/production-patches.md). AI output is provisional, not patch certification. |

The current operational guides already document the Alerts workflow in [YuKKi-OS v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0) and [Stovecoil v0.3.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.3.0); use their source-release instructions rather than treating a research citation as an installation package. The alert topology shows inventory relationships, not live network routes; its time records triage age, not intelligence feed age.

### 2 January 2027 source-pinned update

The three new DOI editions include addenda tied to the following inspected main-branch revisions. Published software tags are separate from these source snapshots.

| Project | Inspected source revision | Published source release or snapshot |
| --- | --- | --- |
| YuKKi-OS | [`f9dc260a8598`](https://github.com/rakshas-oss/YuKKi-OS/commit/f9dc260a8598fa07032574aeb590833bc9428847) | v6.35.0 |
| Overhauled | [`834e41ee8163`](https://github.com/rakshas-oss/Overhauled/commit/834e41ee81632595884ecd1d98285e1e6f8daf05) | v1.22.0 |
| Stovecoil | [`28159570e58c`](https://github.com/rakshas-oss/Stovecoil/commit/28159570e58cb97e296672c87668429b207c31b174de31d151b6cf1ee2eb30ec) | v0.3.0 |
| Smokepack | [`5b6e34e8e40f`](https://github.com/rakshas-oss/smokepack/commit/5b6e34e8e40f84d03c32af1b47502d83a755c248) | Development/blueprint snapshot |
| Kovert | [`a467f5360278`](https://github.com/rakshas-oss/Kovert/commit/a467f5360278b11402534d64e7d6d4e98d329c2f) | Development/blueprint snapshot |

- **Signed guest preflight:** [YuKKi-OS #346](https://github.com/rakshas-oss/YuKKi-OS/pull/346) is merged, but its opt-in preflight before authenticated Overhauled handoff does not authorize automatic dispatch or OS updates.
- **Numerical recovery and readiness:** [YuKKi-OS #348](https://github.com/rakshas-oss/YuKKi-OS/pull/348), [YuKKi-OS #349](https://github.com/rakshas-oss/YuKKi-OS/pull/349), [YuKKi-OS #350](https://github.com/rakshas-oss/YuKKi-OS/pull/350), [YuKKi-OS #351](https://github.com/rakshas-oss/YuKKi-OS/pull/351), [YuKKi-OS #352](https://github.com/rakshas-oss/YuKKi-OS/pull/352) and [Overhauled #181](https://github.com/rakshas-oss/Overhauled/pull/181) are merged development work, not part of the cited software release tags. Authenticated local checkpoints use HMAC-SHA-256 (plaintext; an older valid same-job checkpoint may still be replayed). Standby failover is restricted to confirmed pre-dispatch connection refusal and admitted workers; FP64 CPU/CUDA profiles are explicit and require final original-residual verification, without implicit NPU or CPU fallback. Environmental ranking uses chaos only for exact ties. Bounded local readiness uses two snapshots; it is not remote resource leasing, provisioning or speculative execution.
- **CVE review and remediation:** [smokepack #4](https://github.com/rakshas-oss/smokepack/pull/4), [smokepack #5](https://github.com/rakshas-oss/smokepack/pull/5), [smokepack #6](https://github.com/rakshas-oss/smokepack/pull/6), [smokepack #7](https://github.com/rakshas-oss/smokepack/pull/7) are merged. The earlier kernel-staging proposal is now an operator-run, separately approved signed Debian/Ubuntu package and parallel kernel-image workflow. No live patching, automatic reboot, rollback or fleet deployment is claimed. The CVE archive is deduplicated; exact-commit reviewed patches are exported privately. Optional provider-neutral model assistance supports user-selected local or hosted providers, with metadata-only default and separate consent for sending source; scheduled archiving does not invoke a model.
- **Alert topology and hardware provenance:** Stovecoil's bounded local unsigned snapshots and YuKKi-OS's administrative view remain read-only; Kovert remains an architectural blueprint, not a validated physical device.

Source changes, successful source CI runs, and source releases are different evidence tiers. The new editions report source evidence; physical accelerator qualification, independent replication, live deployment assurance and quantified performance gains remain open.

## Research verification priorities

- Compare fixed, round-robin, least-loaded and optional chaos scheduling using the same eligible workloads; record tail latency, throughput, replay and default crawler performance.
- Compare CPU reference residuals and eigenvalues against distributed and accelerator-backed execution using identical matrices; report actual hardware, fallbacks and worker failure behavior.
- Confirm that failed, stale, truncated and tampered observation snapshots are distinguishable from clear reports. Exercise UI rendering and authorized delivery on real test hosts before drawing usability or deployment conclusions.
- Keep review-first patch preparation, signed guest activation and operator-approved kernel staging separate. Verify candidate applicability, signature and authority rejection, failure recovery and reproducibility independently.
- Validate hardware model provenance and physical measurement procedures before claiming operational photonic, nanoscale or atomtronic devices.

This GitHub companion revision reconciles the three new Zenodo editions dated 2 January 2027. It is not itself a new benchmark, live assessment, deployment or security attestation. Historical DOI editions and manuscript files remain independently citable.

## Papers cited in the abstract

The DOIs below identify the editions used in this companion report. For the full version history, see the [publication register](RESEARCH_PUBLICATION.md).

| Paper | Edition | Exact DOI | All-versions DOI |
| --- | --- | --- | --- |
| Deterministic chaos-assisted scheduling, distributed observation to computation, and governed autonomous infrastructure | 1.3 | [10.5281/zenodo.25901301](https://doi.org/10.5281/zenodo.25901301) | [10.5281/zenodo.25182194](https://doi.org/10.5281/zenodo.25182194) |
| Architectural Review and Reproducibility Assessment of the Rakshas-OSS Research Program | 1.2 | [10.5281/zenodo.25901346](https://doi.org/10.5281/zenodo.25901346) | [10.5281/zenodo.25461149](https://doi.org/10.5281/zenodo.25461149) |
| The Conductor and the Fault Lines: A Security Assessment of Networked Computing, Quality of Service, and Industrial Control Boundaries | 1.1 | [10.5281/zenodo.25901357](https://doi.org/10.5281/zenodo.25901357) | [10.5281/zenodo.25621516](https://doi.org/10.5281/zenodo.25621516) |
