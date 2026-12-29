# Rakshas-OSS: Research Abstract and Architectural Blueprints

**Author:** Aditya Muralidhar · Independent systems research  
**GitHub companion revision:** 1.1 · 29 December 2026 (original report: 28 December 2026)  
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

Status reconciled with GitHub pull request metadata on **29 December 2026**, including earlier merged foundations and changes after the original report. Each merged PR below links to its source revision, so future changes to the default branch do not change the evidence referenced here.

| Project and change | Merged source evidence | What readers can conclude |
| --- | --- | --- |
| YuKKi-OS: boot-time Hypercompiler | [#336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) · [65b3309](https://github.com/rakshas-oss/YuKKi-OS/commit/65b3309268dfeb24b710052717ba79420c8083e6) | Opt-in bounded startup recipes, a persistent validated cache and an explicit offline update bridge; not a mesh-wide automatic update daemon. |
| YuKKi-OS: signed host-WASM updates | [#338](https://github.com/rakshas-oss/YuKKi-OS/pull/338) · [a0483f6](https://github.com/rakshas-oss/YuKKi-OS/commit/a0483f61f71d86e5b5da58c771e4b99cce834769) | A signed, target-bound guest replacement is compiled and smoke-tested before activation; restoration requires a fresh approved manifest. |
| YuKKi-OS: reviewed patch production | [#339](https://github.com/rakshas-oss/YuKKi-OS/pull/339) · [7553843](https://github.com/rakshas-oss/YuKKi-OS/commit/7553843583d2fa44521d00fc07e5ea39a972b208) | Rule-based or explicitly reviewed Rust source and dependency candidates undergo bounded validation; optional draft PR publication is separate from merge, signing and deployment. See the [maintenance guide](PATCH_PRODUCTION.md). |
| Stovecoil / YuKKi-OS: administrator alerts | [Stovecoil #85](https://github.com/rakshas-oss/Stovecoil/pull/85) · [1834371](https://github.com/rakshas-oss/Stovecoil/commit/18343710b3f0b6dcb467861e7f3aad8582d7a80d1ed6943f7349fb25ed565898); [YuKKi-OS #345](https://github.com/rakshas-oss/YuKKi-OS/pull/345) · [67b4cdb](https://github.com/rakshas-oss/YuKKi-OS/commit/67b4cdbb09254d208c0c9bb13834f1e22ec27e0e) | A local unsigned, administrator-controlled snapshot presents up to 100 prioritized affected pairs. The native browser has a searchable, filterable, sortable read-only topology and shows failed, missing or expired reports as unavailable. See [browser setup](BROWSER_RUNTIME.md#stovecoil-alert-topology) and [inventory guide](https://github.com/rakshas-oss/Stovecoil/blob/main/docs/ASSET_INVENTORY.md#yukki-browser-topology). |
| Overhauled: Rust migration preview | [#176](https://github.com/rakshas-oss/overhauled/pull/176) · [5f31c62](https://github.com/rakshas-oss/overhauled/commit/5f31c62841709a03d337fbe8dd9556a8decb8391) | Bounded CPU numerical and portable broker/media components are available in an experimental native integration. Neither production-scale performance nor a full Rust cutover is established. |
| Smokepack: evidence archive and native conformance | [#1](https://github.com/rakshas-oss/smokepack/pull/1) · [c8608dd](https://github.com/rakshas-oss/smokepack/commit/c8608dd91a54a42651fd073c091fe59fbd21c572); [#2](https://github.com/rakshas-oss/smokepack/pull/2) · [4e002b1](https://github.com/rakshas-oss/smokepack/commit/4e002b1f0679c89b71f9959eabcfeb0cdf954d68) | Retains validated complete Known Exploited Vulnerabilities (KEV) catalog snapshots and provenance; adds native conformance checks for scoped synthetic evidence and vendor-guided remediation planning. Feed failures are not empty results. |
| Smokepack: source and optional OpenAI review | [#3](https://github.com/rakshas-oss/smokepack/pull/3) · [c340595](https://github.com/rakshas-oss/smokepack/commit/c340595b6c1aeccd9bfc40c9024cf1553917a330) | Bounded local comparison of selected source files; optional OpenAI advisory guidance with separate consent before source upload. [User guide](https://github.com/rakshas-oss/smokepack/blob/main/docs/user-guide.md) and [reviewed patch export](https://github.com/rakshas-oss/smokepack/blob/main/docs/production-patches.md). AI output is provisional, not patch certification. |

The current operational guides already document the Alerts workflow in [YuKKi-OS v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0) and [Stovecoil v0.3.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.3.0); use their source-release instructions rather than treating a research citation as an installation package. The alert topology shows inventory relationships, not live network routes; its time records triage age, not intelligence feed age.

### Proposed work: open PRs at this review

- [YuKKi-OS #346](https://github.com/rakshas-oss/YuKKi-OS/pull/346) proposes opt-in preflight of a signed SHF guest before authenticated Overhauled handoff. It is not an automatic dispatch or operating-system update.
- [Smokepack #4](https://github.com/rakshas-oss/smokepack/pull/4) proposes a reviewed remediation plan and separate local signed-package staging installer for Debian kernel updates, with preflight and subsequent boot verification. This is a proposal, not a merged fleet rollout or a general kernel-patching capability.

These open branches are listed as research directions, not support for deployed behavior. Recheck merge, CI, release and real-world qualification independently before citing them as implemented.

## Research verification priorities

- Compare fixed, round-robin, least-loaded and optional chaos scheduling using the same eligible workloads; record tail latency, throughput, replay and default crawler performance.
- Compare CPU reference residuals and eigenvalues against distributed and accelerator-backed execution using identical matrices; report actual hardware, fallbacks and worker failure behavior.
- Confirm that failed, stale, truncated and tampered observation snapshots are distinguishable from clear reports. Exercise UI rendering and authorized delivery on real test hosts before drawing usability or deployment conclusions.
- Keep review-first patch preparation, signed guest activation and any future kernel staging separate. Verify candidate applicability, signature and authority rejection, failure recovery and reproducibility independently.
- Validate hardware model provenance and physical measurement procedures before claiming operational photonic, nanoscale or atomtronic devices.

This revision is a documentation reconciliation, not a new benchmark, live assessment, deployment, security attestation or Zenodo edition. The existing scholarly DOI records and historical manuscripts remain unchanged.

## Papers cited in the abstract

The DOIs below identify the editions used in this companion report. For the full version history, see the [publication register](RESEARCH_PUBLICATION.md).

| Paper | Edition | DOI |
| --- | --- | --- |
| Deterministic chaos-assisted scheduling, distributed observation to computation, and governed autonomous infrastructure | 1.2 | [10.5281/zenodo.25617431](https://doi.org/10.5281/zenodo.25617431) |
| Architectural Review and Reproducibility Assessment of the Rakshas-OSS Research Program | 1.1 | [10.5281/zenodo.25617446](https://doi.org/10.5281/zenodo.25617446) |
| The Conductor and the Fault Lines: A Security Assessment of Networked Computing, Quality of Service, and Industrial Control Boundaries | 1.0 | [10.5281/zenodo.25621517](https://doi.org/10.5281/zenodo.25621517) |
