# Open-science research publication

- **Research program, all-versions DOI:** [10.5281/zenodo.25182194](https://doi.org/10.5281/zenodo.25182194)
- **Latest version DOI:** [10.5281/zenodo.25901301](https://doi.org/10.5281/zenodo.25901301)
- **Author:** Aditya Muralidhar
- **Published version:** 1.3, 2 January 2027 (UTC)

Read the [research abstract and architectural blueprints](RESEARCH_ABSTRACT.md) for the current GitHub companion revision, including merged implementation evidence, separately identified research directions and research qualification boundaries. The companion is a living repository document and does not change the Zenodo records below.

## Publications and version history

| Publication | Exact published version | Earlier / all-versions DOI |
| --- | --- | --- |
| Deterministic chaos-assisted scheduling, distributed observation to computation, and governed autonomous infrastructure | v1.3 · [10.5281/zenodo.25901301](https://doi.org/10.5281/zenodo.25901301) | v1.2 [10.5281/zenodo.25617431](https://doi.org/10.5281/zenodo.25617431); original record [10.5281/zenodo.25182195](https://doi.org/10.5281/zenodo.25182195); all versions [10.5281/zenodo.25182194](https://doi.org/10.5281/zenodo.25182194) |
| Architectural Review and Reproducibility Assessment of the Rakshas-OSS Research Program | v1.2 · [10.5281/zenodo.25901346](https://doi.org/10.5281/zenodo.25901346) | v1.1 [10.5281/zenodo.25617446](https://doi.org/10.5281/zenodo.25617446); v1.0 [10.5281/zenodo.25461150](https://doi.org/10.5281/zenodo.25461150); all versions [10.5281/zenodo.25461149](https://doi.org/10.5281/zenodo.25461149) |
| The Conductor and the Fault Lines: A Security Assessment of Networked Computing, Quality of Service, and Industrial Control Boundaries | v1.1 · [10.5281/zenodo.25901357](https://doi.org/10.5281/zenodo.25901357) | v1.0 [10.5281/zenodo.25621517](https://doi.org/10.5281/zenodo.25621517); all versions [10.5281/zenodo.25621516](https://doi.org/10.5281/zenodo.25621516) |

All three current editions were published 2 January 2027 under CC BY 4.0. Their previous editions (25 December 2026) and earlier historical records remain independently citable. The new editions include source-pinned addenda; they do not replace historical evidence. These are scholarly research records, not software release identifiers.

## Relationship to this repository

YuKKi-OS contributes the peer/control plane, workload semantics, bounded crawler and stream processing, deterministic chaos-scheduler contract, and coordination foundations for heterogeneous sparse workloads. The publication treats the scheduler and observation-to-computation work as research foundations; it explicitly does not claim a complete multi-node Lanczos runtime or universal accelerator performance.

## January 2027 source update

The 2 January 2027 addenda pin [development source](https://github.com/rakshas-oss/YuKKi-OS/commit/f9dc260a8598fa07032574aeb590833bc9428847) and distinguish it from published [v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0). Merged changes include authenticated local Lanczos checkpoints, explicitly admitted standby recovery, CPU/CUDA FP64 profiles, environmental ranking with chaos restricted to exact ties, and bounded predictive local resource readiness. These do not establish physical accelerator qualification, remote provisioning, unrestricted failover or new benchmark results.

The addenda record source and CI evidence, not independent replication, a new empirical benchmark or deployment certification.

## Research program

The publication develops three related but separable research areas:

1. Deterministic chaos-assisted scheduling in heterogeneous distributed systems.
2. Distributed observation-to-computation and sparse numerical analysis.
3. Governed autonomous infrastructure and security intelligence.

It connects these areas through bounded execution, explicit authority, truthful telemetry, failure containment, and reproducible experimentation.

## Evidence and limitations

The DOI identifies a research synthesis and experimental framework, not a claim that every proposed integration is complete or independently validated. Implementation descriptions must be read alongside the repository's release documentation and tests. Performance claims require workload-specific benchmarks; hardware capability declarations are not physical qualification; proposed distributed paths are not proof of a complete distributed runtime; and security intelligence does not grant authorization to assess a target.

The manuscript distinguishes implemented foundations, proposed integrations, and evidence-gated questions. Follow-up publications should report pinned source revisions, dataset digests, complete experiment methods, hardware/software environments, negative results, and reproducibility artifacts.

## Citation

- Muralidhar, A. (2027). *Deterministic chaos-assisted scheduling, distributed observation to computation, and governed autonomous infrastructure.* Version 1.3. Zenodo. [10.5281/zenodo.25901301](https://doi.org/10.5281/zenodo.25901301).
- Muralidhar, A. (2027). *Architectural Review and Reproducibility Assessment of the Rakshas-OSS Research Program*. Version 1.2. Zenodo. [10.5281/zenodo.25901346](https://doi.org/10.5281/zenodo.25901346).
- Muralidhar, A. (2027). *The Conductor and the Fault Lines: A Security Assessment of Networked Computing, Quality of Service, and Industrial Control Boundaries*. Version 1.1. Zenodo. [10.5281/zenodo.25901357](https://doi.org/10.5281/zenodo.25901357).

Cite the exact version DOI for reproducibility; use the all-versions DOI when referring to the evolving work. The security paper is an author-prepared, read-only threat model and defensive research agenda, not a certified audit, live industrial assessment, or vulnerability disclosure.

The repository-root [CITATION.cff](../CITATION.cff) identifies the software separately and supplies the research program as the preferred scholarly citation.
