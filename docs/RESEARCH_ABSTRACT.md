# Rakshas-OSS: Research Abstract and Architectural Blueprints

**Author:** Aditya Muralidhar · Independent systems research  
**Version:** 1.0 · 28 December 2026  
**Publication type:** Author-prepared companion research report; not peer reviewed or independently replicated.

## Abstract

The Rakshas-OSS research program investigates how computers can coordinate, carry out and verify work across different machines and processor types while preserving clear limits on authority and resources. Its approach separates decision-making, computation, observation, remediation and verification rather than merging them into a single autonomous system.

[YuKKi-OS](https://github.com/rakshas-oss/YuKKi-OS) coordinates distributed work, using bounded context metadata and repeatable chaos-assisted choices between equally eligible workers. [Overhauled](https://github.com/rakshas-oss/overhauled) provides the execution layer, including resource admission, memory-locality verification, sparse numerical solvers and optional central processing unit (CPU), graphics processing unit (GPU) and neural processing unit (NPU) backends. [Stovecoil](https://github.com/rakshas-oss/Stovecoil) records and governs security observations. [Smokepack](https://github.com/rakshas-oss/smokepack) extends the program through reproducible defensive tests and reviewed remediation artifacts. [Kovert](https://github.com/rakshas-oss/Kovert) documents hardware topology, physical models and provenance across electronic, photonic, nanoscale and atomtronic research.

This companion report maps the three published research records to source-pinned implementations and six architectural blueprints. It proposes experiments testing scheduling efficiency, numerical correctness, distributed scaling, failure containment and reproducibility. The inspected code establishes a technical foundation; independent replication and physical hardware qualification remain open. No general performance advantage, automatic vulnerability repair or laboratory-validated hardware device is claimed.

## Papers cited in the abstract

The DOIs below identify the editions used in this companion report. For the full version history, see the [publication register](RESEARCH_PUBLICATION.md).

| Paper | Edition | DOI |
| --- | --- | --- |
| Deterministic chaos-assisted scheduling, distributed observation to computation, and governed autonomous infrastructure | 1.2 | [10.5281/zenodo.25617431](https://doi.org/10.5281/zenodo.25617431) |
| Architectural Review and Reproducibility Assessment of the Rakshas-OSS Research Program | 1.1 | [10.5281/zenodo.25617446](https://doi.org/10.5281/zenodo.25617446) |
| The Conductor and the Fault Lines: A Security Assessment of Networked Computing, Quality of Service, and Industrial Control Boundaries | 1.0 | [10.5281/zenodo.25621517](https://doi.org/10.5281/zenodo.25621517) |
