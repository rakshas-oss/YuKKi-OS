# YuKKi-OS plain-language glossary

New to the platform? YuKKi-OS coordinates jobs and information between computers; it can ask Overhauled to run supported computations. The crawler, scheduler and broker each have separate responsibilities.

Use this page as a reading companion to the technical documentation. Abbreviations are expanded where their names are established. Project-specific wire labels and product names are described by purpose rather than given invented expansions. Terms describe concepts, not a promise that every feature is available or qualified on your machine. Build flags, API names, filenames and protocol identifiers must keep their exact spelling.

## Computers, programs and network basics

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **OS** | Operating system | The software, such as Linux, Windows or macOS, that manages programs and hardware. |
| **CPU** | Central processing unit | The main general-purpose processor that runs ordinary program instructions. |
| **GPU** | Graphics processing unit | A processor designed for many calculations at once; it can handle graphics and some computing tasks. |
| **NPU** | Neural processing unit | A specialized processor for supported machine-learning calculations; not a general substitute for a CPU. |
| **NUMA** | Non-uniform memory access | Some memory is physically closer to particular processor cores, so access costs differ. Choosing nearby memory can help, but a preference is not proof of placement. |
| **RAM** | Random-access memory | The temporary working memory used by applications. |
| **VRAM** | Video random-access memory | Memory used by a graphics processor. It is not automatically shared with the main processor. |
| **RSS (memory)** | Resident set size | How much of a process's memory is presently in physical RAM; this is not the same as allocated address space. |
| **API** | Application programming interface | The agreed functions or messages one program uses to request something from another. |
| **ABI** | Application binary interface | The detailed rules for how compiled programs or libraries exchange data and make calls. |
| **FFI** | Foreign function interface | A way for code written in different languages, such as Rust and C++, to call one another. |
| **IPC** | Inter-process communication | Messages or data passed between programs running in separate processes. |
| **SDK** | Software development kit | Tools and libraries developers use to build something for another platform or service. |
| **UPM** | Unity Package Manager | Unity's system for installing and organizing software packages. |
| **UI** | User interface | The controls and displays a person interacts with. |
| **CLI** | Command-line interface | The text commands a person runs in a terminal. |
| **WASM / Wasm** | WebAssembly | A portable program format. It can run in a constrained environment, but the format alone is not a complete security sandbox. |
| **WASI** | WebAssembly System Interface | A standard interface through which a WebAssembly program can request selected operating-system services, if the host permits them. |
| **JIT** | Just-in-time compilation | Turning program instructions into machine code while a program runs. |
| **VM** | Virtual machine | A software-created computing environment; isolation depends on how it is configured. |
| **CI** | Continuous integration | Automatic checks that build and test changes. A green check is not proof of production or hardware qualification. |
| **PR** | Pull request | A proposed change to the repository that can be reviewed before merging. |
| **ID** | Identifier | A label used to distinguish one object or record from another; not proof of identity by itself. |
| **UUID** | Universally unique identifier | A widely used format for creating distinct identifiers. |
| **JSON** | JavaScript Object Notation | A text format for structured information such as named fields and lists. |
| **JSONL / NDJSON** | JSON Lines / newline-delimited JSON | One structured JSON record per line, making streams or logs easier to process incrementally. |
| **CSV** | Comma-separated values | A text table often opened in spreadsheet programs. |
| **XML** | Extensible Markup Language | A text format that encloses structured information in labeled tags. |
| **HTML** | HyperText Markup Language | The document structure used to build web pages. |
| **XHTML** | Extensible HyperText Markup Language | A stricter XML-based form of HTML. |
| **CSS** | Cascading Style Sheets | The rules used to style the appearance of a web page. |
| **RSS (feed)** | RSS web-feed format (commonly Really Simple Syndication) | A structured list of updates from a website. It is unrelated to resident memory. |
| **HTTP** | Hypertext Transfer Protocol | The request-and-response protocol used to transfer web content. |
| **HTTPS** | HTTP over TLS | Web traffic protected by an encrypted, authenticated transport. Application authorization is still separate. |
| **URL** | Uniform resource locator | An address that tells a program where to find a resource, such as a web page. |
| **URI** | Uniform resource identifier | A broader form of resource identifier; a URL is one kind of URI. |
| **IP** | Internet Protocol | The addressing and delivery system for packets across networks. |
| **TCP** | Transmission Control Protocol | A reliable, ordered stream of bytes between two endpoints. It does not encrypt messages by itself. |
| **UDP** | User Datagram Protocol | A lightweight packet transport that does not itself guarantee delivery, order or retry. |
| **DNS** | Domain Name System | The service that translates names such as example.org into network addresses. |
| **TLS** | Transport Layer Security | Encryption and authentication for data in transit. |
| **mTLS** | Mutual Transport Layer Security | Both endpoints authenticate each other, usually with certificates. This does not by itself grant permission to perform every action. |
| **CA** | Certificate authority | An organization or service that issues or validates certificates used to establish trust. |
| **PSK** | Pre-shared key | A secret shared before communication begins. Keep it protected; membership and authorization are distinct. |
| **SHA-256 / SHA-512** | Secure Hash Algorithm, 256-bit / 512-bit | A digital fingerprint of data that can help detect changes when checked against a trusted expected value. A hash alone is not a signature. |
| **SHA256SUMS** | SHA-256 checksum list (filename) | A list of expected fingerprints for downloaded release files. |
| **CORS** | Cross-Origin Resource Sharing | Browser rules that control whether pages from one website can read responses from another; not a substitute for server authentication. |
| **QoS** | Quality of service | How well a service meets needs for timely, reliable and fair delivery, rather than speed alone. |
| **DOI** | Digital Object Identifier | A durable citation link to a publication or research object. A paper DOI is not a software-release tag. |
| **CC BY 4.0** | Creative Commons Attribution 4.0 International | A license that allows reuse with credit to the creator, subject to its terms. |
| **OSS** | Open-source software | Software whose source is available under a license granting specified rights. |
| **UTC** | Coordinated Universal Time | A global time reference used for release timestamps. |
| **p50 / p95 / p99** | 50th / 95th / 99th percentile | The time at or below which 50%, 95% or 99% of measured requests finished. The higher percentiles help reveal slow outliers. |
| **ops/s** | Operations per second | How many measured operations finish per second in a stated workload; different workloads cannot be compared blindly. |
| **MB / MiB; GB / GiB** | Megabytes / mebibytes; gigabytes / gibibytes | Decimal units use powers of 1,000; binary units use powers of 1,024. Keep the units used by the measurement. |
| **TRL** | Technology readiness level | A staged maturity assessment. A claimed level requires evidence, not just implemented code. |
| **OCI** | Open Container Initiative | Standards for packaging and running containers or container images. |
| **GHCR** | GitHub Container Registry | A service for distributing container images. Publishing a GitHub source release does not prove an image was uploaded. |
| **ASan** | AddressSanitizer | A tool that checks running programs for certain memory errors. |
| **UBSan** | UndefinedBehaviorSanitizer | A tool that detects certain operations whose behavior is not defined by the programming language. |
| **MSVC** | Microsoft Visual C++ | Microsoft's C and C++ compiler and associated development tools. |
| **ARM64 / AArch64** | 64-bit Arm architecture | A family of processor instruction sets used by supported devices, distinct from x86-64. |
| **x86-64** | 64-bit x86 architecture | The 64-bit processor architecture used by many Intel and AMD computers. |

## Scheduling, protocols and data

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **ADI / ADI1** | Project-specific name and wire identifier | ADI names existing discovery/placement and optional tuning interfaces, depending on the repository; ADI1 identifies the separate ADI binary message format. The source does not establish a full spelling of ADI, so its name is kept unchanged. |
| **BRK1 / BRK2** | Broker wire-format identifiers, versions 1 and 2 | The two binary message formats used for requests and replies with Overhauled. Version 2 uses labeled fields; neither format itself authenticates a connection. |
| **CMAF** | Common Media Application Format | A common media segment/container format used by streaming systems. |
| **DAG** | Directed acyclic graph | A network of dependencies with arrows pointing in one direction and no cycles. |
| **DASH** | Dynamic Adaptive Streaming over HTTP | A standard for delivering segmented media at adaptable quality levels. |
| **DHT** | Distributed hash table | A way for peers to distribute a lookup table without one central directory. Do not assume the broker discovery service implements one. |
| **ECEF** | Earth-centered, Earth-fixed | A coordinate system whose origin is at Earth's center and whose axes rotate with Earth. |
| **ENU** | East, north, up | A local coordinate system using three directions relative to a reference location. |
| **EWMA** | Exponentially weighted moving average | A smoothed average that gives more weight to recent measurements. |
| **FIFO** | First in, first out | Queue ordering where the earliest admitted item is handled first, within the applicable scheduling policy. |
| **GTK** | GIMP Toolkit, now named GTK | A software toolkit for building graphical application windows and controls. |
| **HKDF** | HMAC-based key derivation function | A method of deriving encryption keys from existing key material. |
| **HLS** | HTTP Live Streaming | A media delivery approach using segmented files served over HTTP. |
| **HMAC** | Hash-based message authentication code | A keyed integrity check used to verify data from someone with the shared secret. |
| **MED1** | Project-specific media-frame identifier | Identifies the broker media task format. It is distinct from media encoding and transportation. |
| **MMO** | Massively multiplayer online | A large shared online environment; an example use case, not proof that a complete game service is deployed. |
| **MPMC** | Multiple-producer, multiple-consumer | A queue model where several callers can add work and several workers can take it. |
| **NXR1** | Project-specific spatial-frame identifier | Identifies the agreed spatial/geospatial data message. It is a wire label, not proof of a location or sender. |
| **RGBA** | Red, green, blue, alpha | Four components of a color value; alpha describes transparency. |
| **RK4** | Fourth-order Runge–Kutta method | A numerical technique used to approximate changes over time. |
| **RTCP** | Real-time Transport Control Protocol | Companion control and reporting messages for RTP streams; reports are not themselves guaranteed congestion control. |
| **RTP** | Real-time Transport Protocol | A packet format for carrying time-sensitive audio, video or other stream data. |
| **RTSP** | Real Time Streaming Protocol | A protocol for controlling streaming sessions. It is different from carrying media packets. |
| **SPMC** | Single-producer, multiple-consumer | A work-distribution model with one sender and multiple receivers. |
| **SPSC** | Single-producer, single-consumer | A queue with one caller writing and one worker reading. |
| **SRTP** | Secure Real-time Transport Protocol | A protected RTP variant. Mentioning it in a capability comparison does not mean it is implemented. |
| **TLV** | Type, length, value | A message layout that labels each field, states its size and then supplies the data. |
| **VCF** | Variable Context Fabric | YuKKi-OS's opt-in way to track context, dependencies, decisions and execution status for registered variables. Context is not permission. |
| **WebGL / WebGPU** | Web graphics and compute API names | Browser interfaces for drawing or computing on supported hardware; actual availability depends on the browser and device. |
| **WGS84** | World Geodetic System 1984 | A commonly used global reference for positions on Earth. |
| **WSM1** | Project-specific WebAssembly task and lifecycle identifier | Identifies messages carrying compatible WebAssembly tasks and lifecycle requests; it does not make code trusted. |
| **X11 / XWayland** | X Window System version 11 / compatibility server | X11 is a display protocol; XWayland helps X11 applications run under Wayland. |
| **YCE1** | Project-specific crawler execution interface identifier | Identifies the optional page-processing interface used on worker-local data. It is separate from the extractor and does not grant network access. |
| **YCR1** | Project-specific crawler extractor interface identifier | Identifies the WebAssembly interface that extracts bounded web-page information, such as titles and links. |
| **YKMC** | Project-specific YuKKi media-chunk identifier | Identifies a complete encoded media chunk used in YuKKi streaming. |
| **YKRF / YKRF/1** | Project-specific media-fragment envelope | A format for splitting a complete YKMC frame into smaller transport pieces and reconstructing it within limits. |
| **YKSW** | Project-specific supervised worker protocol identifier | Identifies the bounded input/output messages exchanged with a separate WebAssembly worker process. |

## Mathematics and accelerators

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **CSR** | Compressed sparse row | A memory-saving way to store a matrix that contains many zeros by recording its nonzero entries. |
| **CUDA** | NVIDIA CUDA parallel-computing platform | Tools for running supported calculations on compatible NVIDIA graphics processors; not a general guarantee of GPU support. |
| **D3D11** | Direct3D 11 | A Microsoft graphics programming interface, not an assertion that the current adapter imports its resources. |
| **DPC++** | Data Parallel C++ | A C++ programming/compiler approach that implements SYCL and related parallel-computing features. |
| **DRM** | Direct Rendering Manager (Linux) | A Linux kernel subsystem providing controlled access to some graphics or accelerator devices. Not digital rights management in this context. |
| **Eigenpair / residual** | Eigenvalue and its associated eigenvector / error measure | An eigenpair describes a direction a matrix scales without turning. A residual helps check how closely a computed result satisfies the equation. |
| **FLOP / FLOPS** | Floating-point operation / floating-point operations per second | A numeric calculation or its measured computing rate. |
| **FP16 / FP32 / FP64** | 16-, 32- and 64-bit floating point | Ways of representing fractional numbers at different precisions; narrower formats may trade accuracy for speed or space. |
| **H.264 / H.265 (HEVC) / AV1** | Video coding standards; HEVC is High Efficiency Video Coding | Ways to compress video. A device or adapter supports only the formats explicitly described for it. |
| **HTP** | Hexagon Tensor Processor | Qualcomm's specialized processor for supported machine-learning work. |
| **Lanczos** | Numerical algorithm named for Cornelius Lanczos | A technique used to approximate important eigenvalues and eigenvectors of a suitable matrix. It is not an abbreviation. |
| **LLC / L2** | Last-level cache / level-two cache | Small, fast memory near a processor core or shared between cores. |
| **NV12 / P010** | Video pixel-layout identifiers | Formats describing how image brightness and color data are stored in memory. P010 represents higher-precision samples. |
| **NVENC** | NVIDIA hardware video encoder | A dedicated block on compatible NVIDIA hardware for compressing supported video; it is distinct from general GPU computation. |
| **NVLink** | NVIDIA high-speed interconnect (product name) | A hardware connection that helps compatible processors exchange data quickly. |
| **ONNX** | Open Neural Network Exchange | A portable representation of a machine-learning model; a runtime must support the model and selected backend. |
| **POSIX** | Portable Operating System Interface | A family of standards for operating-system interfaces. |
| **QDQ** | Quantize–dequantize | Model operations representing conversion between numerical precision formats, used by some quantized models. |
| **QNN** | Qualcomm Neural Network SDK / Qualcomm AI Engine Direct | Qualcomm's interface for running supported model calculations on compatible processors; it needs the correct runtime and models. |
| **RAII** | Resource acquisition is initialization | A C++ ownership pattern that releases resources when the object owning them goes out of scope. |
| **RR** | Round robin | A fair-turn ordering method that rotates through candidates. |
| **SIMD** | Single instruction, multiple data | A processor feature that performs one operation on several values together. |
| **SpMV** | Sparse matrix-vector multiplication | Multiplying a matrix containing many zeros by a list of numbers without representing every zero. |
| **SYCL** | Khronos single-source C++ programming standard (name) | A common way to write C++ work for different supported processors. A compatible compiler, driver and device are still required. |
| **TensorRT** | NVIDIA inference runtime (product name) | Software for running supported trained machine-learning models on compatible NVIDIA hardware. |
| **UAPI** | User-space application programming interface | The kernel interface through which normal programs communicate with supported device drivers. |
| **USM** | Unified shared memory | A pointer-based memory model used by SYCL. Actual host, device and shared memory capabilities depend on the device. |
| **VA-API** | Video Acceleration API | A video acceleration interface used on supported Linux systems. |
| **Vela / Ethos-U85** | Arm tool and accelerator product names | Vela prepares compatible workloads for the Ethos-U family. A prepared artifact does not prove physical execution. |
| **WCET** | Worst-case execution time | The longest execution time under defined assumptions. A percentile benchmark does not establish a hard worst-case guarantee. |
| **YCSR1** | Project-specific sparse matrix artifact identifier | A versioned representation of a CSR matrix for the YuKKi/Overhauled benchmark pipeline. |
| **YQNNCSR1** | Project-specific QNN sparse artifact identifier | A manifest binding a compatible QNN model to a particular sparse matrix and calibration metadata. |
| **YU85BND1 / Y85CSR1** | Project-specific Ethos-U artifact identifiers | Named bundle and sparse-matrix formats used by the optional Arm Ethos-U path; keep their exact identifiers. |

## Security and research context

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **OT / ICS** | Operational technology / industrial control systems | Systems that monitor or control physical processes. A research tool is not a qualified controller, and evidence is not authority to act. |

## Technical ideas in everyday language

| Term | Full name or meaning | In plain language |
| --- | --- | --- |
| **Broker** | Job intermediary | A service that accepts work requests and chooses how to manage or execute supported jobs. |
| **Control plane / data plane** | Coordination layer / work and data layer | One part chooses and controls permitted work; another carries or processes data. Keeping them separate helps preserve authority. |
| **Backend / adapter** | Execution implementation / connector | A backend performs work using a particular implementation. An adapter translates the request to a compatible interface. |
| **Bounded / backpressure** | Limited resources / slowing or rejecting admission | Queues, memory, time or work have explicit ceilings. When capacity is reached, the system limits new work instead of growing without control. |
| **Opt-in / fail closed** | Explicitly enabled / reject when safety checks cannot be met | An optional feature is not enabled automatically. If required policy or verification is absent, the safe default is to refuse the relevant action. |
| **Sandbox** | Restricted execution environment | An environment that limits which files, processes or network resources a program can access. Boundaries vary by host and setup. |
| **Admission / scheduler** | Permission to accept work / choice of when and where to run it | Admission checks capacity and policy before work enters; scheduling then selects an eligible path. |
| **Fallback** | Alternative execution path | A different allowed implementation used when a requested path is unavailable. Record the actual result, not only the requested device. |
| **Telemetry / attestation** | Reported measurements / independently verifiable claims | Telemetry describes what was observed or reported. Attestation needs separate trust and verification; one is not proof of the other. |
| **Zero-copy** | Avoiding an unnecessary data copy | Compatible code can reference the same buffer without duplicating it. This requires compatible memory and ownership rules, not automatic sharing across devices. |
| **Provenance** | Evidence history | The record of the source, time, version and transformations of data or a claim. |
| **Latency / throughput** | Time for a result / amount completed over time | A task can take longer even when the system completes more tasks overall. Both should be measured. |
| **Lease / fencing** | Temporary permission to hold work / rejection of outdated holders | A lease expires; fencing helps distinguish the current holder from an older one. A lease alone is not exactly-once execution. |
| **DoS / DDoS** | Denial of service / distributed denial of service | Attempts to prevent a service from being usable; distributed denial involves multiple sources. Local limits do not replace upstream network protection. |
| **RFC** | Request for Comments | A numbered technical publication often used to define or document Internet standards. |
| **GPL** | GNU General Public License | A family of free-software licenses; follow the exact version and terms named by the repository. |

## Reading the documentation

Start with [Architecture](ARCHITECTURE.md), [crawler roles](CRAWLER_SYSTEMS_BOUNDARIES.md) and [Overhauled interoperability](OVERHAULED_INTEROP.md). A preferred processor or memory location is not proof that the request was honored. Chaos scheduling is not a security mechanism; it cannot override hard constraints.

When adding terminology, spell out its established meaning on first use in explanatory prose, briefly explain why it matters, and link here for detail. Keep command lines, code, protocol fields, and identifiers unchanged.
