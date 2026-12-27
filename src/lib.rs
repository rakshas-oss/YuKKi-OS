//! YuKKi-OS v6.17.0 — Library Interface
//! Exports core modules for testing and external use

pub mod adi_auto_tune;
pub mod arcgis;
pub mod benchmark_dataset;
pub mod broker_client;
pub mod broker_discovery;
pub mod chaos_descriptor;
#[cfg(not(target_arch = "wasm32"))]
pub mod chaos_heuristic_adapter;
#[cfg(not(target_arch = "wasm32"))]
pub mod chaos_pruning;
#[cfg(not(target_arch = "wasm32"))]
pub mod chaos_runtime_telemetry;
#[cfg(not(target_arch = "wasm32"))]
pub mod chaos_scheduler;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler_bootstrap;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler_data_exec;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler_fabric;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler_fabric_client;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler_numa;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler_sparse;
#[cfg(not(target_arch = "wasm32"))]
pub mod crawler_wasm;
pub mod distributed_eigensolver;
#[cfg(not(target_arch = "wasm32"))]
pub mod numerical_spmv;
#[cfg(not(target_arch = "wasm32"))]
pub mod offline_bridge;
#[cfg(not(target_arch = "wasm32"))]
pub use crawler_fabric::{
    CrawlFabricConfig, CrawlFabricError, CrawlFabricSnapshot, CrawlFrontierApi, CrawlLease,
    CrawlerFabric,
};
#[cfg(not(target_arch = "wasm32"))]
pub use crawler_fabric_client::{OverhauledCrawlFrontierClient, OverhauledCrawlFrontierConfig};
pub mod symmetric_eigen;
#[rustfmt::skip]
pub mod brk2;
pub mod exec_policy;
#[rustfmt::skip]
pub mod gpu_adapter;
#[cfg(not(target_arch = "wasm32"))]
pub mod hypercompile_boot;
pub mod ingress;
#[cfg(feature = "interop_encryption")]
#[rustfmt::skip]
pub mod interop_encryption;
pub mod media_codec;
#[rustfmt::skip]
pub mod mesh;
pub mod mpmc;
pub mod numa;
pub mod nxr1;
pub mod origin_client;
pub mod page_memory;
#[cfg(not(target_arch = "wasm32"))]
pub mod security_hypercompile;
pub mod spatiotemporal_resolver;
pub mod temporal_spatial_scheduler;
pub mod worker_policy;
#[rustfmt::skip]
pub mod stream_gateway;
#[cfg(target_os = "linux")]
pub mod linux_worker_sandbox;
#[cfg(target_os = "macos")]
pub mod macos_worker_sandbox;
#[cfg(not(target_arch = "wasm32"))]
pub mod rtp;
pub mod stream_observation;
pub mod stream_registry;
pub mod stream_relay;
#[cfg(not(target_arch = "wasm32"))]
pub mod unity_inference;
#[cfg(not(target_arch = "wasm32"))]
pub mod variable_context;
#[cfg(not(target_arch = "wasm32"))]
pub mod variable_context_admission;
#[cfg(not(target_arch = "wasm32"))]
pub mod variable_context_broker;
#[cfg(not(target_arch = "wasm32"))]
pub mod variable_context_execution;
#[cfg(not(target_arch = "wasm32"))]
pub mod variable_context_index;
#[cfg(not(target_arch = "wasm32"))]
pub mod variable_context_reservation;
#[cfg(not(target_arch = "wasm32"))]
pub mod variable_context_scheduling;
pub mod wasm_composition;
pub mod wasm_handoff;
#[cfg(not(target_arch = "wasm32"))]
pub mod wasm_handoff_mtls;
pub mod wasm_ingest;
#[cfg(not(target_arch = "wasm32"))]
pub mod wasm_supervisor;
#[cfg(target_os = "windows")]
pub mod windows_worker_sandbox;
#[rustfmt::skip]
pub mod wasm_sandbox;
pub(crate) mod wasmtime_config;

pub use brk2::{
    decode as decode_brk2_frame, encode as encode_brk2_frame,
    validate_known_fields as validate_brk2_schema, BrokerRequest as Brk2BrokerRequest,
    Error as Brk2Error, Field as Brk2Field, Header as Brk2Header, Limits as Brk2Limits,
    Message as Brk2Message, WireType as Brk2WireType,
};

pub use broker_discovery::{
    BrokerDiscoveryError, BrokerServiceRecord, BrokerServiceRegistry,
    BROKER_SERVICE_DEFAULT_LEASE_SECS, BROKER_SERVICE_KIND, BROKER_SERVICE_MAX_FRAME_BYTES,
    BROKER_SERVICE_MAX_HOPS, BROKER_SERVICE_MAX_LEASE_SECS, BROKER_SERVICE_MAX_RECORDS,
    BROKER_SERVICE_SCHEMA,
};

pub use broker_client::{
    BrokerClient, BrokerClientConfig, BrokerClientError, BrokerResult, BrokerTask,
    BrokerTransportSecurity, DEFAULT_BROKER_CONNECT_TIMEOUT, DEFAULT_BROKER_ENDPOINT,
    DEFAULT_BROKER_MAX_FRAME_BYTES, DEFAULT_BROKER_REQUEST_TIMEOUT, MAX_CONFIG_TIMEOUT,
    MAX_TASK_TIMEOUT_MS, MIN_TASK_TIMEOUT_MS,
};

pub use gpu_adapter::{
    decode_brk1_frame, decode_brk1_response_frame, decode_wsm1_message, encode_brk1_frame,
    encode_wsm1_lifecycle_request, encode_wsm1_lifecycle_response, encode_wsm1_task_request,
    encode_wsm1_task_response, Brk1Frame, Brk1ResponseFrame, BrokerMessage, BrokerTaskError,
    BrokerTaskExecution, BufferAccess, BufferDescriptor, BufferKind, CancelTaskRequest,
    CancelTaskResponse, GpuAdapterConfig, GpuAdapterError, GpuBrokerClient, GpuTaskRequest,
    GpuTaskResponse, GpuTaskStatus, LifecycleClient, LifecycleWireMode, ModuleLifecycleManager,
    ModuleLifecycleState, ModuleVersionHandle, ModuleVersionResources, ProtocolHandshakeRequest,
    ProtocolHandshakeResponse, StateHandoffHook, WasmBufferDescriptor, WasmLifecycleAction,
    WasmLifecycleRequest, WasmLifecycleResponse, WasmLifecycleState, WasmLifecycleStatus,
    WasmTaskExecution, WasmTaskRequest, WasmTaskResponse, WasmTaskStatus, Wsm1Message, BRK1_MAGIC,
    BRK1_MSG_REQUEST, BRK1_MSG_RESPONSE, BRK1_PROTOCOL_VERSION, CURRENT_PROTOCOL_VERSION,
    DEFAULT_GPU_BROKER_ENDPOINT, DEFAULT_GPU_CONNECT_TIMEOUT, DEFAULT_GPU_MAX_CONNECTIONS,
    DEFAULT_GPU_MAX_FRAME_BYTES, DEFAULT_GPU_MAX_RETRIES, DEFAULT_GPU_QUIESCE_TIMEOUT,
    DEFAULT_GPU_REQUEST_TIMEOUT, DEFAULT_GPU_RETRY_BACKOFF, MAX_GPU_BROKER_CONNECTIONS,
    SUPPORTED_PROTOCOL_VERSIONS, WSM1_MAGIC, WSM1_PROTOCOL_VERSION,
};

#[cfg(feature = "interop_encryption")]
pub use interop_encryption::{
    derive_hybrid_key, generate_interop_secret, InteropAead, InteropSession,
};
pub use origin_client::OriginChunkClient;
pub use spatiotemporal_resolver::{
    PayloadReceiver, ResolvedPayload, ResolverError, SequencePolicy, SpatiotemporalPayloadResolver,
};
pub use stream_relay::{ChunkSource, RelayError, StreamRelay};
pub use worker_policy::{WorkerClass, WorkerDirective, WorkerTelemetry};

pub use nxr1::{
    from_broker_task, to_broker_task, Nxr1Error, Nxr1Frame, GEOSPATIAL_FRAME_KIND, NXR1_HEADER_LEN,
    NXR1_MAGIC, NXR1_MAX_PAYLOAD_BYTES, NXR1_VERSION,
};

pub use arcgis::{
    ArcGisAvenue, ArcGisError, Wgs84Coordinate, ARCGIS_AVENUE_BROKER_KEY, ARCGIS_AVENUE_KIND,
    ARCGIS_AVENUE_MAX_BYTES, ARCGIS_AVENUE_MAX_COORDINATES,
};

pub use media_codec::{
    LiveMediaStreams, MediaChunk, MediaError, MediaStreamConfig, MediaStreamMetadata,
    MediaStreamSnapshot, MediaType, MEDIA_CHUNK_BROKER_KEY, MEDIA_CHUNK_HEADER_LEN,
    MEDIA_CHUNK_KIND, MEDIA_CHUNK_MAGIC, MEDIA_CHUNK_VERSION, MEDIA_MAX_CHUNKS_PER_STREAM_HARD,
    MEDIA_MAX_CHUNK_BYTES, MEDIA_MAX_CODEC_BYTES, MEDIA_MAX_RETAINED_BYTES, MEDIA_MAX_STREAMS_HARD,
    MEDIA_MAX_STREAM_ID_BYTES, MEDIA_MAX_TOTAL_CHUNKS_HARD,
};

pub use stream_registry::{
    RegistryError, StreamAnnouncement, StreamDescriptor, StreamDigestEntry, StreamKind,
    StreamRegistry, StreamStatus, Subscription, SubscriptionRead, STREAM_ANNOUNCEMENT_MAX_BYTES,
    STREAM_ANNOUNCEMENT_MAX_HOPS, STREAM_ANNOUNCEMENT_TTL_SECS, STREAM_MAX_NAME_BYTES,
    STREAM_MAX_NODE_ID_BYTES, STREAM_MAX_SUBSCRIBERS, STREAM_MAX_SUBSCRIBERS_PER_NODE,
    STREAM_REGISTRY_MAX_STREAMS,
};

use std::marker::PhantomData;

#[repr(C, packed(8))]
#[derive(Debug, Clone, Copy)]
pub struct SpatiotemporalFrame {
    pub seq_id: u64,
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub u: f64,
    pub v: f64,
    pub w: f64,
    pub fluidity: f32,
    pub drag: f32,
    pub divergence: f64,
    pub payload: [u8; 16],
}

/// FFI-safe marker for null pointer checks
pub struct FFISafetyMarker {
    _phantom: PhantomData<()>,
}

impl FFISafetyMarker {
    pub fn verify_non_null<T>(ptr: *const T) -> bool {
        !ptr.is_null()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_spatiotemporal_frame_layout() {
        assert_eq!(std::mem::size_of::<SpatiotemporalFrame>(), 88);
    }
}
