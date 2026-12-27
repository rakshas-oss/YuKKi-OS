//! Opt-in boot preparation. Recipes are advisory: no execution, authorization,
//! remote discovery, reservation, or device access happens here. Never load
//! native executable code from a persisted cache.

use crate::chaos_descriptor::AcceleratorPreference;
use crate::exec_policy::BackendPolicy;
use crate::ingress::{from_slice, IngressLimits};
use crate::numa::{NumaTopology, TopologySource};
use crate::variable_context::{
    ContextDependencyError, ContextError, ContextHandle, ContextMask, ContextMetadata,
    ContextOverrides, VariableContextRegistry,
};
use crate::variable_context_broker::{ContextBrokerError, ContextBrokerPlan};
use crate::variable_context_scheduling::{ContextSchedulingError, ContextSchedulingPlan};
use crate::worker_policy::{WorkerClass, WorkerDirective};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};
use thiserror::Error;
use wasmtime::{Config, Engine, Module};

pub const BOOT_MAX_PLANS: usize = 64;
pub const BOOT_MAX_CACHE_BYTES: usize = 16 * 1024;
pub const BOOT_MAX_WASM_BYTES: usize = 1024 * 1024;
const BOOT_MAX_TOPOLOGY_NODES: usize = BOOT_MAX_PLANS - 4;
const BOOT_MAX_LOGICAL_CPUS: usize = 65_536;
const CACHE_SCHEMA: u32 = 1;

#[derive(Debug, Error)]
pub enum BootError {
    #[error("boot topology exceeds the supported bounds or has no CPUs")]
    Topology,
    #[error(transparent)]
    Context(#[from] ContextError),
    #[error(transparent)]
    Dependency(#[from] ContextDependencyError),
    #[error(transparent)]
    Scheduling(#[from] ContextSchedulingError),
    #[error(transparent)]
    Broker(#[from] ContextBrokerError),
    #[error("boot artifact must be a bounded regular file")]
    InvalidFile,
    #[error("boot WASM digest mismatch; artifact not compiled")]
    DigestMismatch,
    #[error("boot WASM compilation or ABI validation failed: {0}")]
    Wasm(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootCacheStatus {
    Disabled,
    Hit,
    Rebuilt,
    WriteFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanRecipe {
    id: u32,
    directive: WorkerDirective,
    accelerator: AcceleratorPreference,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeCache {
    schema: u32,
    version: String,
    os: String,
    arch: String,
    topology_digest: [u8; 32],
    accelerators_allowed: bool,
    plans: Vec<PlanRecipe>,
}

impl RecipeCache {
    fn derive(topology: &NumaTopology, policy: BackendPolicy) -> Result<Self, BootError> {
        if topology.nodes.is_empty() || topology.nodes.len() > BOOT_MAX_TOPOLOGY_NODES {
            return Err(BootError::Topology);
        }
        let mut nodes: Vec<_> = topology.nodes.iter().collect();
        nodes.sort_unstable_by_key(|node| node.id);
        let mut total = 0_usize;
        let mut digest = Sha256::new();
        digest.update([match topology.source {
            TopologySource::LinuxSysfs => 1,
            TopologySource::WindowsNumaApi => 2,
            TopologySource::PortableFallback => 3,
        }]);
        digest.update([u8::from(topology.numa_enabled)]);
        for (index, node) in nodes.iter().enumerate() {
            if index > 0 && nodes[index - 1].id == node.id {
                return Err(BootError::Topology);
            }
            total = total
                .checked_add(node.cpus.len())
                .filter(|count| *count <= BOOT_MAX_LOGICAL_CPUS)
                .ok_or(BootError::Topology)?;
            digest.update(node.id.to_le_bytes());
            digest.update((node.cpus.len() as u64).to_le_bytes());
            for cpu in &node.cpus {
                digest.update((*cpu as u64).to_le_bytes());
            }
        }
        if total == 0 {
            return Err(BootError::Topology);
        }

        let recipe = |id, directive, accelerator| PlanRecipe {
            id,
            directive,
            accelerator,
        };
        let mut plans = vec![
            recipe(1, WorkerDirective::control(), AcceleratorPreference::Cpu),
            recipe(2, WorkerDirective::exact_cpu(), AcceleratorPreference::Cpu),
            recipe(3, WorkerDirective::throughput(), AcceleratorPreference::Cpu),
            recipe(
                4,
                WorkerDirective::inference(),
                if policy.accelerators_allowed {
                    AcceleratorPreference::Auto
                } else {
                    AcceleratorPreference::Cpu
                },
            ),
        ];

        // Only genuine NUMA discovery can contribute locality hints. A portable
        // fallback is never physical placement evidence.
        if topology.numa_enabled && topology.source != TopologySource::PortableFallback {
            for node in nodes.into_iter().filter(|node| !node.cpus.is_empty()) {
                let mut directive = WorkerDirective::throughput();
                directive.preferred_numa_node = Some(node.id);
                plans.push(recipe(
                    plans.len() as u32 + 1,
                    directive,
                    AcceleratorPreference::Cpu,
                ));
            }
        }
        Ok(Self {
            schema: CACHE_SCHEMA,
            version: env!("CARGO_PKG_VERSION").into(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            topology_digest: digest.finalize().into(),
            accelerators_allowed: policy.accelerators_allowed,
            plans,
        })
    }
}

/// Read no more than the configured byte budget. Only operator-owned regular
/// files are supported; the caller must protect the parent directory.
pub(crate) fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, BootError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(BootError::InvalidFile);
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(BootError::InvalidFile);
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(BootError::InvalidFile);
    }
    Ok(bytes)
}

pub(crate) fn write_bounded_json<T: Serialize>(
    path: &Path,
    record: &T,
    limit: usize,
) -> Result<(), BootError> {
    let data = serde_json::to_vec(record).map_err(io::Error::other)?;
    if data.len() > limit {
        return Err(BootError::InvalidFile);
    }
    let temporary = path.with_extension(format!("boot-{}.tmp", uuid::Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(BootError::from)
}

fn load_recipe(expected: RecipeCache, path: Option<&Path>) -> (RecipeCache, BootCacheStatus) {
    let Some(path) = path else {
        return (expected, BootCacheStatus::Disabled);
    };
    if let Ok(bytes) = read_bounded(path, BOOT_MAX_CACHE_BYTES) {
        if let Ok(cached) = from_slice::<RecipeCache>(
            &bytes,
            IngressLimits::CONTROL.with_max_bytes(BOOT_MAX_CACHE_BYTES),
        ) {
            // The cache is never authority: all recipe fields must match current
            // local topology, runtime revision and policy. Fresh handles follow.
            if cached == expected {
                return (cached, BootCacheStatus::Hit);
            }
        }
    }
    let status = if write_bounded_json(path, &expected, BOOT_MAX_CACHE_BYTES).is_ok() {
        BootCacheStatus::Rebuilt
    } else {
        BootCacheStatus::WriteFailed
    };
    (expected, status)
}

/// Process-local cold boot state. Kept alive by the opt-in core node and
/// exposed to embedded callers. A plan is not a permit or a readiness claim.
pub struct BootContext {
    registry: VariableContextRegistry,
    root: ContextHandle,
    plans: Vec<(u32, ContextSchedulingPlan)>,
    accelerator: Option<ContextBrokerPlan>,
    pub cache_status: BootCacheStatus,
    pub topology_source: TopologySource,
}

impl BootContext {
    pub fn prepare_local(policy: BackendPolicy, cache: Option<&Path>) -> Result<Self, BootError> {
        let topology =
            NumaTopology::discover().unwrap_or_else(|_| NumaTopology::portable_fallback());
        Self::prepare(&topology, policy, cache)
    }

    pub fn prepare(
        topology: &NumaTopology,
        policy: BackendPolicy,
        cache: Option<&Path>,
    ) -> Result<Self, BootError> {
        let expected = RecipeCache::derive(topology, policy)?;
        let (recipe, cache_status) = load_recipe(expected, cache);
        let registry =
            VariableContextRegistry::new_with_changes(recipe.plans.len() + 1, 1, 1, 128)?;
        let root = registry.register(ContextMetadata {
            type_id: 0,
            lineage_id: None,
            mask: ContextMask::MUTABLE,
            worker_class: WorkerClass::Control,
            accelerator: AcceleratorPreference::Cpu,
            preferred_numa_node: None,
        })?;
        let mut plans = Vec::with_capacity(recipe.plans.len());
        let mut accelerator = None;
        for entry in recipe.plans {
            let handle = registry.derive(
                root,
                ContextOverrides {
                    type_id: Some(entry.id),
                    worker_class: Some(entry.directive.worker_class),
                    accelerator: Some(entry.accelerator),
                    preferred_numa_node: Some(entry.directive.preferred_numa_node),
                    ..ContextOverrides::default()
                },
            )?;
            let plan =
                ContextSchedulingPlan::prepare(&registry, handle, &entry.directive, topology)?;
            if entry.id == 4 && policy.accelerators_allowed {
                // Never export host NUMA IDs into an unknown remote namespace.
                // The existing broker plan still requires live admission,
                // authorized artifacts and an explicit trusted transport.
                accelerator = Some(ContextBrokerPlan::prepare(
                    &registry,
                    handle,
                    &entry.directive,
                    None,
                )?);
            }
            plans.push((entry.id, plan));
        }
        Ok(Self {
            registry,
            root,
            plans,
            accelerator,
            cache_status,
            topology_source: topology.source,
        })
    }

    pub fn plan_count(&self) -> usize {
        self.plans.len()
    }

    pub fn registry(&self) -> &VariableContextRegistry {
        &self.registry
    }

    pub fn root(&self) -> ContextHandle {
        self.root
    }

    /// Each access checks current generations. Authorization and actual
    /// admission must still be checked separately for every invocation.
    pub fn plan(&self, id: u32) -> Result<Option<&ContextSchedulingPlan>, BootError> {
        let Some((_, plan)) = self.plans.iter().find(|(key, _)| *key == id) else {
            return Ok(None);
        };
        plan.check_current(&self.registry)?;
        Ok(Some(plan))
    }

    /// Prepared inference intent, not a compiled device kernel or eligibility.
    pub fn accelerator_plan(&self) -> Option<&ContextBrokerPlan> {
        self.accelerator.as_ref()
    }
}

/// Compile an explicitly pinned accelerator-facing WASM guest on the host.
/// Reuses the existing XPU ingest ABI validator; no instantiation, device
/// kernel compilation, execution, network I/O or unsafe cache deserialization.
pub fn compile_pinned_xpu_guest(path: &Path, expected_sha256: &str) -> Result<Module, BootError> {
    let bytes = read_bounded(path, BOOT_MAX_WASM_BYTES)?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if expected_sha256.len() != 64
        || !expected_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !digest.iter().enumerate().all(|(index, byte)| {
            u8::from_str_radix(&expected_sha256[index * 2..index * 2 + 2], 16) == Ok(*byte)
        })
    {
        return Err(BootError::DigestMismatch);
    }
    compile_xpu_bytes(&bytes)
}

/// Compile already verified, immutable bytes using the same boot-time engine.
pub(crate) fn compile_xpu_bytes(bytes: &[u8]) -> Result<Module, BootError> {
    if bytes.len() > BOOT_MAX_WASM_BYTES {
        return Err(BootError::InvalidFile);
    }
    let mut config = Config::new();
    config.consume_fuel(true);
    config.epoch_interruption(true);
    config.max_wasm_stack(512 * 1024);
    crate::wasmtime_config::configure(&mut config);
    let engine = Engine::new(&config).map_err(|error| BootError::Wasm(error.to_string()))?;
    crate::wasm_ingest::validate_module(&engine, bytes)
        .map_err(|error| BootError::Wasm(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numa::NumaNode;
    use std::path::PathBuf;

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![
                NumaNode {
                    id: 2,
                    cpus: vec![0, 1],
                    memory_bytes: Some(4096),
                },
                NumaNode {
                    id: 7,
                    cpus: vec![2, 3],
                    memory_bytes: Some(4096),
                },
            ],
            source: TopologySource::LinuxSysfs,
            numa_enabled: true,
        }
    }

    struct TestFile(PathBuf);

    impl TestFile {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("yukki-boot-{}", uuid::Uuid::new_v4())))
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn cpu_only_boot_does_not_prepare_accelerator_intent() {
        let boot = BootContext::prepare(&topology(), BackendPolicy::cpu_only(), None).unwrap();
        assert_eq!(boot.plan_count(), 6);
        assert!(boot.accelerator_plan().is_none());
        assert_eq!(
            boot.plan(5)
                .unwrap()
                .unwrap()
                .directive()
                .preferred_numa_node,
            Some(2)
        );
        assert_eq!(
            boot.plan(2).unwrap().unwrap().directive().worker_class,
            WorkerClass::ExactCpu
        );
    }

    #[test]
    fn cache_rehydrates_fresh_handles_and_rejects_changed_policy_or_topology() {
        let cache = TestFile::new();
        let topology = topology();
        let first =
            BootContext::prepare(&topology, BackendPolicy::default(), Some(&cache.0)).unwrap();
        assert_eq!(first.cache_status, BootCacheStatus::Rebuilt);
        let second =
            BootContext::prepare(&topology, BackendPolicy::default(), Some(&cache.0)).unwrap();
        assert_eq!(second.cache_status, BootCacheStatus::Hit);
        assert_ne!(first.root(), second.root());
        assert!(second.accelerator_plan().is_some());
        let cpu_only =
            BootContext::prepare(&topology, BackendPolicy::cpu_only(), Some(&cache.0)).unwrap();
        assert_eq!(cpu_only.cache_status, BootCacheStatus::Rebuilt);
        let mut changed = topology;
        changed.nodes[0].cpus.push(4);
        let after_change =
            BootContext::prepare(&changed, BackendPolicy::cpu_only(), Some(&cache.0)).unwrap();
        assert_eq!(after_change.cache_status, BootCacheStatus::Rebuilt);
    }

    #[test]
    fn corrupt_cache_and_stale_context_fail_closed() {
        let cache = TestFile::new();
        fs::write(&cache.0, vec![b'x'; BOOT_MAX_CACHE_BYTES + 1]).unwrap();
        let boot =
            BootContext::prepare(&topology(), BackendPolicy::default(), Some(&cache.0)).unwrap();
        assert_eq!(boot.cache_status, BootCacheStatus::Rebuilt);
        let root = boot.root();
        let metadata = boot.registry().snapshot(root).unwrap().metadata;
        boot.registry().update(root, metadata).unwrap();
        assert!(boot.plan(1).is_err());
    }

    #[test]
    fn fallback_never_claims_numa() {
        let mut fallback = topology();
        fallback.source = TopologySource::PortableFallback;
        let boot = BootContext::prepare(&fallback, BackendPolicy::default(), None).unwrap();
        assert_eq!(boot.plan_count(), 4);
        assert_eq!(
            boot.plan(3)
                .unwrap()
                .unwrap()
                .directive()
                .preferred_numa_node,
            None
        );
    }

    #[test]
    fn topology_capacity_is_enforced() {
        let mut topology = topology();
        topology.nodes.extend((8..100).map(|id| NumaNode {
            id,
            cpus: vec![id as usize],
            memory_bytes: None,
        }));
        assert!(matches!(
            BootContext::prepare(&topology, BackendPolicy::default(), None),
            Err(BootError::Topology)
        ));
    }

    #[test]
    fn pinned_wasm_compiles_without_instantiation_and_mismatch_is_rejected() {
        let file = TestFile::new();
        let bytes = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "execute_inference_pipeline") (param i32 i32 i32) (result i32)
                  i32.const 0))"#,
        )
        .unwrap();
        fs::write(&file.0, &bytes).unwrap();
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(compile_pinned_xpu_guest(&file.0, &hex).is_ok());
        assert!(matches!(
            compile_pinned_xpu_guest(&file.0, &"0".repeat(64)),
            Err(BootError::DigestMismatch)
        ));
    }
}
