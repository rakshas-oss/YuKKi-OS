//! Opt-in variable context scheduling at the admission boundary.
//!
//! Context only narrows ties among already eligible, equal-cost candidates.
//! Callers retain authority over policy, measured costs, capacity, deadlines,
//! sandboxing and live availability. Existing schedulers do not call this API.

use crate::chaos_descriptor::AcceleratorPreference;
use crate::chaos_heuristic_adapter::{
    CandidateBackend, ChaosPlacementCandidate, CHAOS_HEURISTIC_MAX_CANDIDATES,
};
use crate::chaos_scheduler::ChaosSchedulerContext;
use crate::exec_policy::BackendPolicy;
use crate::numa::NumaTopology;
use crate::variable_context::{
    ContextDependencyError, ContextHandle, ResolvedContext, VariableContextRegistry,
};
use crate::worker_policy::{WorkerClass, WorkerDirective};
use std::{cmp::Ordering, fmt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextSchedulingError {
    Dependency(ContextDependencyError),
    InvalidDirective(&'static str),
    StalePlan,
    TooManyCandidates,
    InvalidCandidateCost,
}

impl From<ContextDependencyError> for ContextSchedulingError {
    fn from(error: ContextDependencyError) -> Self {
        Self::Dependency(error)
    }
}

impl fmt::Display for ContextSchedulingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dependency(error) => fmt::Display::fmt(error, f),
            Self::InvalidDirective(message) => f.write_str(message),
            Self::StalePlan => f.write_str("variable context scheduling plan is stale"),
            Self::TooManyCandidates => f.write_str("context scheduling candidate limit exceeded"),
            Self::InvalidCandidateCost => {
                f.write_str("candidate baseline cost must be finite and in [0, 1]")
            }
        }
    }
}

impl std::error::Error for ContextSchedulingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dependency(error) => Some(error),
            _ => None,
        }
    }
}

/// Admission-time context snapshot. A plan is advisory and does not reserve
/// resources, authorize execution, or assert memory residency.
#[derive(Debug, Clone)]
pub struct ContextSchedulingPlan {
    resolved: ResolvedContext,
    directive: WorkerDirective,
    preferred_node: Option<u32>,
}

impl ContextSchedulingPlan {
    /// Preserve the authoritative directive's class, affinity and deadline.
    /// Fill a missing NUMA preference only if the trusted topology reports
    /// the node as NUMA-enabled and CPU-bearing. No hardware discovery occurs.
    pub fn prepare(
        registry: &VariableContextRegistry,
        handle: ContextHandle,
        baseline: &WorkerDirective,
        topology: &NumaTopology,
    ) -> Result<Self, ContextSchedulingError> {
        baseline
            .validate()
            .map_err(ContextSchedulingError::InvalidDirective)?;
        let resolved = registry.resolve_live(handle)?;
        Ok(Self::from_validated(resolved, baseline, topology))
    }

    /// Construct from coherent registry evidence on the index refresh path.
    pub(crate) fn from_resolved(
        resolved: ResolvedContext,
        baseline: &WorkerDirective,
        topology: &NumaTopology,
    ) -> Result<Self, ContextSchedulingError> {
        baseline
            .validate()
            .map_err(ContextSchedulingError::InvalidDirective)?;
        Ok(Self::from_validated(resolved, baseline, topology))
    }

    fn from_validated(
        resolved: ResolvedContext,
        baseline: &WorkerDirective,
        topology: &NumaTopology,
    ) -> Self {
        let mut directive = baseline.clone();
        let known_node = |node| {
            topology.numa_enabled
                && topology
                    .node(node)
                    .is_some_and(|entry| !entry.cpus.is_empty())
        };
        let preferred_node = match baseline.preferred_numa_node {
            Some(node) => Some(node).filter(|&node| known_node(node)),
            None => resolved
                .context
                .metadata
                .preferred_numa_node
                .filter(|&node| known_node(node)),
        };
        if directive.preferred_numa_node.is_none() {
            directive.preferred_numa_node = preferred_node;
        }
        Self {
            resolved,
            directive,
            preferred_node,
        }
    }

    pub fn directive(&self) -> &WorkerDirective {
        &self.directive
    }

    pub fn resolved(&self) -> &ResolvedContext {
        &self.resolved
    }

    /// Recheck the exact dependency generations before an explicit dispatch.
    /// This detects stale metadata, not changes in resource availability or
    /// authorization. The returned observation is not a transactional lease.
    pub fn check_current(
        &self,
        registry: &VariableContextRegistry,
    ) -> Result<(), ContextSchedulingError> {
        let current = registry.resolve_live(self.resolved.context.handle)?;
        if current.path() != self.resolved.path() {
            return Err(ContextSchedulingError::StalePlan);
        }
        Ok(())
    }

    /// Scan the bounded live candidate set without allocation or traversal.
    ///
    /// Ineligible candidates and non-CPU candidates forbidden by the existing
    /// policy or exact-CPU directive are excluded before ranking. The supplied
    /// eligibility is authoritative, including backend availability and retry
    /// safety. Context cannot add candidates, change measured baseline costs,
    /// select remote execution, or override a caller's locality preference.
    /// Only equal minimum baseline costs are narrowed by advisory locality
    /// and accelerator match. Remaining ties retain original input order.
    pub fn ties(
        &self,
        candidates: &[ChaosPlacementCandidate],
        policy: &BackendPolicy,
    ) -> Result<ContextTieSet, ContextSchedulingError> {
        self.ties_matching(candidates, policy, |_| true)
    }

    /// Additional authoritative backend gate for explicit reconciliation.
    /// Preserve original indices, measured costs and exact tie semantics.
    pub(crate) fn ties_for_backend(
        &self,
        candidates: &[ChaosPlacementCandidate],
        policy: &BackendPolicy,
        backend: CandidateBackend,
    ) -> Result<ContextTieSet, ContextSchedulingError> {
        self.ties_matching(candidates, policy, |candidate| candidate.backend == backend)
    }

    fn ties_matching(
        &self,
        candidates: &[ChaosPlacementCandidate],
        policy: &BackendPolicy,
        permitted: impl Fn(&ChaosPlacementCandidate) -> bool,
    ) -> Result<ContextTieSet, ContextSchedulingError> {
        if candidates.len() > CHAOS_HEURISTIC_MAX_CANDIDATES {
            return Err(ContextSchedulingError::TooManyCandidates);
        }
        let cpu_only =
            !policy.accelerators_allowed || self.directive.worker_class == WorkerClass::ExactCpu;
        let mut result = ContextTieSet {
            indices: [0; CHAOS_HEURISTIC_MAX_CANDIDATES],
            len: 0,
        };
        let mut best_cost = f64::INFINITY;
        let mut best_mismatches = u8::MAX;
        for (index, candidate) in candidates.iter().enumerate() {
            if !candidate.eligible
                || !permitted(candidate)
                || (cpu_only && candidate.backend != CandidateBackend::Cpu)
            {
                continue;
            }
            let cost = candidate.baseline_cost;
            if !cost.is_finite() || !(0.0..=1.0).contains(&cost) {
                return Err(ContextSchedulingError::InvalidCandidateCost);
            }
            let mismatches = self.mismatches(candidate);
            let ordering = cost
                .total_cmp(&best_cost)
                .then_with(|| mismatches.cmp(&best_mismatches));
            match ordering {
                Ordering::Less => {
                    best_cost = cost;
                    best_mismatches = mismatches;
                    result.len = 0;
                }
                Ordering::Equal => {}
                Ordering::Greater => continue,
            }
            result.indices[result.len] = index;
            result.len += 1;
        }
        Ok(result)
    }

    fn mismatches(&self, candidate: &ChaosPlacementCandidate) -> u8 {
        let locality = self
            .preferred_node
            .is_some_and(|node| candidate.numa_node != Some(node));
        let accelerator = match self.resolved.context.metadata.accelerator {
            AcceleratorPreference::Auto => false,
            AcceleratorPreference::Cpu | AcceleratorPreference::None => {
                candidate.backend != CandidateBackend::Cpu
            }
            AcceleratorPreference::Gpu => candidate.backend != CandidateBackend::Gpu,
            AcceleratorPreference::Npu => candidate.backend != CandidateBackend::Npu,
        };
        u8::from(locality) + u8::from(accelerator)
    }
}

/// Original indices of the surviving exact ties; bounded by the existing
/// Chaos heuristic candidate limit. No Chaos state is consumed by scoring.
#[derive(Debug, Clone)]
pub struct ContextTieSet {
    indices: [usize; CHAOS_HEURISTIC_MAX_CANDIDATES],
    len: usize,
}

impl ContextTieSet {
    pub fn indices(&self) -> &[usize] {
        &self.indices[..self.len]
    }

    /// Zero or one candidate never advances the caller-owned Chaos state.
    /// With Chaos disabled, select the first surviving candidate.
    pub fn select(&self, chaos: Option<&mut ChaosSchedulerContext>) -> Option<usize> {
        match self.indices() {
            [] => None,
            [only] => Some(*only),
            ties => {
                let index = chaos.map_or(0, |context| context.next_tie_index(ties.len()));
                ties.get(index).copied()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::numa::{NumaNode, TopologySource};
    use crate::variable_context::{ContextMask, ContextMetadata, ContextOverrides};

    fn metadata() -> ContextMetadata {
        ContextMetadata {
            type_id: 1,
            lineage_id: None,
            mask: ContextMask::SENSITIVE,
            worker_class: WorkerClass::Inference,
            accelerator: AcceleratorPreference::Gpu,
            preferred_numa_node: Some(1),
        }
    }

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![
                NumaNode {
                    id: 0,
                    cpus: vec![0],
                    memory_bytes: None,
                },
                NumaNode {
                    id: 1,
                    cpus: vec![1],
                    memory_bytes: None,
                },
            ],
            source: TopologySource::LinuxSysfs,
            numa_enabled: true,
        }
    }

    fn candidate(cost: f64, backend: CandidateBackend, node: u32) -> ChaosPlacementCandidate {
        ChaosPlacementCandidate {
            candidate_id: 0,
            eligible: true,
            baseline_cost: cost,
            numa_node: Some(node),
            backend,
            memory_bandwidth_capable: true,
            parallel_capable: true,
            latency_cost: 0.5,
            throughput_cost: 0.5,
        }
    }

    #[test]
    fn context_only_narrows_exact_baseline_ties() {
        let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::throughput(),
            &topology(),
        )
        .unwrap();
        let policy = BackendPolicy::default();
        let cpu = candidate(0.1, CandidateBackend::Cpu, 0);
        let slower_gpu = candidate(0.2, CandidateBackend::Gpu, 1);
        let equal_gpu = candidate(0.1, CandidateBackend::Gpu, 1);
        let mut denied = candidate(0.0, CandidateBackend::Gpu, 1);
        denied.eligible = false;
        assert_eq!(
            plan.ties(&[cpu, slower_gpu, denied], &policy)
                .unwrap()
                .indices(),
            &[0]
        );
        assert_eq!(
            plan.ties(&[cpu, equal_gpu, denied], &policy)
                .unwrap()
                .indices(),
            &[1]
        );
        assert_eq!(plan.directive().worker_class, WorkerClass::Throughput);
        assert_eq!(plan.directive().preferred_numa_node, Some(1));
    }

    #[test]
    fn exact_cpu_and_disabled_acceleration_never_admit_gpu() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let candidates = [
            candidate(0.9, CandidateBackend::Cpu, 0),
            candidate(0.0, CandidateBackend::Gpu, 1),
        ];
        for (directive, policy) in [
            (WorkerDirective::exact_cpu(), BackendPolicy::default()),
            (WorkerDirective::throughput(), BackendPolicy::cpu_only()),
        ] {
            let plan =
                ContextSchedulingPlan::prepare(&registry, handle, &directive, &topology()).unwrap();
            assert_eq!(plan.ties(&candidates, &policy).unwrap().indices(), &[0]);
            assert!(plan
                .ties(&candidates[1..], &policy)
                .unwrap()
                .indices()
                .is_empty());
        }
    }

    #[test]
    fn caller_directive_and_topology_take_precedence() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let baseline = WorkerDirective::realtime_spatial(23, Some(0), Some(100));
        let plan =
            ContextSchedulingPlan::prepare(&registry, handle, &baseline, &topology()).unwrap();
        assert_eq!(plan.directive(), &baseline);
        let mut fallback = topology();
        fallback.numa_enabled = false;
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::throughput(),
            &fallback,
        )
        .unwrap();
        assert_eq!(plan.directive().preferred_numa_node, None);
        let invalid = WorkerDirective::realtime_spatial(23, Some(0), Some(0));
        assert!(matches!(
            ContextSchedulingPlan::prepare(&registry, handle, &invalid, &topology()),
            Err(ContextSchedulingError::InvalidDirective(_))
        ));
    }

    #[test]
    fn plan_detects_live_ancestor_changes_and_removal() {
        let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
        let root = registry.register(metadata()).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let prepare = || {
            ContextSchedulingPlan::prepare(
                &registry,
                child,
                &WorkerDirective::throughput(),
                &topology(),
            )
        };
        let plan = prepare().unwrap();
        assert_eq!(plan.check_current(&registry), Ok(()));
        let updated = registry
            .update(
                root,
                ContextMetadata {
                    accelerator: AcceleratorPreference::Cpu,
                    ..metadata()
                },
            )
            .unwrap();
        assert_eq!(
            plan.check_current(&registry),
            Err(ContextSchedulingError::StalePlan)
        );
        let refreshed = prepare().unwrap();
        assert_eq!(refreshed.resolved().path(), &[child, updated]);
        registry.remove(updated).unwrap();
        assert!(matches!(
            refreshed.check_current(&registry),
            Err(ContextSchedulingError::Dependency(
                ContextDependencyError::DependencyGone
            ))
        ));
    }

    #[test]
    fn remaining_ties_preserve_chaos_state_and_input_order() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::throughput(),
            &topology(),
        )
        .unwrap();
        let policy = BackendPolicy::default();
        let same = candidate(0.1, CandidateBackend::Gpu, 1);
        let ties = plan.ties(&[same, same, same], &policy).unwrap();
        assert_eq!(ties.indices(), &[0, 1, 2]);
        assert_eq!(ties.select(None), Some(0));
        let mut actual = ChaosSchedulerContext::new(91);
        let mut expected = ChaosSchedulerContext::new(91);
        let before = actual.checkpoint();
        assert_eq!(
            plan.ties(&[], &policy).unwrap().select(Some(&mut actual)),
            None
        );
        assert_eq!(
            plan.ties(&[same], &policy)
                .unwrap()
                .select(Some(&mut actual)),
            Some(0)
        );
        assert_eq!(actual.checkpoint(), before);
        assert_eq!(
            ties.select(Some(&mut actual)),
            Some(expected.next_tie_index(3))
        );
        assert_eq!(actual.checkpoint(), expected.checkpoint());
    }

    #[test]
    fn bounded_candidate_scan_rejects_invalid_costs() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::throughput(),
            &topology(),
        )
        .unwrap();
        let policy = BackendPolicy::default();
        let invalid = candidate(f64::NAN, CandidateBackend::Cpu, 0);
        assert!(matches!(
            plan.ties(&[invalid], &policy),
            Err(ContextSchedulingError::InvalidCandidateCost)
        ));
        let mut denied = invalid;
        denied.eligible = false;
        assert!(plan.ties(&[denied], &policy).unwrap().indices().is_empty());
        let max = vec![denied; CHAOS_HEURISTIC_MAX_CANDIDATES];
        assert!(plan.ties(&max, &policy).unwrap().indices().is_empty());
        let excess = vec![denied; CHAOS_HEURISTIC_MAX_CANDIDATES + 1];
        assert!(matches!(
            plan.ties(&excess, &policy),
            Err(ContextSchedulingError::TooManyCandidates)
        ));
    }
}
