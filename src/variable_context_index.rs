//! Caller-owned reverse dependency index for opt-in cached scheduling plans.
//! No registry mutation or crawler path accesses this index.
use crate::variable_context::{
    ContextChange, ContextChangeCursor, ContextChangeError, ContextDependencyError, ContextHandle,
    ResolvedContext, VariableContextRegistry, VARIABLE_CONTEXT_MAX_DEPTH,
};
use std::collections::VecDeque;

pub const CONTEXT_INDEX_MAX_PLANS: usize = 4_096;
pub const CONTEXT_INDEX_MAX_EDGES: usize =
    CONTEXT_INDEX_MAX_PLANS * (VARIABLE_CONTEXT_MAX_DEPTH as usize + 1);
pub const CONTEXT_INDEX_POLL_BATCH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ContextIndexError {
    #[error("invalid context index capacity")]
    InvalidCapacity,
    #[error("context index allocation failed")]
    AllocationFailed,
    #[error("context index capacity exhausted")]
    Full,
    #[error("plan ID already tracked")]
    DuplicatePlan,
    #[error("plan dependency generations are stale")]
    StalePlan,
    #[error("discard all cached plans and reset the index")]
    ResetRequired,
    #[error("dependency resolution: {0}")]
    Dependency(#[from] ContextDependencyError),
    #[error("change observation: {0}")]
    Changes(#[from] ContextChangeError),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Edge {
    dependency: ContextHandle,
    plan_id: u64,
}

struct PlanRecord {
    id: u64,
    resolved: ResolvedContext,
    invalidated: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContextIndexPoll {
    pub changes: usize,
    pub newly_invalidated: usize,
}

/// A bounded, single-consumer cache index, not a plan cache or dispatch lease.
/// The registry is borrowed for the index lifetime. Plan IDs are local to this
/// index and may only be reused after removal. All storage is reserved at
/// construction; insertion/removal may shift sorted entries, but polling
/// searches only matching dependency generations, not the entire plan cache.
/// No registry lock is held while invalidating plans.
pub struct ContextPlanIndex<'a> {
    registry: &'a VariableContextRegistry,
    cursor: ContextChangeCursor,
    plans: Vec<PlanRecord>,
    edges: Vec<Edge>,
    pending: VecDeque<u64>,
    plan_capacity: usize,
    edge_capacity: usize,
    needs_reset: bool,
}

impl<'a> ContextPlanIndex<'a> {
    pub fn new(
        registry: &'a VariableContextRegistry,
        plan_capacity: usize,
        edge_capacity: usize,
    ) -> Result<Self, ContextIndexError> {
        if plan_capacity == 0
            || plan_capacity > CONTEXT_INDEX_MAX_PLANS
            || edge_capacity == 0
            || edge_capacity > CONTEXT_INDEX_MAX_EDGES
        {
            return Err(ContextIndexError::InvalidCapacity);
        }
        let mut plans = Vec::new();
        let mut edges = Vec::new();
        let mut pending = VecDeque::new();
        plans
            .try_reserve_exact(plan_capacity)
            .map_err(|_| ContextIndexError::AllocationFailed)?;
        edges
            .try_reserve_exact(edge_capacity)
            .map_err(|_| ContextIndexError::AllocationFailed)?;
        pending
            .try_reserve_exact(plan_capacity)
            .map_err(|_| ContextIndexError::AllocationFailed)?;
        Ok(Self {
            registry,
            cursor: registry.change_cursor()?,
            plans,
            edges,
            pending,
            plan_capacity,
            edge_capacity,
            needs_reset: false,
        })
    }

    pub fn len(&self) -> usize {
        self.plans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn needs_reset(&self) -> bool {
        self.needs_reset
    }

    /// Register every exact dependency generation of a freshly prepared plan.
    /// Revalidate even plans prepared before the index cursor was captured.
    /// Errors leave the index unchanged. Caller retains the actual plan.
    pub fn track(&mut self, id: u64, resolved: &ResolvedContext) -> Result<(), ContextIndexError> {
        self.ensure_ready()?;
        let position = match self.plans.binary_search_by_key(&id, |plan| plan.id) {
            Ok(_) => return Err(ContextIndexError::DuplicatePlan),
            Err(position) => position,
        };
        let current = self.registry.resolve_live(resolved.context.handle)?;
        if current.path() != resolved.path() {
            return Err(ContextIndexError::StalePlan);
        }
        if self.plans.len() == self.plan_capacity
            || current.path().len() > self.edge_capacity - self.edges.len()
        {
            return Err(ContextIndexError::Full);
        }
        for &dependency in current.path() {
            let edge = Edge {
                dependency,
                plan_id: id,
            };
            let position = self.edges.partition_point(|existing| *existing < edge);
            self.edges.insert(position, edge);
        }
        self.plans.insert(
            position,
            PlanRecord {
                id,
                resolved: current,
                invalidated: false,
            },
        );
        Ok(())
    }

    /// Drop a plan and any queued notification before its ID may be reused.
    pub fn remove(&mut self, id: u64) -> bool {
        let Ok(position) = self.plans.binary_search_by_key(&id, |plan| plan.id) else {
            return false;
        };
        let plan = self.plans.remove(position);
        for &dependency in plan.resolved.path() {
            let edge = Edge {
                dependency,
                plan_id: id,
            };
            if let Ok(position) = self.edges.binary_search(&edge) {
                self.edges.remove(position);
            }
        }
        self.pending.retain(|pending| *pending != id);
        true
    }

    /// An invalidated plan stays invalid until removed. This is advisory:
    /// absence of invalidation never establishes current dispatch eligibility.
    pub fn is_invalidated(&self, id: u64) -> Result<Option<bool>, ContextIndexError> {
        self.ensure_ready()?;
        Ok(self
            .plans
            .binary_search_by_key(&id, |plan| plan.id)
            .ok()
            .map(|position| self.plans[position].invalidated))
    }

    /// Consume one bounded journal batch and queue each affected ID at most
    /// once per tracked lifetime. A high-fanout event may invalidate up to the
    /// configured plan capacity, independently of poll batch length.
    pub fn poll(&mut self) -> Result<ContextIndexPoll, ContextIndexError> {
        self.ensure_ready()?;
        let mut output = [None; CONTEXT_INDEX_POLL_BATCH];
        let changes = match self.registry.read_changes(&mut self.cursor, &mut output) {
            Ok(count) => count,
            Err(error) => {
                self.needs_reset = true;
                return Err(error.into());
            }
        };
        let mut newly_invalidated = 0;
        for change in output[..changes].iter().flatten() {
            let previous = match *change {
                ContextChange::Registered(_) => continue,
                ContextChange::Updated { previous, .. } | ContextChange::Removed(previous) => {
                    previous
                }
            };
            let start = self
                .edges
                .partition_point(|edge| edge.dependency < previous);
            let end = self
                .edges
                .partition_point(|edge| edge.dependency <= previous);
            for edge in &self.edges[start..end] {
                if let Ok(position) = self
                    .plans
                    .binary_search_by_key(&edge.plan_id, |plan| plan.id)
                {
                    let plan = &mut self.plans[position];
                    if !plan.invalidated {
                        plan.invalidated = true;
                        self.pending.push_back(plan.id);
                        newly_invalidated += 1;
                    }
                }
            }
        }
        Ok(ContextIndexPoll {
            changes,
            newly_invalidated,
        })
    }

    /// Drain a bounded prefix of pending IDs. Undrained IDs remain queued.
    /// Notifications stay deduplicated even after being drained.
    pub fn drain_invalidated(&mut self, output: &mut [u64]) -> Result<usize, ContextIndexError> {
        self.ensure_ready()?;
        let count = output.len().min(self.pending.len());
        for (destination, id) in output.iter_mut().zip(self.pending.drain(..count)) {
            *destination = id;
        }
        Ok(count)
    }

    /// Caller must discard ALL associated cached plans before reset. Capture
    /// the new cursor before any replacement plan is prepared. If observation
    /// is permanently exhausted, reset fails and direct live checks remain.
    pub fn reset(&mut self) -> Result<(), ContextIndexError> {
        self.needs_reset = true;
        let cursor = self.registry.change_cursor()?;
        self.plans.clear();
        self.edges.clear();
        self.pending.clear();
        self.cursor = cursor;
        self.needs_reset = false;
        Ok(())
    }

    fn ensure_ready(&self) -> Result<(), ContextIndexError> {
        if self.needs_reset {
            Err(ContextIndexError::ResetRequired)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos_descriptor::AcceleratorPreference;
    use crate::variable_context::{ContextMask, ContextMetadata, ContextOverrides};
    use crate::worker_policy::WorkerClass;

    fn metadata(type_id: u32) -> ContextMetadata {
        ContextMetadata {
            type_id,
            lineage_id: None,
            mask: ContextMask::MUTABLE,
            worker_class: WorkerClass::Throughput,
            accelerator: AcceleratorPreference::Auto,
            preferred_numa_node: None,
        }
    }

    #[test]
    fn disabled_observation_and_hard_caps_fail_closed() {
        let unobserved = VariableContextRegistry::new(1, 1, 1).unwrap();
        assert!(matches!(
            ContextPlanIndex::new(&unobserved, 1, 1),
            Err(ContextIndexError::Changes(ContextChangeError::Disabled))
        ));
        let registry = VariableContextRegistry::new_with_changes(1, 1, 1, 4).unwrap();
        for (plans, edges) in [
            (0, 1),
            (1, 0),
            (CONTEXT_INDEX_MAX_PLANS + 1, 1),
            (1, CONTEXT_INDEX_MAX_EDGES + 1),
        ] {
            assert!(matches!(
                ContextPlanIndex::new(&registry, plans, edges),
                Err(ContextIndexError::InvalidCapacity)
            ));
        }
        let handle = registry.register(metadata(1)).unwrap();
        let resolved = registry.resolve_live(handle).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 1, 2).unwrap();
        index.track(1, &resolved).unwrap();
        assert_eq!(index.track(2, &resolved), Err(ContextIndexError::Full));
        assert_eq!((index.len(), index.edge_count()), (1, 1));
    }

    #[test]
    fn selective_fanout_deduplicates_and_preserves_unrelated_plans() {
        let registry = VariableContextRegistry::new_with_changes(4, 1, 1, 16).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let left = registry.derive(root, ContextOverrides::default()).unwrap();
        let right = registry.derive(root, ContextOverrides::default()).unwrap();
        let unrelated = registry.register(metadata(2)).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 3, 5).unwrap();
        for (id, handle) in [(11, left), (22, right), (33, unrelated)] {
            index
                .track(id, &registry.resolve_live(handle).unwrap())
                .unwrap();
        }
        assert_eq!(index.edge_count(), 5);
        registry.update(root, metadata(3)).unwrap();
        registry.remove(left).unwrap();
        let result = index.poll().unwrap();
        assert_eq!(result.changes, 2);
        assert_eq!(result.newly_invalidated, 2);
        let mut output = [0; 1];
        assert_eq!(index.drain_invalidated(&mut output), Ok(1));
        assert_eq!(output, [11]);
        assert_eq!(index.drain_invalidated(&mut output), Ok(1));
        assert_eq!(output, [22]);
        assert_eq!(index.drain_invalidated(&mut output), Ok(0));
        assert_eq!(index.is_invalidated(11), Ok(Some(true)));
        assert_eq!(index.is_invalidated(33), Ok(Some(false)));
    }

    #[test]
    fn capacity_and_duplicate_rejections_are_transactional() {
        let registry = VariableContextRegistry::new_with_changes(2, 1, 1, 8).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 2, 2).unwrap();
        let resolved = registry.resolve_live(root).unwrap();
        index.track(1, &resolved).unwrap();
        assert_eq!(
            index.track(1, &resolved),
            Err(ContextIndexError::DuplicatePlan)
        );
        assert_eq!(
            index.track(2, &registry.resolve_live(child).unwrap()),
            Err(ContextIndexError::Full)
        );
        assert_eq!((index.len(), index.edge_count()), (1, 1));
        assert!(index.remove(1));
        index
            .track(2, &registry.resolve_live(child).unwrap())
            .unwrap();
        assert_eq!(index.edge_count(), 2);
        assert!(!index.remove(1));
    }

    #[test]
    fn stale_before_subscription_and_foreign_paths_rejected() {
        let registry = VariableContextRegistry::new_with_changes(2, 1, 1, 8).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let stale = registry.resolve_live(child).unwrap();
        registry.update(root, metadata(2)).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 1, 2).unwrap();
        assert_eq!(index.track(1, &stale), Err(ContextIndexError::StalePlan));
        let foreign = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = foreign.register(metadata(1)).unwrap();
        assert!(matches!(
            index.track(1, &foreign.resolve_live(handle).unwrap()),
            Err(ContextIndexError::Dependency(_))
        ));
        assert!(index.is_empty());
    }

    #[test]
    fn replay_and_recycled_slots_cannot_invalidate_replacement() {
        let registry = VariableContextRegistry::new_with_changes(1, 1, 1, 8).unwrap();
        let old = registry.register(metadata(1)).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 1, 1).unwrap();
        index
            .track(1, &registry.resolve_live(old).unwrap())
            .unwrap();
        registry.remove(old).unwrap();
        let replacement = registry.register(metadata(2)).unwrap();
        index.poll().unwrap();
        assert!(index.remove(1));
        index
            .track(1, &registry.resolve_live(replacement).unwrap())
            .unwrap();
        assert_eq!(index.drain_invalidated(&mut [0; 1]), Ok(0));
        let updated = registry.update(replacement, metadata(3)).unwrap();
        assert!(index.remove(1));
        index
            .track(1, &registry.resolve_live(updated).unwrap())
            .unwrap();
        assert_eq!(index.poll().unwrap().newly_invalidated, 0);
        assert_eq!(index.is_invalidated(1), Ok(Some(false)));
    }

    #[test]
    fn history_loss_requires_explicit_reset() {
        let registry = VariableContextRegistry::new_with_changes(1, 1, 1, 1).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 1, 1).unwrap();
        index
            .track(8, &registry.resolve_live(root).unwrap())
            .unwrap();
        let root = registry.update(root, metadata(2)).unwrap();
        let root = registry.update(root, metadata(3)).unwrap();
        assert_eq!(
            index.poll(),
            Err(ContextIndexError::Changes(ContextChangeError::HistoryLost))
        );
        assert!(index.needs_reset());
        assert_eq!(
            index.is_invalidated(8),
            Err(ContextIndexError::ResetRequired)
        );
        assert_eq!(
            index.drain_invalidated(&mut [0; 1]),
            Err(ContextIndexError::ResetRequired)
        );
        index.reset().unwrap();
        assert!(index.is_empty());
        assert_eq!(index.edge_count(), 0);
        index
            .track(8, &registry.resolve_live(root).unwrap())
            .unwrap();
        assert_eq!(index.poll().unwrap().changes, 0);
    }

    #[test]
    fn concurrent_updates_are_observed_across_bounded_batches() {
        let registry = VariableContextRegistry::new_with_changes(1, 1, 1, 128).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 1, 1).unwrap();
        index
            .track(1, &registry.resolve_live(root).unwrap())
            .unwrap();
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                let mut handle = root;
                for id in 2..=97 {
                    handle = registry.update(handle, metadata(id)).unwrap();
                }
            });
            let first = index.poll().unwrap();
            assert!(first.changes <= CONTEXT_INDEX_POLL_BATCH);
            writer.join().unwrap();
            let mut total = first.changes;
            loop {
                let batch = index.poll().unwrap();
                total += batch.changes;
                if batch.changes == 0 {
                    break;
                }
            }
            assert_eq!(total, 96);
        });
        let mut ids = [0; 2];
        assert_eq!(index.drain_invalidated(&mut ids), Ok(1));
        assert_eq!(ids[0], 1);
    }
}
