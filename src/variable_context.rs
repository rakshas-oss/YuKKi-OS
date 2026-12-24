//! Opt-in, process-local variable metadata. No crawler or scheduler hot path
//! accesses this registry. Metadata is descriptive, never an authorization or
//! a guarantee of accelerator eligibility, NUMA residency, or placement.

use crate::chaos_descriptor::AcceleratorPreference;
use crate::worker_policy::WorkerClass;
use std::collections::VecDeque;
use std::fmt;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    RwLock,
};

/// Per-registry hard bound; callers may choose a smaller budget.
pub const VARIABLE_CONTEXT_MAX_SLOTS: usize = 65_536;
/// Maximum number of derivation edges from a root context.
pub const VARIABLE_CONTEXT_MAX_DEPTH: u8 = 32;

// Only touched during registry construction, never on lookup or mutation.
static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(1);

/// Descriptive attributes, not access rights or validated placement evidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContextMask(u32);

impl ContextMask {
    pub const MUTABLE: Self = Self(1 << 0);
    pub const DISTRIBUTED: Self = Self(1 << 1);
    pub const RECURSIVE: Self = Self(1 << 2);
    pub const SENSITIVE: Self = Self(1 << 3);
    pub const KNOWN_BITS: u32 = (1 << 4) - 1;

    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::KNOWN_BITS == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    pub const fn intersects(self, excluded: Self) -> bool {
        self.0 & excluded.0 != 0
    }
}

/// Fixed-size, caller-supplied metadata. IDs are opaque within the owner's
/// domain. A lineage ID is an annotation, not a traversable parent reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextMetadata {
    pub type_id: u32,
    pub lineage_id: Option<u64>,
    pub mask: ContextMask,
    pub worker_class: WorkerClass,
    pub accelerator: AcceleratorPreference,
    /// Preference only; does not assert physical residency.
    pub preferred_numa_node: Option<u32>,
}

/// Explicit overrides applied to a parent's metadata snapshot. Omitted fields
/// inherit the parent's value. Nested options distinguish inherit from clear.
/// Sensitivity is retained and derived contexts are always marked recursive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContextOverrides {
    pub type_id: Option<u32>,
    pub lineage_id: Option<Option<u64>>,
    pub mask: Option<ContextMask>,
    pub worker_class: Option<WorkerClass>,
    pub accelerator: Option<AcceleratorPreference>,
    pub preferred_numa_node: Option<Option<u32>>,
}

impl ContextOverrides {
    fn resolve(self, parent: ContextMetadata) -> ContextMetadata {
        let mask = self.mask.unwrap_or(parent.mask);
        ContextMetadata {
            type_id: self.type_id.unwrap_or(parent.type_id),
            lineage_id: self.lineage_id.unwrap_or(parent.lineage_id),
            mask: derived_mask(mask, parent.mask),
            worker_class: self.worker_class.unwrap_or(parent.worker_class),
            accelerator: self.accelerator.unwrap_or(parent.accelerator),
            preferred_numa_node: self
                .preferred_numa_node
                .unwrap_or(parent.preferred_numa_node),
        }
    }
}

fn derived_mask(mask: ContextMask, previous: ContextMask) -> ContextMask {
    let mask = mask.union(ContextMask::RECURSIVE);
    if previous.contains(ContextMask::SENSITIVE) {
        mask.union(ContextMask::SENSITIVE)
    } else {
        mask
    }
}

/// Opaque process-local handle. Slot reuse and updates invalidate old handles.
/// Handles are deliberately not serialized or accepted from a wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContextHandle {
    registry_id: u64,
    slot: u32,
    generation: u64,
}

impl ContextHandle {
    /// Stable slot index during the registration's lifetime, not a global ID.
    pub const fn slot(self) -> u32 {
        self.slot
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// Coherent copy of metadata at a particular generation. A snapshot can
/// become stale immediately after lookup; it does not pin a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VariableContext {
    pub handle: ContextHandle,
    pub owner_id: u64,
    pub scope_id: u64,
    pub metadata: ContextMetadata,
}

/// Historical provenance for a derived registration. The parent is the
/// generation used at creation, not a live reference or a payload lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextLineage {
    pub parent: ContextHandle,
    pub depth: u8,
}

/// Coherent cached metadata and historical provenance captured under one read lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextLineageSnapshot {
    pub context: VariableContext,
    pub lineage: Option<ContextLineage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextError {
    InvalidCapacity,
    AllocationFailed,
    Full,
    ForeignHandle,
    StaleHandle,
    GenerationExhausted,
    RegistryIdExhausted,
    Poisoned,
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCapacity => "invalid variable context capacity",
            Self::AllocationFailed => "variable context allocation failed",
            Self::Full => "variable context registry is full",
            Self::ForeignHandle => "variable context belongs to a different registry",
            Self::StaleHandle => "variable context generation is stale",
            Self::GenerationExhausted => "variable context generations exhausted",
            Self::RegistryIdExhausted => "variable context registry IDs exhausted",
            Self::Poisoned => "variable context registry lock poisoned",
        })
    }
}

impl std::error::Error for ContextError {}

/// Dependency-specific errors keep the existing Phase 1 error enum unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextDependencyError {
    Registry(ContextError),
    DepthLimit,
    DependencyGone,
    InvalidLineage,
}

impl From<ContextError> for ContextDependencyError {
    fn from(error: ContextError) -> Self {
        Self::Registry(error)
    }
}

impl fmt::Display for ContextDependencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registry(error) => fmt::Display::fmt(error, f),
            Self::DepthLimit => f.write_str("variable context derivation depth exceeded"),
            Self::DependencyGone => f.write_str("variable context parent was removed or recycled"),
            Self::InvalidLineage => f.write_str("invalid variable context lineage"),
        }
    }
}

impl std::error::Error for ContextDependencyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Registry(error) => Some(error),
            Self::DepthLimit | Self::DependencyGone | Self::InvalidLineage => None,
        }
    }
}

const MAX_PATH: usize = VARIABLE_CONTEXT_MAX_DEPTH as usize + 1;

/// Maximum retained changes per explicitly observed registry.
pub const VARIABLE_CONTEXT_MAX_CHANGES: usize = 4_096;

/// A committed mutation. Handles are process-local and carry no payload
/// or permission. Only replacement/removal can invalidate existing plans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextChange {
    Registered(ContextHandle),
    Updated {
        previous: ContextHandle,
        current: ContextHandle,
    },
    Removed(ContextHandle),
}

impl ContextChange {
    /// Exact generation matching avoids invalidating a freshly rebuilt plan
    /// on replay of an older change, even if the slot has been recycled.
    pub fn invalidates(self, resolved: &ResolvedContext) -> bool {
        let previous = match self {
            Self::Registered(_) => return false,
            Self::Updated { previous, .. } | Self::Removed(previous) => previous,
        };
        resolved.path().contains(&previous)
    }
}

/// Independent reader position; only the originating registry can advance it.
/// Capture before resolving plans, so changes during preparation are observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextChangeCursor {
    registry_id: u64,
    next_sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ContextChangeError {
    #[error("variable context change observation is disabled")]
    Disabled,
    #[error("change cursor belongs to another registry")]
    ForeignCursor,
    #[error("change history lost; discard cached plans and resynchronize")]
    HistoryLost,
    #[error("change sequence exhausted; use direct live validation")]
    SequenceExhausted,
    #[error("variable context registry lock poisoned")]
    Poisoned,
}

struct ChangeJournal {
    entries: VecDeque<ContextChange>,
    capacity: usize,
    next_sequence: u64,
    exhausted: bool,
}

impl ChangeJournal {
    fn new(capacity: usize) -> Result<Self, ContextError> {
        if capacity == 0 || capacity > VARIABLE_CONTEXT_MAX_CHANGES {
            return Err(ContextError::InvalidCapacity);
        }
        let mut entries = VecDeque::new();
        entries
            .try_reserve_exact(capacity)
            .map_err(|_| ContextError::AllocationFailed)?;
        Ok(Self {
            entries,
            capacity,
            next_sequence: 0,
            exhausted: false,
        })
    }

    fn publish(&mut self, change: ContextChange) {
        let Some(next) = self.next_sequence.checked_add(1) else {
            self.exhausted = true;
            return;
        };
        if self.entries.len() == self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(change);
        self.next_sequence = next;
    }

    fn check_sequence(&self) -> Result<(), ContextChangeError> {
        if self.exhausted {
            Err(ContextChangeError::SequenceExhausted)
        } else {
            Ok(())
        }
    }
}

/// A coherent live resolution and all generations observed under one lock.
/// The path is leaf first, root last. It is evidence, not a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedContext {
    pub context: VariableContext,
    path: [ContextHandle; MAX_PATH],
    path_len: usize,
    // Stable birth identity; never exposed as a wire or authority token.
    registration: u64,
}

impl ResolvedContext {
    pub fn path(&self) -> &[ContextHandle] {
        &self.path[..self.path_len]
    }
}

#[derive(Clone, Copy)]
struct Dependency {
    lineage: ContextLineage,
    parent_registration: u64,
    overrides: ContextOverrides,
}

#[derive(Clone, Copy)]
struct RegistryEntry {
    context: VariableContext,
    // Birth generation is stable until removal, unlike the current handle.
    registration: u64,
    dependency: Option<Dependency>,
}

struct RegistryState {
    slots: Vec<Option<RegistryEntry>>,
    free: Vec<u32>,
    next_generation: u64,
    changes: Option<ChangeJournal>,
}

impl RegistryState {
    fn publish(&mut self, change: ContextChange) {
        if let Some(journal) = &mut self.changes {
            journal.publish(change);
        }
    }

    fn generation(&mut self) -> Result<u64, ContextError> {
        let generation = self.next_generation;
        self.next_generation = generation
            .checked_add(1)
            .ok_or(ContextError::GenerationExhausted)?;
        Ok(generation)
    }

    fn get(&self, handle: ContextHandle) -> Result<RegistryEntry, ContextError> {
        self.slots
            .get(handle.slot as usize)
            .and_then(|entry| *entry)
            .filter(|entry| entry.context.handle == handle)
            .ok_or(ContextError::StaleHandle)
    }

    fn parent(&self, child: RegistryEntry) -> Result<RegistryEntry, ContextDependencyError> {
        let dependency = child
            .dependency
            .ok_or(ContextDependencyError::InvalidLineage)?;
        let parent = self
            .slots
            .get(dependency.lineage.parent.slot as usize)
            .and_then(|entry| *entry)
            .filter(|entry| entry.registration == dependency.parent_registration)
            .ok_or(ContextDependencyError::DependencyGone)?;
        // New registrations can only refer to older registrations. Strict
        // ordering plus the explicit depth bound rejects cycles.
        let parent_depth = parent.dependency.map_or(0, |link| link.lineage.depth);
        if parent.registration >= child.registration
            || parent.context.handle.registry_id != child.context.handle.registry_id
            || parent_depth.checked_add(1) != Some(dependency.lineage.depth)
        {
            return Err(ContextDependencyError::InvalidLineage);
        }
        Ok(parent)
    }

    fn resolve(&self, handle: ContextHandle) -> Result<ResolvedContext, ContextDependencyError> {
        let leaf = self.get(handle)?;
        let mut entry = leaf;
        let mut path = [handle; MAX_PATH];
        let mut pending = [None; VARIABLE_CONTEXT_MAX_DEPTH as usize];
        let mut count = 0;
        while let Some(dependency) = entry.dependency {
            if count >= pending.len() {
                return Err(ContextDependencyError::DepthLimit);
            }
            path[count] = entry.context.handle;
            pending[count] = Some((dependency.overrides, entry.context.metadata.mask));
            count += 1;
            entry = self.parent(entry)?;
        }
        path[count] = entry.context.handle;
        let mut metadata = entry.context.metadata;
        for (overrides, sticky_mask) in pending[..count].iter().rev().flatten() {
            metadata = overrides.resolve(metadata);
            metadata.mask = derived_mask(metadata.mask, *sticky_mask);
        }
        let mut context = leaf.context;
        context.metadata = metadata;
        Ok(ResolvedContext {
            context,
            path,
            path_len: count + 1,
            registration: leaf.registration,
        })
    }
}

/// Caller-owned arena for one trusted owner/scope. The runtime must enforce
/// access to the registry itself; owner/scope IDs are labels, not credentials.
/// Use separate registries for independent domains to avoid shared contention.
/// One read/write lock per registry makes snapshots and updates coherent; this
/// implementation is not lock-free. Operations allocate no memory after setup.
pub struct VariableContextRegistry {
    id: u64,
    owner_id: u64,
    scope_id: u64,
    state: RwLock<RegistryState>,
}

impl VariableContextRegistry {
    pub fn new(capacity: usize, owner_id: u64, scope_id: u64) -> Result<Self, ContextError> {
        Self::with_journal(capacity, owner_id, scope_id, None)
    }

    /// Opt in to a bounded, preallocated journal, with independent cursors.
    /// Writers never wait for consumers or execute subscriber callbacks.
    pub fn new_with_changes(
        capacity: usize,
        owner_id: u64,
        scope_id: u64,
        change_capacity: usize,
    ) -> Result<Self, ContextError> {
        Self::with_journal(
            capacity,
            owner_id,
            scope_id,
            Some(ChangeJournal::new(change_capacity)?),
        )
    }

    fn with_journal(
        capacity: usize,
        owner_id: u64,
        scope_id: u64,
        changes: Option<ChangeJournal>,
    ) -> Result<Self, ContextError> {
        if capacity == 0 || capacity > VARIABLE_CONTEXT_MAX_SLOTS {
            return Err(ContextError::InvalidCapacity);
        }
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| ContextError::AllocationFailed)?;
        slots.resize(capacity, None);
        let mut free = Vec::new();
        free.try_reserve_exact(capacity)
            .map_err(|_| ContextError::AllocationFailed)?;
        free.extend((0..capacity as u32).rev());
        let id = NEXT_REGISTRY_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| ContextError::RegistryIdExhausted)?;
        Ok(Self {
            id,
            owner_id,
            scope_id,
            state: RwLock::new(RegistryState {
                slots,
                free,
                next_generation: 1,
                changes,
            }),
        })
    }

    pub fn register(&self, metadata: ContextMetadata) -> Result<ContextHandle, ContextError> {
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        self.insert(&mut state, metadata, None)
    }

    /// Create a child from a valid live dependency chain. Later parent updates
    /// are visible through resolve_live; snapshot still returns cached metadata.
    /// Parent removal invalidates live resolution, even after slot reuse.
    pub fn derive(
        &self,
        parent: ContextHandle,
        overrides: ContextOverrides,
    ) -> Result<ContextHandle, ContextDependencyError> {
        self.check_registry(parent)?;
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        let entry = state.get(parent)?;
        let depth = entry.dependency.map_or(0, |link| link.lineage.depth);
        if depth >= VARIABLE_CONTEXT_MAX_DEPTH {
            return Err(ContextDependencyError::DepthLimit);
        }
        let metadata = overrides.resolve(state.resolve(parent)?.context.metadata);
        let dependency = Dependency {
            lineage: ContextLineage {
                parent,
                depth: depth + 1,
            },
            parent_registration: entry.registration,
            overrides,
        };
        Ok(self.insert(&mut state, metadata, Some(dependency))?)
    }

    fn insert(
        &self,
        state: &mut RegistryState,
        metadata: ContextMetadata,
        dependency: Option<Dependency>,
    ) -> Result<ContextHandle, ContextError> {
        let slot = *state.free.last().ok_or(ContextError::Full)?;
        let generation = state.generation()?;
        let _ = state.free.pop();
        let handle = ContextHandle {
            registry_id: self.id,
            slot,
            generation,
        };
        state.slots[slot as usize] = Some(RegistryEntry {
            context: VariableContext {
                handle,
                owner_id: self.owner_id,
                scope_id: self.scope_id,
                metadata,
            },
            registration: generation,
            dependency,
        });
        state.publish(ContextChange::Registered(handle));
        Ok(handle)
    }

    pub fn snapshot(&self, handle: ContextHandle) -> Result<VariableContext, ContextError> {
        self.check_registry(handle)?;
        Ok(self
            .state
            .read()
            .map_err(|_| ContextError::Poisoned)?
            .get(handle)?
            .context)
    }

    pub fn snapshot_with_lineage(
        &self,
        handle: ContextHandle,
    ) -> Result<ContextLineageSnapshot, ContextError> {
        self.check_registry(handle)?;
        let entry = self
            .state
            .read()
            .map_err(|_| ContextError::Poisoned)?
            .get(handle)?;
        Ok(ContextLineageSnapshot {
            context: entry.context,
            lineage: entry.dependency.map(|link| link.lineage),
        })
    }

    /// Traverse current dependencies under a single read lock. No heap
    /// allocation, recursion, or scheduler interaction is required.
    pub fn resolve_live(
        &self,
        handle: ContextHandle,
    ) -> Result<ResolvedContext, ContextDependencyError> {
        self.check_registry(handle)?;
        self.state
            .read()
            .map_err(|_| ContextError::Poisoned)?
            .resolve(handle)
    }

    /// Refresh a previously resolved leaf within its original registration.
    /// Only the trusted local plan index uses this path. Ordinary handles
    /// remain strict: removal/recycling cannot be repaired by slot identity.
    pub(crate) fn refresh_live(
        &self,
        previous: &ResolvedContext,
    ) -> Result<ResolvedContext, ContextDependencyError> {
        let handle = previous.path[0];
        self.check_registry(handle)?;
        let state = self.state.read().map_err(|_| ContextError::Poisoned)?;
        let entry = state
            .slots
            .get(handle.slot as usize)
            .and_then(|entry| *entry)
            .filter(|entry| entry.registration == previous.registration)
            .ok_or(ContextError::StaleHandle)?;
        state.resolve(entry.context.handle)
    }

    /// Subscribe at the current tail, not the retained history. Capture this
    /// cursor before resolving plans; after history loss discard old plans,
    /// capture a fresh cursor, and resolve again.
    pub fn change_cursor(&self) -> Result<ContextChangeCursor, ContextChangeError> {
        let state = self
            .state
            .read()
            .map_err(|_| ContextChangeError::Poisoned)?;
        let journal = state.changes.as_ref().ok_or(ContextChangeError::Disabled)?;
        journal.check_sequence()?;
        Ok(ContextChangeCursor {
            registry_id: self.id,
            next_sequence: journal.next_sequence,
        })
    }

    /// Copy a bounded batch in commit order, without allocating. Only the
    /// first returned count of output entries is written. On error, cursor
    /// and output remain unchanged. Even a zero-length read detects loss.
    /// Notifications are hints, never a substitute for live dispatch checks.
    pub fn read_changes(
        &self,
        cursor: &mut ContextChangeCursor,
        output: &mut [Option<ContextChange>],
    ) -> Result<usize, ContextChangeError> {
        if cursor.registry_id != self.id {
            return Err(ContextChangeError::ForeignCursor);
        }
        let state = self
            .state
            .read()
            .map_err(|_| ContextChangeError::Poisoned)?;
        let journal = state.changes.as_ref().ok_or(ContextChangeError::Disabled)?;
        journal.check_sequence()?;
        let oldest = journal.next_sequence - journal.entries.len() as u64;
        if cursor.next_sequence < oldest || cursor.next_sequence > journal.next_sequence {
            return Err(ContextChangeError::HistoryLost);
        }
        let offset = (cursor.next_sequence - oldest) as usize;
        let count = output.len().min(journal.entries.len() - offset);
        for (destination, change) in output
            .iter_mut()
            .zip(journal.entries.iter().skip(offset))
            .take(count)
        {
            *destination = Some(*change);
        }
        cursor.next_sequence += count as u64;
        Ok(count)
    }

    /// Compare-and-replace against the expected generation. Exactly one
    /// concurrent writer using the same handle can succeed. On a derived entry,
    /// this replaces all local overrides, even if a dependency has gone away;
    /// live resolution still fails until a valid chain exists.
    pub fn update(
        &self,
        expected: ContextHandle,
        metadata: ContextMetadata,
    ) -> Result<ContextHandle, ContextError> {
        self.check_registry(expected)?;
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        let mut entry = state.get(expected)?;
        entry.context.handle.generation = state.generation()?;
        let mut metadata = metadata;
        if let Some(dependency) = &mut entry.dependency {
            metadata.mask = derived_mask(metadata.mask, entry.context.metadata.mask);
            // Existing update supplies a full replacement, so every field
            // becomes a local override. The dependency remains live.
            dependency.overrides = ContextOverrides {
                type_id: Some(metadata.type_id),
                lineage_id: Some(metadata.lineage_id),
                mask: Some(metadata.mask),
                worker_class: Some(metadata.worker_class),
                accelerator: Some(metadata.accelerator),
                preferred_numa_node: Some(metadata.preferred_numa_node),
            };
        }
        entry.context.metadata = metadata;
        state.slots[expected.slot as usize] = Some(entry);
        state.publish(ContextChange::Updated {
            previous: expected,
            current: entry.context.handle,
        });
        Ok(entry.context.handle)
    }

    /// Replace a derived context's overrides, restoring inheritance for omitted
    /// fields. Roots have no dependency and cannot use this operation.
    pub fn update_overrides(
        &self,
        expected: ContextHandle,
        overrides: ContextOverrides,
    ) -> Result<ContextHandle, ContextDependencyError> {
        self.check_registry(expected)?;
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        let mut entry = state.get(expected)?;
        let parent = state.parent(entry)?;
        let mut metadata =
            overrides.resolve(state.resolve(parent.context.handle)?.context.metadata);
        metadata.mask = derived_mask(metadata.mask, entry.context.metadata.mask);
        let mut dependency = entry
            .dependency
            .ok_or(ContextDependencyError::InvalidLineage)?;
        dependency.overrides = overrides;
        entry.context.handle.generation = state.generation()?;
        entry.context.metadata = metadata;
        entry.dependency = Some(dependency);
        state.slots[expected.slot as usize] = Some(entry);
        state.publish(ContextChange::Updated {
            previous: expected,
            current: entry.context.handle,
        });
        Ok(entry.context.handle)
    }

    /// Release a slot only if the supplied generation is still current.
    pub fn remove(&self, expected: ContextHandle) -> Result<VariableContext, ContextError> {
        self.check_registry(expected)?;
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        let entry = state.get(expected)?;
        state.slots[expected.slot as usize] = None;
        state.free.push(expected.slot);
        state.publish(ContextChange::Removed(expected));
        Ok(entry.context)
    }

    fn check_registry(&self, handle: ContextHandle) -> Result<(), ContextError> {
        if handle.registry_id == self.id {
            Ok(())
        } else {
            Err(ContextError::ForeignHandle)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn metadata(type_id: u32) -> ContextMetadata {
        ContextMetadata {
            type_id,
            lineage_id: Some(u64::from(type_id)),
            mask: ContextMask::MUTABLE.union(ContextMask::SENSITIVE),
            worker_class: WorkerClass::Throughput,
            accelerator: AcceleratorPreference::Auto,
            preferred_numa_node: None,
        }
    }

    #[test]
    fn change_journal_is_opt_in_and_bounded() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        assert_eq!(registry.change_cursor(), Err(ContextChangeError::Disabled));
        for capacity in [0, VARIABLE_CONTEXT_MAX_CHANGES + 1, usize::MAX] {
            assert!(matches!(
                VariableContextRegistry::new_with_changes(1, 1, 1, capacity),
                Err(ContextError::InvalidCapacity)
            ));
        }
    }

    #[test]
    fn selective_invalidation_and_replay_follow_exact_generations() {
        let registry = VariableContextRegistry::new_with_changes(4, 1, 1, 8).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let other = registry.register(metadata(2)).unwrap();
        let mut cursor = registry.change_cursor().unwrap();
        let before = registry.resolve_live(child).unwrap();
        let unrelated = registry.resolve_live(other).unwrap();
        let root2 = registry.update(root, metadata(3)).unwrap();
        let after = registry.resolve_live(child).unwrap();
        assert_eq!(
            registry.update(root, metadata(4)),
            Err(ContextError::StaleHandle)
        );
        registry.remove(root2).unwrap();
        let recycled = registry.register(metadata(5)).unwrap();
        assert_eq!(recycled.slot(), root.slot());
        let mut output = [None; 4];
        assert_eq!(registry.read_changes(&mut cursor, &mut output), Ok(3));
        assert_eq!(
            output,
            [
                Some(ContextChange::Updated {
                    previous: root,
                    current: root2,
                }),
                Some(ContextChange::Removed(root2)),
                Some(ContextChange::Registered(recycled)),
                None,
            ]
        );
        let update = output[0].unwrap();
        assert!(update.invalidates(&before));
        assert!(!update.invalidates(&after));
        assert!(!update.invalidates(&unrelated));
        assert!(output[1].unwrap().invalidates(&after));
        assert!(!output[2].unwrap().invalidates(&before));
        assert_eq!(registry.read_changes(&mut cursor, &mut output), Ok(0));
        assert!(registry.resolve_live(child).is_err());
    }

    #[test]
    fn independent_readers_detect_overrun_and_recover_explicitly() {
        let registry = VariableContextRegistry::new_with_changes(1, 1, 1, 2).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let mut slow = registry.change_cursor().unwrap();
        let mut fast = slow;
        let root2 = registry.update(root, metadata(2)).unwrap();
        let mut output = [None; 1];
        assert_eq!(registry.read_changes(&mut fast, &mut output), Ok(1));
        let root3 = registry.update(root2, metadata(3)).unwrap();
        let root4 = registry.update(root3, metadata(4)).unwrap();
        let saved = slow;
        let saved_output = output;
        assert_eq!(
            registry.read_changes(&mut slow, &mut output),
            Err(ContextChangeError::HistoryLost)
        );
        assert_eq!(slow, saved);
        assert_eq!(output, saved_output);
        assert_eq!(
            registry.read_changes(&mut slow, &mut []),
            Err(ContextChangeError::HistoryLost)
        );
        assert_eq!(registry.read_changes(&mut fast, &mut output), Ok(1));
        assert_eq!(registry.read_changes(&mut fast, &mut output), Ok(1));
        assert_eq!(
            output[0],
            Some(ContextChange::Updated {
                previous: root3,
                current: root4,
            })
        );
        let foreign = VariableContextRegistry::new_with_changes(1, 1, 1, 2).unwrap();
        assert_eq!(
            foreign.read_changes(&mut fast, &mut output),
            Err(ContextChangeError::ForeignCursor)
        );
        slow = registry.change_cursor().unwrap();
        assert_eq!(registry.read_changes(&mut slow, &mut output), Ok(0));
        assert_eq!(
            registry.resolve_live(root4).unwrap().context.metadata,
            metadata(4)
        );
    }

    #[test]
    fn update_overrides_and_failed_operations_publish_only_commits() {
        let registry = VariableContextRegistry::new_with_changes(2, 1, 1, 4).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let mut cursor = registry.change_cursor().unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let updated = registry
            .update_overrides(child, ContextOverrides::default())
            .unwrap();
        assert_eq!(registry.register(metadata(2)), Err(ContextError::Full));
        assert!(registry
            .update_overrides(root, ContextOverrides::default())
            .is_err());
        let mut output = [None; 4];
        assert_eq!(registry.read_changes(&mut cursor, &mut output), Ok(2));
        assert_eq!(output[0], Some(ContextChange::Registered(child)));
        assert_eq!(
            output[1],
            Some(ContextChange::Updated {
                previous: child,
                current: updated,
            })
        );
    }

    #[test]
    fn sequence_exhaustion_disables_observation_not_registry_mutation() {
        let registry = VariableContextRegistry::new_with_changes(1, 1, 1, 1).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let mut cursor = registry.change_cursor().unwrap();
        registry
            .state
            .write()
            .unwrap()
            .changes
            .as_mut()
            .unwrap()
            .next_sequence = u64::MAX;
        let updated = registry.update(root, metadata(2)).unwrap();
        assert_eq!(registry.snapshot(updated).unwrap().metadata, metadata(2));
        assert_eq!(
            registry.change_cursor(),
            Err(ContextChangeError::SequenceExhausted)
        );
        assert_eq!(
            registry.read_changes(&mut cursor, &mut [None; 1]),
            Err(ContextChangeError::SequenceExhausted)
        );
    }

    #[test]
    fn concurrent_writes_and_reads_preserve_generation_chain() {
        let registry = Arc::new(VariableContextRegistry::new_with_changes(1, 1, 1, 64).unwrap());
        let root = registry.register(metadata(1)).unwrap();
        let mut cursor = registry.change_cursor().unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let writer = {
            let registry = Arc::clone(&registry);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let mut handle = root;
                for i in 2..=65 {
                    handle = registry.update(handle, metadata(i)).unwrap();
                }
                handle
            })
        };
        barrier.wait();
        let mut previous = root;
        let mut seen = 0;
        let mut output = [None; 7];
        // Bounded concurrent polls, then finish after the writer joins.
        for _ in 0..64 {
            let count = registry.read_changes(&mut cursor, &mut output).unwrap();
            for change in output[..count].iter().flatten() {
                let ContextChange::Updated {
                    previous: old,
                    current,
                } = *change
                else {
                    panic!("unexpected change");
                };
                assert_eq!(previous, old);
                previous = current;
                seen += 1;
            }
        }
        let final_handle = writer.join().unwrap();
        loop {
            let count = registry.read_changes(&mut cursor, &mut output).unwrap();
            if count == 0 {
                break;
            }
            for change in output[..count].iter().flatten() {
                let ContextChange::Updated {
                    previous: old,
                    current,
                } = *change
                else {
                    panic!("unexpected change");
                };
                assert_eq!(previous, old);
                previous = current;
                seen += 1;
            }
        }
        assert_eq!(seen, 64);
        assert_eq!(previous, final_handle);
    }

    #[test]
    fn mask_rejects_unknown_bits_and_filters() {
        let mask = metadata(1).mask;
        assert_eq!(ContextMask::from_bits(mask.bits()), Some(mask));
        assert_eq!(ContextMask::from_bits(1 << 31), None);
        assert_eq!(ContextMask::from_bits(u32::MAX), None);
        assert!(mask.contains(ContextMask::MUTABLE));
        assert!(mask.intersects(ContextMask::SENSITIVE));
        assert!(!mask.contains(ContextMask::DISTRIBUTED));
        assert!(!mask.intersects(ContextMask::RECURSIVE));
    }

    #[test]
    fn capacity_and_reuse_reject_stale_handles() {
        for capacity in [0, VARIABLE_CONTEXT_MAX_SLOTS + 1, usize::MAX] {
            assert!(matches!(
                VariableContextRegistry::new(capacity, 1, 2),
                Err(ContextError::InvalidCapacity)
            ));
        }
        let registry = VariableContextRegistry::new(1, 5, 9).unwrap();
        let old = registry.register(metadata(1)).unwrap();
        assert_eq!(registry.register(metadata(2)), Err(ContextError::Full));
        let snapshot = registry.snapshot(old).unwrap();
        assert_eq!((snapshot.owner_id, snapshot.scope_id), (5, 9));
        let new = registry.update(old, metadata(2)).unwrap();
        assert_eq!(old.slot(), new.slot());
        assert!(new.generation() > old.generation());
        assert_eq!(registry.snapshot(old), Err(ContextError::StaleHandle));
        assert_eq!(
            registry.update(old, metadata(3)),
            Err(ContextError::StaleHandle)
        );
        assert_eq!(registry.remove(old), Err(ContextError::StaleHandle));
        assert_eq!(registry.remove(new).unwrap().metadata, metadata(2));
        assert_eq!(registry.remove(new), Err(ContextError::StaleHandle));
        let reused = registry.register(metadata(4)).unwrap();
        assert_eq!(old.slot(), reused.slot());
        assert!(reused.generation() > new.generation());
        assert_eq!(registry.snapshot(new), Err(ContextError::StaleHandle));
        assert_eq!(snapshot.metadata, metadata(1));
    }

    #[test]
    fn same_slot_in_another_registry_is_not_an_alias() {
        let first = VariableContextRegistry::new(1, 1, 1).unwrap();
        let second = VariableContextRegistry::new(1, 1, 1).unwrap();
        let a = first.register(metadata(1)).unwrap();
        let b = second.register(metadata(2)).unwrap();
        assert_eq!(a.slot(), b.slot());
        assert_eq!(a.generation(), b.generation());
        assert_eq!(second.snapshot(a), Err(ContextError::ForeignHandle));
        assert_eq!(
            second.update(a, metadata(3)),
            Err(ContextError::ForeignHandle)
        );
        assert_eq!(first.remove(b), Err(ContextError::ForeignHandle));
        assert_eq!(second.snapshot(b).unwrap().metadata, metadata(2));
    }

    #[test]
    fn generation_exhaustion_is_fail_closed() {
        let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
        let handle = registry.register(metadata(1)).unwrap();
        registry.state.write().unwrap().next_generation = u64::MAX;
        assert_eq!(
            registry.update(handle, metadata(2)),
            Err(ContextError::GenerationExhausted)
        );
        assert_eq!(
            registry.register(metadata(3)),
            Err(ContextError::GenerationExhausted)
        );
        assert_eq!(registry.snapshot(handle).unwrap().metadata, metadata(1));
        assert_eq!(registry.state.read().unwrap().free.len(), 1);
        registry.remove(handle).unwrap();
        assert_eq!(registry.state.read().unwrap().free.len(), 2);
    }

    #[test]
    fn competing_writers_have_one_winner() {
        let registry = Arc::new(VariableContextRegistry::new(1, 1, 1).unwrap());
        let expected = registry.register(metadata(0)).unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (1..=8)
            .map(|id| {
                let registry = Arc::clone(&registry);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    registry.update(expected, metadata(id))
                })
            })
            .collect();
        let mut winners = Vec::new();
        for worker in workers {
            match worker.join().unwrap() {
                Ok(handle) => winners.push(handle),
                Err(ContextError::StaleHandle) => {}
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(winners.len(), 1);
        let snapshot = registry.snapshot(winners[0]).unwrap();
        assert_eq!(
            snapshot.metadata.lineage_id,
            Some(u64::from(snapshot.metadata.type_id))
        );
        assert_eq!(registry.snapshot(expected), Err(ContextError::StaleHandle));
    }

    #[test]
    fn concurrent_registration_cannot_exceed_capacity() {
        let registry = Arc::new(VariableContextRegistry::new(2, 1, 1).unwrap());
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (1..=8)
            .map(|id| {
                let registry = Arc::clone(&registry);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    registry.register(metadata(id))
                })
            })
            .collect();
        let mut handles = Vec::new();
        for worker in workers {
            match worker.join().unwrap() {
                Ok(handle) => handles.push(handle),
                Err(ContextError::Full) => {}
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(handles.len(), 2);
        assert_ne!(handles[0].slot(), handles[1].slot());
        for handle in handles {
            registry.remove(handle).unwrap();
        }
        assert_eq!(registry.state.read().unwrap().free.len(), 2);
    }

    #[test]
    fn concurrent_reads_and_updates_are_coherent() {
        let registry = Arc::new(VariableContextRegistry::new(1, 1, 1).unwrap());
        let original = registry.register(metadata(0)).unwrap();
        // Publish expected handles separately; stale reads are valid outcomes.
        let published = Arc::new(RwLock::new(original));
        let barrier = Arc::new(Barrier::new(5));
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let registry = Arc::clone(&registry);
                let published = Arc::clone(&published);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..2_000 {
                        let expected = *published.read().unwrap();
                        match registry.snapshot(expected) {
                            Ok(snapshot) => {
                                assert_eq!(snapshot.handle, expected);
                                assert_eq!(snapshot.metadata, metadata(snapshot.metadata.type_id));
                            }
                            Err(ContextError::StaleHandle) => {}
                            other => panic!("unexpected outcome: {other:?}"),
                        }
                    }
                });
            }
            barrier.wait();
            let mut handle = original;
            for id in 1..=2_000 {
                handle = registry.update(handle, metadata(id)).unwrap();
                *published.write().unwrap() = handle;
            }
        });
        let last = *published.read().unwrap();
        assert_eq!(registry.snapshot(last).unwrap().metadata, metadata(2_000));
    }

    #[test]
    fn live_chain_tracks_parent_updates_and_local_overrides() {
        let registry = VariableContextRegistry::new(4, 5, 9).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let child = registry
            .derive(
                root,
                ContextOverrides {
                    type_id: Some(42),
                    mask: Some(ContextMask::default()),
                    ..ContextOverrides::default()
                },
            )
            .unwrap();
        let grandchild = registry.derive(child, ContextOverrides::default()).unwrap();
        let initial = registry.resolve_live(grandchild).unwrap();
        assert_eq!(initial.path(), &[grandchild, child, root]);
        assert_eq!(initial.context.metadata.type_id, 42);
        assert!(initial
            .context
            .metadata
            .mask
            .contains(ContextMask::SENSITIVE));
        assert!(initial
            .context
            .metadata
            .mask
            .contains(ContextMask::RECURSIVE));
        assert!(!initial.context.metadata.mask.contains(ContextMask::MUTABLE));
        let changed = registry
            .update(
                root,
                ContextMetadata {
                    worker_class: WorkerClass::ExactCpu,
                    preferred_numa_node: Some(7),
                    ..metadata(2)
                },
            )
            .unwrap();
        let live = registry.resolve_live(grandchild).unwrap();
        assert_eq!(live.path(), &[grandchild, child, changed]);
        assert_eq!(live.context.metadata.type_id, 42);
        assert_eq!(live.context.metadata.lineage_id, Some(2));
        assert_eq!(live.context.metadata.worker_class, WorkerClass::ExactCpu);
        assert_eq!(live.context.metadata.preferred_numa_node, Some(7));
        assert_eq!(
            registry.snapshot(grandchild).unwrap().metadata.lineage_id,
            Some(1)
        );
        let changed_child = registry
            .update_overrides(
                child,
                ContextOverrides {
                    preferred_numa_node: Some(None),
                    ..ContextOverrides::default()
                },
            )
            .unwrap();
        let live = registry.resolve_live(grandchild).unwrap();
        assert_eq!(live.path(), &[grandchild, changed_child, changed]);
        assert_eq!(live.context.metadata.type_id, 2);
        assert_eq!(live.context.metadata.preferred_numa_node, None);
        assert_eq!(
            registry.resolve_live(child),
            Err(ContextError::StaleHandle.into())
        );
        assert_eq!(
            registry
                .snapshot_with_lineage(changed_child)
                .unwrap()
                .lineage,
            Some(ContextLineage {
                parent: root,
                depth: 1
            })
        );
    }

    #[test]
    fn removed_parent_never_aliases_a_recycled_slot() {
        let registry = VariableContextRegistry::new(3, 1, 1).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let grandchild = registry.derive(child, ContextOverrides::default()).unwrap();
        registry.remove(root).unwrap();
        let replacement = registry.register(metadata(9)).unwrap();
        assert_eq!(root.slot(), replacement.slot());
        assert_eq!(
            registry.resolve_live(grandchild),
            Err(ContextDependencyError::DependencyGone)
        );
        assert_eq!(
            registry.update_overrides(child, ContextOverrides::default()),
            Err(ContextDependencyError::DependencyGone)
        );
        assert!(registry.snapshot(child).is_ok());
        registry.remove(child).unwrap();
        registry.remove(grandchild).unwrap();
        registry.remove(replacement).unwrap();
    }

    #[test]
    fn live_depth_and_capacity_are_bounded() {
        let registry = VariableContextRegistry::new(MAX_PATH + 1, 1, 1).unwrap();
        let mut handle = registry.register(metadata(1)).unwrap();
        for depth in 1..=VARIABLE_CONTEXT_MAX_DEPTH {
            handle = registry
                .derive(handle, ContextOverrides::default())
                .unwrap();
            assert_eq!(
                registry.resolve_live(handle).unwrap().path().len(),
                usize::from(depth) + 1
            );
        }
        assert_eq!(
            registry.derive(handle, ContextOverrides::default()),
            Err(ContextDependencyError::DepthLimit)
        );
        assert_eq!(registry.state.read().unwrap().free.len(), 1);
        let full = VariableContextRegistry::new(1, 1, 1).unwrap();
        let root = full.register(metadata(1)).unwrap();
        assert_eq!(
            full.derive(root, ContextOverrides::default()),
            Err(ContextError::Full.into())
        );
        assert_eq!(
            registry.derive(root, ContextOverrides::default()),
            Err(ContextError::ForeignHandle.into())
        );
    }

    #[test]
    fn derived_updates_preserve_sensitive_and_recursive_labels() {
        let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let replacement = ContextMetadata {
            mask: ContextMask::default(),
            ..metadata(9)
        };
        let child = registry.update(child, replacement).unwrap();
        let live = registry.resolve_live(child).unwrap();
        assert_eq!(
            live.context.metadata.mask,
            ContextMask::SENSITIVE.union(ContextMask::RECURSIVE)
        );
        assert_eq!(live.context.metadata.type_id, 9);
    }

    #[test]
    fn malformed_cycle_fails_closed() {
        let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
        let root = registry.register(metadata(1)).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        {
            let mut state = registry.state.write().unwrap();
            let mut entry = state.get(child).unwrap();
            let mut dependency = entry.dependency.unwrap();
            dependency.lineage.parent = child;
            dependency.parent_registration = entry.registration;
            entry.dependency = Some(dependency);
            state.slots[child.slot as usize] = Some(entry);
        }
        assert_eq!(
            registry.resolve_live(child),
            Err(ContextDependencyError::InvalidLineage)
        );
    }

    #[test]
    fn live_resolution_is_coherent_during_root_updates() {
        let registry = Arc::new(VariableContextRegistry::new(2, 1, 1).unwrap());
        let root = registry.register(metadata(0)).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let reader = {
            let registry = Arc::clone(&registry);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..2_000 {
                    let live = registry.resolve_live(child).unwrap();
                    let id = live.context.metadata.type_id;
                    assert_eq!(live.context.metadata.lineage_id, Some(u64::from(id)));
                    let generation = live.path()[1].generation();
                    // Root registered first, then child, then sequential root
                    // replacements; each resolved ID must match its read stamp.
                    assert_eq!(generation, if id == 0 { 1 } else { u64::from(id) + 2 });
                }
            })
        };
        barrier.wait();
        let mut handle = root;
        for id in 1..=2_000 {
            handle = registry.update(handle, metadata(id)).unwrap();
        }
        reader.join().unwrap();
        assert_eq!(
            registry.resolve_live(child).unwrap().path(),
            &[child, handle]
        );
    }

    #[test]
    fn arena_capacity_remains_fixed_under_churn() {
        let registry = VariableContextRegistry::new(4, 1, 1).unwrap();
        let initial = {
            let state = registry.state.read().unwrap();
            (state.slots.capacity(), state.free.capacity())
        };
        for id in 0..10_000 {
            let handle = registry.register(metadata(id)).unwrap();
            registry.remove(handle).unwrap();
        }
        let state = registry.state.read().unwrap();
        assert_eq!((state.slots.capacity(), state.free.capacity()), initial);
        assert_eq!(state.free.len(), 4);
    }
}
