//! Opt-in, process-local variable metadata. No crawler or scheduler hot path
//! accesses this registry. Metadata is descriptive, never an authorization or
//! a guarantee of accelerator eligibility, NUMA residency, or placement.

use crate::chaos_descriptor::AcceleratorPreference;
use crate::worker_policy::WorkerClass;
use std::fmt;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    RwLock,
};

/// Per-registry hard bound; callers may choose a smaller budget.
pub const VARIABLE_CONTEXT_MAX_SLOTS: usize = 65_536;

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

/// Opaque process-local handle. Slot reuse and updates invalidate old handles.
/// Handles are deliberately not serialized or accepted from a wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

struct RegistryState {
    slots: Vec<Option<VariableContext>>,
    free: Vec<u32>,
    next_generation: u64,
}

impl RegistryState {
    fn generation(&mut self) -> Result<u64, ContextError> {
        let generation = self.next_generation;
        self.next_generation = generation
            .checked_add(1)
            .ok_or(ContextError::GenerationExhausted)?;
        Ok(generation)
    }

    fn get(&self, handle: ContextHandle) -> Result<VariableContext, ContextError> {
        self.slots
            .get(handle.slot as usize)
            .and_then(|entry| *entry)
            .filter(|entry| entry.handle == handle)
            .ok_or(ContextError::StaleHandle)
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
            }),
        })
    }

    pub fn register(&self, metadata: ContextMetadata) -> Result<ContextHandle, ContextError> {
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        let slot = *state.free.last().ok_or(ContextError::Full)?;
        let generation = state.generation()?;
        let _ = state.free.pop();
        let handle = ContextHandle {
            registry_id: self.id,
            slot,
            generation,
        };
        state.slots[slot as usize] = Some(VariableContext {
            handle,
            owner_id: self.owner_id,
            scope_id: self.scope_id,
            metadata,
        });
        Ok(handle)
    }

    pub fn snapshot(&self, handle: ContextHandle) -> Result<VariableContext, ContextError> {
        self.check_registry(handle)?;
        self.state
            .read()
            .map_err(|_| ContextError::Poisoned)?
            .get(handle)
    }

    /// Compare-and-replace against the expected generation. Exactly one
    /// concurrent writer using the same handle can succeed.
    pub fn update(
        &self,
        expected: ContextHandle,
        metadata: ContextMetadata,
    ) -> Result<ContextHandle, ContextError> {
        self.check_registry(expected)?;
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        let mut entry = state.get(expected)?;
        entry.handle.generation = state.generation()?;
        entry.metadata = metadata;
        state.slots[expected.slot as usize] = Some(entry);
        Ok(entry.handle)
    }

    /// Release a slot only if the supplied generation is still current.
    pub fn remove(&self, expected: ContextHandle) -> Result<VariableContext, ContextError> {
        self.check_registry(expected)?;
        let mut state = self.state.write().map_err(|_| ContextError::Poisoned)?;
        let entry = state.get(expected)?;
        state.slots[expected.slot as usize] = None;
        state.free.push(expected.slot);
        Ok(entry)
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
                                assert_eq!(
                                    snapshot.metadata,
                                    metadata(snapshot.metadata.type_id)
                                );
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
