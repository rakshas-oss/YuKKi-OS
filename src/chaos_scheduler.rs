//! Optional, thread-local Lorenz tie-break signal for scheduling boundaries.
//!
//! This is deliberately not an execution accelerator or a load estimator.
//! The scheduler first ranks lanes using measured queue pressure and capacity;
//! this signal only selects among exact ties. Each OS thread owns independent
//! Lorenz state and a one-time rotation seed; the legacy global frame engine
//! is never touched.

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

// Allocate one stable rotation per worker thread. This avoids a contended
// atomic increment on every scheduling tie.
static NEXT_THREAD_ROTATION: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
struct ChaosSchedulerState {
    x: f64,
    y: f64,
    z: f64,
    sigma: f64,
    rho: f64,
    beta: f64,
}

extern "C" {
    fn chaos_scheduler_state_init(state: *mut ChaosSchedulerState);
    fn chaos_scheduler_tiebreak(state: *mut ChaosSchedulerState) -> f64;
    fn chaos_engine_state_reseed(
        state: *mut ChaosSchedulerState,
        sigma: f64,
        rho: f64,
        beta: f64,
        x0: f64,
        y0: f64,
        z0: f64,
    ) -> i32;
}

/// Versioned numeric state used by scheduler checkpoints.
///
/// These are named numeric fields, not a dump of the C struct's memory layout.
/// A checkpoint can therefore be encoded with Serde without depending on
/// platform byte order or C alignment.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosSchedulerStateSnapshot {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub sigma: f64,
    pub rho: f64,
    pub beta: f64,
}

/// Checkpoint for replaying an explicitly owned Chaos Engine scheduler stream.
///
/// The candidate-count sequence is supplied by the caller and is not stored
/// here. Replaying the same sequence from the same checkpoint reproduces the
/// same tie indices within the same floating-point execution environment.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosSchedulerCheckpoint {
    pub version: u32,
    pub rotation_seed: u64,
    pub state: ChaosSchedulerStateSnapshot,
}

pub const CHAOS_SCHEDULER_CHECKPOINT_VERSION: u32 = 1;

/// Errors returned when restoring a scheduler checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosSchedulerRestoreError {
    UnsupportedVersion,
    InvalidState,
}

impl std::fmt::Display for ChaosSchedulerRestoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion => {
                formatter.write_str("unsupported Chaos Scheduler checkpoint version")
            }
            Self::InvalidState => formatter.write_str("invalid Chaos Scheduler checkpoint state"),
        }
    }
}

impl std::error::Error for ChaosSchedulerRestoreError {}

/// Caller-owned deterministic Chaos Engine state for scheduler tie-breaking.
///
/// This explicit context is suitable for worker-owned scheduling streams,
/// test fixtures, and checkpoint/replay. It is independent of the default
/// thread-local wrapper and requires no heap allocation, locks, or atomics.
#[derive(Clone, Copy, Debug)]
pub struct ChaosSchedulerContext {
    state: ChaosSchedulerState,
    rotation_seed: u64,
}

impl ChaosSchedulerContext {
    /// Create an independent scheduler stream with a stable caller-selected seed.
    pub fn new(rotation_seed: u64) -> Self {
        let mut state = ChaosSchedulerState {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            sigma: 0.0,
            rho: 0.0,
            beta: 0.0,
        };
        // The C initializer writes only to this caller-owned state value.
        unsafe {
            chaos_scheduler_state_init(&mut state);
        }
        Self {
            state,
            rotation_seed,
        }
    }

    /// Return a versioned, field-based checkpoint for explicit serialization.
    pub fn checkpoint(&self) -> ChaosSchedulerCheckpoint {
        ChaosSchedulerCheckpoint {
            version: CHAOS_SCHEDULER_CHECKPOINT_VERSION,
            rotation_seed: self.rotation_seed,
            state: ChaosSchedulerStateSnapshot {
                x: self.state.x,
                y: self.state.y,
                z: self.state.z,
                sigma: self.state.sigma,
                rho: self.state.rho,
                beta: self.state.beta,
            },
        }
    }

    /// Restore a checkpoint after validating its version and all numeric state.
    ///
    /// Validation occurs in the C engine before a context is returned. Invalid
    /// input never produces a partially initialized scheduler context.
    pub fn restore(
        checkpoint: &ChaosSchedulerCheckpoint,
    ) -> Result<Self, ChaosSchedulerRestoreError> {
        if checkpoint.version != CHAOS_SCHEDULER_CHECKPOINT_VERSION {
            return Err(ChaosSchedulerRestoreError::UnsupportedVersion);
        }

        let mut state = ChaosSchedulerState {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            sigma: 0.0,
            rho: 0.0,
            beta: 0.0,
        };
        let status = unsafe {
            chaos_engine_state_reseed(
                &mut state,
                checkpoint.state.sigma,
                checkpoint.state.rho,
                checkpoint.state.beta,
                checkpoint.state.x,
                checkpoint.state.y,
                checkpoint.state.z,
            )
        };
        if status != 0 {
            return Err(ChaosSchedulerRestoreError::InvalidState);
        }

        Ok(Self {
            state,
            rotation_seed: checkpoint.rotation_seed,
        })
    }

    /// Return a bounded tie index. A single candidate costs nothing and does
    /// not advance this context's attractor.
    pub fn next_tie_index(&mut self, candidate_count: usize) -> usize {
        if candidate_count <= 1 {
            return 0;
        }

        // The C routine is reentrant and receives only this context's state.
        let signal = unsafe { chaos_scheduler_tiebreak(&mut self.state) };
        let rotation = (self.rotation_seed % candidate_count as u64) as usize;
        if !signal.is_finite() {
            return rotation;
        }
        let unit = (signal.clamp(-1.0, 1.0) + 1.0) * 0.5;
        let chaos_offset = ((unit * candidate_count as f64) as usize).min(candidate_count - 1);
        (rotation + chaos_offset) % candidate_count
    }
}

/// Version of the opt-in replay trace envelope and event contract.
pub const CHAOS_SCHEDULER_REPLAY_TRACE_VERSION: u32 = 1;
/// Hard cap for caller-owned replay traces. Normal scheduling never allocates
/// or consults this trace; the cap applies only to explicit recording.
pub const CHAOS_SCHEDULER_MAX_REPLAY_EVENTS: usize = 1_000_000;

/// One externally observed admission decision input and its recorded result.
/// The observation fingerprint is supplied by the caller from a canonical
/// representation of the ranked lanes/load/capacity observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosSchedulerReplayEvent {
    pub candidate_count: u64,
    pub observation_fingerprint: u64,
    pub selected_index: u64,
}

/// Serializable, opt-in logical replay trace. The topology fingerprint is
/// caller-defined and must be computed from a canonical, versioned topology
/// representation (not raw platform structs or pointer values).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosSchedulerReplayTrace {
    pub version: u32,
    pub topology_fingerprint: u64,
    pub initial_checkpoint: ChaosSchedulerCheckpoint,
    pub events: Vec<ChaosSchedulerReplayEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosSchedulerReplayError {
    UnsupportedVersion,
    InvalidCheckpoint,
    TopologyMismatch,
    TooManyEvents,
    AllocationFailed,
    TraceExhausted,
    CandidateCountMismatch,
    ObservationMismatch,
    DecisionMismatch,
}

impl std::fmt::Display for ChaosSchedulerReplayError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedVersion => "unsupported Chaos Scheduler replay trace version",
            Self::InvalidCheckpoint => "invalid Chaos Scheduler replay checkpoint",
            Self::TopologyMismatch => "Chaos Scheduler replay topology mismatch",
            Self::TooManyEvents => "Chaos Scheduler replay event limit exceeded",
            Self::AllocationFailed => "unable to reserve Chaos Scheduler replay event",
            Self::TraceExhausted => "Chaos Scheduler replay trace is exhausted",
            Self::CandidateCountMismatch => "Chaos Scheduler replay candidate count mismatch",
            Self::ObservationMismatch => "Chaos Scheduler replay observation mismatch",
            Self::DecisionMismatch => "Chaos Scheduler replay decision mismatch",
        })
    }
}
impl std::error::Error for ChaosSchedulerReplayError {}

impl ChaosSchedulerReplayTrace {
    /// Start a bounded caller-owned recording stream from the context's current
    /// state. This operation is opt-in and may allocate only as events are added.
    pub fn new(context: &ChaosSchedulerContext, topology_fingerprint: u64) -> Self {
        Self {
            version: CHAOS_SCHEDULER_REPLAY_TRACE_VERSION,
            topology_fingerprint,
            initial_checkpoint: context.checkpoint(),
            events: Vec::new(),
        }
    }

    /// Record one tie decision and its caller-supplied external observations.
    pub fn record_next(
        &mut self,
        context: &mut ChaosSchedulerContext,
        candidate_count: usize,
        observation_fingerprint: u64,
    ) -> Result<usize, ChaosSchedulerReplayError> {
        if self.version != CHAOS_SCHEDULER_REPLAY_TRACE_VERSION {
            return Err(ChaosSchedulerReplayError::UnsupportedVersion);
        }
        if self.events.len() >= CHAOS_SCHEDULER_MAX_REPLAY_EVENTS {
            return Err(ChaosSchedulerReplayError::TooManyEvents);
        }
        let candidate_count_u64 = u64::try_from(candidate_count)
            .map_err(|_| ChaosSchedulerReplayError::CandidateCountMismatch)?;
        self.events
            .try_reserve(1)
            .map_err(|_| ChaosSchedulerReplayError::AllocationFailed)?;
        let selected = context.next_tie_index(candidate_count);
        self.events.push(ChaosSchedulerReplayEvent {
            candidate_count: candidate_count_u64,
            observation_fingerprint,
            selected_index: selected as u64,
        });
        Ok(selected)
    }

    /// Validate the trace envelope and create an isolated replay cursor.
    pub fn begin_replay(
        &self,
        topology_fingerprint: u64,
    ) -> Result<ChaosSchedulerReplayCursor, ChaosSchedulerReplayError> {
        if self.version != CHAOS_SCHEDULER_REPLAY_TRACE_VERSION {
            return Err(ChaosSchedulerReplayError::UnsupportedVersion);
        }
        if self.events.len() > CHAOS_SCHEDULER_MAX_REPLAY_EVENTS {
            return Err(ChaosSchedulerReplayError::TooManyEvents);
        }
        if topology_fingerprint != self.topology_fingerprint {
            return Err(ChaosSchedulerReplayError::TopologyMismatch);
        }
        let context = ChaosSchedulerContext::restore(&self.initial_checkpoint)
            .map_err(|_| ChaosSchedulerReplayError::InvalidCheckpoint)?;
        Ok(ChaosSchedulerReplayCursor { context, cursor: 0 })
    }
}

/// Isolated replay cursor. Failed event validation does not advance the cursor
/// or mutate the underlying Lorenz state.
pub struct ChaosSchedulerReplayCursor {
    context: ChaosSchedulerContext,
    cursor: usize,
}

impl ChaosSchedulerReplayCursor {
    pub fn position(&self) -> usize {
        self.cursor
    }

    pub fn replay_next(
        &mut self,
        trace: &ChaosSchedulerReplayTrace,
        topology_fingerprint: u64,
        candidate_count: usize,
        observation_fingerprint: u64,
    ) -> Result<usize, ChaosSchedulerReplayError> {
        if trace.version != CHAOS_SCHEDULER_REPLAY_TRACE_VERSION {
            return Err(ChaosSchedulerReplayError::UnsupportedVersion);
        }
        if topology_fingerprint != trace.topology_fingerprint {
            return Err(ChaosSchedulerReplayError::TopologyMismatch);
        }
        let event = trace
            .events
            .get(self.cursor)
            .ok_or(ChaosSchedulerReplayError::TraceExhausted)?;
        if u64::try_from(candidate_count).ok() != Some(event.candidate_count) {
            return Err(ChaosSchedulerReplayError::CandidateCountMismatch);
        }
        if observation_fingerprint != event.observation_fingerprint {
            return Err(ChaosSchedulerReplayError::ObservationMismatch);
        }
        // Stage the state transition. A mismatch leaves the cursor reusable
        // for diagnosis or retry with the correct external observation.
        let mut staged = self.context;
        let selected = staged.next_tie_index(candidate_count);
        if selected as u64 != event.selected_index {
            return Err(ChaosSchedulerReplayError::DecisionMismatch);
        }
        self.context = staged;
        self.cursor += 1;
        Ok(selected)
    }
}

thread_local! {
    static STATE: RefCell<Option<ChaosSchedulerContext>> = const { RefCell::new(None) };
}

/// Return a bounded per-thread tie index for the existing scheduler API.
///
/// The legacy wrapper remains lazy and disabled consumers never call it.
/// Its state and one-time seed are kept in thread-local storage.
pub fn next_tie_index(candidate_count: usize) -> usize {
    if candidate_count <= 1 {
        return 0;
    }

    STATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            let seed = NEXT_THREAD_ROTATION.fetch_add(1, Ordering::Relaxed) as u64;
            *slot = Some(ChaosSchedulerContext::new(seed));
        }
        slot.as_mut()
            .map(|context| context.next_tie_index(candidate_count))
            .unwrap_or(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lorenz_signal_is_deterministic_bounded_and_recovers_invalid_state() {
        let mut left = ChaosSchedulerState {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            sigma: 0.0,
            rho: 0.0,
            beta: 0.0,
        };
        let mut right = ChaosSchedulerState {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            sigma: 0.0,
            rho: 0.0,
            beta: 0.0,
        };
        unsafe {
            chaos_scheduler_state_init(&mut left);
            chaos_scheduler_state_init(&mut right);
        }
        for _ in 0..100_000 {
            let a = unsafe { chaos_scheduler_tiebreak(&mut left) };
            let b = unsafe { chaos_scheduler_tiebreak(&mut right) };
            assert!(a.is_finite() && (-1.0..=1.0).contains(&a));
            assert_eq!(a, b, "equal initial states must evolve identically");
            assert!(left.x.is_finite() && left.y.is_finite() && left.z.is_finite());
            assert!(left.x.abs() <= 1.0e6 && left.y.abs() <= 1.0e6 && left.z.abs() <= 1.0e6);
        }
    }

    #[test]
    fn lorenz_signal_resets_non_finite_parameters() {
        let mut state = ChaosSchedulerState {
            x: 1.0,
            y: 2.0,
            z: 3.0,
            sigma: f64::INFINITY,
            rho: 28.0,
            beta: 8.0,
        };
        let signal = unsafe { chaos_scheduler_tiebreak(&mut state) };
        assert!(signal.is_finite() && (-1.0..=1.0).contains(&signal));
        assert_eq!(state.sigma, 10.0);
        assert_eq!(state.rho, 28.0);
        assert_eq!(state.beta, 8.33333333333);
    }

    #[test]
    fn tie_index_is_bounded_and_single_candidate_is_zero() {
        assert_eq!(next_tie_index(0), 0);
        assert_eq!(next_tie_index(1), 0);
        for count in 2..32 {
            assert!(next_tie_index(count) < count);
        }
    }

    #[test]
    fn independent_threads_have_valid_tie_indices() {
        let threads: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(|| (0..64).all(|_| next_tie_index(7) < 7)))
            .collect();
        assert!(threads.into_iter().all(|thread| thread.join().unwrap()));
    }

    #[test]
    fn caller_owned_contexts_with_same_seed_replay_identically() {
        let mut left = ChaosSchedulerContext::new(0xC0FFEE);
        let mut right = ChaosSchedulerContext::new(0xC0FFEE);
        for index in 0..10_000 {
            let count = 2 + index % 15;
            assert_eq!(left.next_tie_index(count), right.next_tie_index(count));
        }
    }

    #[test]
    fn caller_owned_context_checkpoint_roundtrips_and_replays() {
        let mut uninterrupted = ChaosSchedulerContext::new(0x5EED_1234);
        for index in 0..257 {
            let count = 2 + index % 11;
            let _ = uninterrupted.next_tie_index(count);
        }

        let checkpoint = uninterrupted.checkpoint();
        let encoded = serde_json::to_vec(&checkpoint).expect("checkpoint serializes");
        let decoded: ChaosSchedulerCheckpoint =
            serde_json::from_slice(&encoded).expect("checkpoint deserializes");
        let mut resumed =
            ChaosSchedulerContext::restore(&decoded).expect("valid checkpoint restores");

        for index in 0..2_048 {
            let count = 2 + (index * 7) % 13;
            assert_eq!(
                uninterrupted.next_tie_index(count),
                resumed.next_tie_index(count),
                "restored context must continue the same tie sequence"
            );
        }
    }

    #[test]
    fn caller_owned_context_rejects_invalid_checkpoints() {
        let mut context = ChaosSchedulerContext::new(17);
        let checkpoint = context.checkpoint();

        let mut unsupported = checkpoint;
        unsupported.version += 1;
        assert_eq!(
            ChaosSchedulerContext::restore(&unsupported).unwrap_err(),
            ChaosSchedulerRestoreError::UnsupportedVersion
        );

        let mut invalid_state = checkpoint;
        invalid_state.state.x = f64::NAN;
        assert_eq!(
            ChaosSchedulerContext::restore(&invalid_state).unwrap_err(),
            ChaosSchedulerRestoreError::InvalidState
        );

        // Failed restores do not mutate the live caller-owned context.
        assert_eq!(context.checkpoint(), checkpoint);
        assert!(context.next_tie_index(4) < 4);
    }

    #[test]
    fn zero_or_one_candidate_does_not_advance_caller_owned_context() {
        let mut context = ChaosSchedulerContext::new(9);
        let before = context.checkpoint();
        assert_eq!(context.next_tie_index(0), 0);
        assert_eq!(context.next_tie_index(1), 0);
        assert_eq!(context.checkpoint(), before);
    }
    #[test]
    fn replay_trace_roundtrip_reproduces_decisions_and_cursor() {
        let mut recording_context = ChaosSchedulerContext::new(0xA11CE);
        let mut trace = ChaosSchedulerReplayTrace::new(&recording_context, 0x544F_504F);
        let observations: Vec<_> = (0..128)
            .map(|index| (2 + index % 7, 0x9000 + index as u64))
            .collect();
        let recorded: Vec<_> = observations
            .iter()
            .map(|(count, fingerprint)| {
                trace
                    .record_next(&mut recording_context, *count, *fingerprint)
                    .unwrap()
            })
            .collect();

        let encoded = serde_json::to_vec(&trace).unwrap();
        let decoded: ChaosSchedulerReplayTrace = serde_json::from_slice(&encoded).unwrap();
        let mut replay = decoded.begin_replay(0x544F_504F).unwrap();
        for ((count, fingerprint), expected) in observations.iter().zip(recorded) {
            assert_eq!(
                replay.replay_next(&decoded, 0x544F_504F, *count, *fingerprint),
                Ok(expected)
            );
        }
        assert_eq!(replay.position(), observations.len());
        assert_eq!(
            replay.replay_next(&decoded, 0x544F_504F, 2, 0),
            Err(ChaosSchedulerReplayError::TraceExhausted)
        );
    }

    #[test]
    fn replay_rejects_topology_candidate_and_observation_drift_transactionally() {
        let mut context = ChaosSchedulerContext::new(77);
        let mut trace = ChaosSchedulerReplayTrace::new(&context, 0x1111);
        trace.record_next(&mut context, 4, 0xAAAA).unwrap();
        trace.record_next(&mut context, 3, 0xBBBB).unwrap();

        assert!(matches!(
            trace.begin_replay(0x2222),
            Err(ChaosSchedulerReplayError::TopologyMismatch)
        ));
        let mut replay = trace.begin_replay(0x1111).unwrap();
        assert_eq!(
            replay.replay_next(&trace, 0x1111, 5, 0xAAAA),
            Err(ChaosSchedulerReplayError::CandidateCountMismatch)
        );
        assert_eq!(replay.position(), 0);
        assert_eq!(
            replay.replay_next(&trace, 0x1111, 4, 0xCCCC),
            Err(ChaosSchedulerReplayError::ObservationMismatch)
        );
        assert_eq!(replay.position(), 0);
        assert!(replay.replay_next(&trace, 0x1111, 4, 0xAAAA).is_ok());
        assert_eq!(replay.position(), 1);
    }

    #[test]
    fn replay_detects_reordered_events_and_unsupported_trace_versions() {
        let mut context = ChaosSchedulerContext::new(19);
        let mut trace = ChaosSchedulerReplayTrace::new(&context, 42);
        trace.record_next(&mut context, 2, 100).unwrap();
        trace.record_next(&mut context, 7, 200).unwrap();

        let mut reordered = trace.clone();
        reordered.events.swap(0, 1);
        let mut replay = reordered.begin_replay(42).unwrap();
        assert_eq!(
            replay.replay_next(&reordered, 42, 2, 100),
            Err(ChaosSchedulerReplayError::CandidateCountMismatch)
        );
        assert_eq!(replay.position(), 0);

        let mut unsupported = trace;
        unsupported.version += 1;
        assert!(matches!(
            unsupported.begin_replay(42),
            Err(ChaosSchedulerReplayError::UnsupportedVersion)
        ));
    }

    #[test]
    fn replay_rejects_truncated_and_malformed_serialized_traces() {
        let mut context = ChaosSchedulerContext::new(23);
        let mut trace = ChaosSchedulerReplayTrace::new(&context, 7);
        trace.record_next(&mut context, 3, 99).unwrap();
        let mut encoded = serde_json::to_vec(&trace).unwrap();
        encoded.truncate(encoded.len() / 2);
        assert!(serde_json::from_slice::<ChaosSchedulerReplayTrace>(&encoded).is_err());

        let mut invalid = trace;
        invalid.initial_checkpoint.state.x = f64::NAN;
        let decoded = invalid.begin_replay(7);
        assert!(matches!(
            decoded,
            Err(ChaosSchedulerReplayError::InvalidCheckpoint)
        ));
    }
}
