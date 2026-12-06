//! Optional, thread-local Lorenz tie-break signal for scheduling boundaries.
//!
//! This is deliberately not an execution accelerator or a load estimator.
//! The scheduler first ranks lanes using measured queue pressure and capacity;
//! this signal only selects among exact ties. Each OS thread owns independent
//! Lorenz state, so the legacy global frame engine is never touched.

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

// A cheap global rotation prevents identical per-thread initial attractor
// states from repeatedly favouring the same lane during warm-up.
static TIE_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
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
}

thread_local! {
    static STATE: RefCell<Option<ChaosSchedulerState>> = const { RefCell::new(None) };
}

/// Return a bounded tie index. A single candidate costs nothing and does not
/// advance the attractor. A failed/non-finite signal deterministically rotates.
pub fn next_tie_index(candidate_count: usize) -> usize {
    if candidate_count <= 1 {
        return 0;
    }

    STATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            let mut state = ChaosSchedulerState {
                x: 0.0,
                y: 0.0,
                z: 0.0,
                sigma: 0.0,
                rho: 0.0,
                beta: 0.0,
            };
            // The C initializer writes only to this thread-local owned value.
            unsafe {
                chaos_scheduler_state_init(&mut state);
            }
            *slot = Some(state);
        }

        let Some(state) = slot.as_mut() else {
            return 0;
        };
        // The C routine is reentrant and receives only this thread's state.
        let signal = unsafe { chaos_scheduler_tiebreak(state) };
        let rotation = TIE_SEQUENCE.fetch_add(1, Ordering::Relaxed) % candidate_count;
        if !signal.is_finite() {
            return rotation;
        }
        let unit = (signal.clamp(-1.0, 1.0) + 1.0) * 0.5;
        let chaos_offset = ((unit * candidate_count as f64) as usize).min(candidate_count - 1);
        (rotation + chaos_offset) % candidate_count
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            .map(|_| {
                std::thread::spawn(|| (0..64).all(|_| next_tie_index(7) < 7))
            })
            .collect();
        assert!(threads.into_iter().all(|thread| thread.join().unwrap()));
    }
}
