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

struct ThreadChaosState {
    state: ChaosSchedulerState,
    rotation_seed: usize,
}

thread_local! {
    static STATE: RefCell<Option<ThreadChaosState>> = const { RefCell::new(None) };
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
            *slot = Some(ThreadChaosState {
                state,
                rotation_seed: NEXT_THREAD_ROTATION.fetch_add(1, Ordering::Relaxed),
            });
        }

        let Some(worker) = slot.as_mut() else {
            return 0;
        };
        // The C routine is reentrant and receives only this thread's state.
        let signal = unsafe { chaos_scheduler_tiebreak(&mut worker.state) };
        let rotation = worker.rotation_seed % candidate_count;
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
            assert!(
                left.x.is_finite() && left.y.is_finite() && left.z.is_finite()
            );
            assert!(
                left.x.abs() <= 1.0e6 && left.y.abs() <= 1.0e6 && left.z.abs() <= 1.0e6
            );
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
}
