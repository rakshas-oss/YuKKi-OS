//! Optional bounded recovery for an empty conditional scheduling candidate set.
//!
//! This is an explicit slow-path utility. It does not alter ordinary eligibility,
//! dispatch, measured ranking, or the default Chaos tie-break path.

use crate::chaos_scheduler::ChaosSchedulerContext;

pub const CHAOS_PRUNING_MAX_CANDIDATES: usize = 256;
pub const CHAOS_PRUNING_MAX_ROUNDS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneDecision {
    Eligible,
    FallbackEligible,
    Defer,
    HardReject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Selected {
        candidate_index: usize,
        fallback: bool,
    },
    Deferred,
    NoFeasibleSchedule,
    InvalidInput,
}

/// Re-evaluate candidates in bounded Chaos-permuted rounds after ordinary
/// conditional pruning has no immediately selectable result.
///
/// The callback must enforce hard policy and resource checks on every visit.
/// Unknown candidates are never treated as rejected. Each round visits every
/// candidate at most once. Fallback candidates are held until all rounds finish.
/// This opt-in path allocates and must not be inserted into a latency-sensitive
/// hot path without workload-specific benchmarking.
pub fn recover_with_bounded_permutations<T, F>(
    candidates: &[T],
    context: &mut ChaosSchedulerContext,
    max_rounds: usize,
    mut evaluate: F,
) -> RecoveryOutcome
where
    F: FnMut(&T) -> PruneDecision,
{
    if candidates.is_empty() || candidates.len() > CHAOS_PRUNING_MAX_CANDIDATES || max_rounds == 0 {
        return RecoveryOutcome::InvalidInput;
    }

    let rounds = max_rounds.min(CHAOS_PRUNING_MAX_ROUNDS);
    let mut fallback_candidate = None;
    let mut saw_deferred = false;

    for _ in 0..rounds {
        let mut remaining: Vec<usize> = (0..candidates.len()).collect();
        while !remaining.is_empty() {
            let selected = context.next_tie_index(remaining.len());
            let candidate_index = remaining.swap_remove(selected);
            match evaluate(&candidates[candidate_index]) {
                PruneDecision::Eligible => {
                    return RecoveryOutcome::Selected {
                        candidate_index,
                        fallback: false,
                    };
                }
                PruneDecision::FallbackEligible => {
                    fallback_candidate.get_or_insert(candidate_index);
                }
                PruneDecision::Defer => {
                    saw_deferred = true;
                }
                PruneDecision::HardReject => {}
            }
        }
    }

    if saw_deferred {
        RecoveryOutcome::Deferred
    } else if let Some(candidate_index) = fallback_candidate {
        RecoveryOutcome::Selected {
            candidate_index,
            fallback: true,
        }
    } else {
        RecoveryOutcome::NoFeasibleSchedule
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_eligible_candidate_after_permuting() {
        let mut context = ChaosSchedulerContext::new(0xBCA1);
        let candidates = [0, 1, 2, 3];
        let outcome =
            recover_with_bounded_permutations(&candidates, &mut context, 3, |candidate| {
                if *candidate == 2 {
                    PruneDecision::Eligible
                } else {
                    PruneDecision::HardReject
                }
            });
        assert!(matches!(
            outcome,
            RecoveryOutcome::Selected {
                candidate_index: 2,
                fallback: false
            }
        ));
    }

    #[test]
    fn fallback_is_not_selected_before_rounds_are_exhausted() {
        let mut context = ChaosSchedulerContext::new(17);
        let candidates = [10, 20];
        let mut evaluations = 0;
        let outcome = recover_with_bounded_permutations(&candidates, &mut context, 2, |_| {
            evaluations += 1;
            PruneDecision::FallbackEligible
        });
        assert_eq!(evaluations, 4);
        assert!(matches!(
            outcome,
            RecoveryOutcome::Selected { fallback: true, .. }
        ));
    }

    #[test]
    fn unknown_candidate_is_deferred_not_pruned() {
        let mut context = ChaosSchedulerContext::new(19);
        let candidates = [0, 1];
        let outcome =
            recover_with_bounded_permutations(&candidates, &mut context, 2, |candidate| {
                if *candidate == 0 {
                    PruneDecision::Defer
                } else {
                    PruneDecision::HardReject
                }
            });
        assert_eq!(outcome, RecoveryOutcome::Deferred);
    }

    #[test]
    fn all_hard_rejections_report_no_feasible_schedule() {
        let mut context = ChaosSchedulerContext::new(23);
        assert_eq!(
            recover_with_bounded_permutations(&[1, 2], &mut context, 2, |_| {
                PruneDecision::HardReject
            }),
            RecoveryOutcome::NoFeasibleSchedule
        );
    }

    #[test]
    fn validates_bounds_and_caps_round_count() {
        let mut context = ChaosSchedulerContext::new(29);
        assert_eq!(
            recover_with_bounded_permutations::<u8, _>(&[], &mut context, 1, |_| {
                PruneDecision::Eligible
            }),
            RecoveryOutcome::InvalidInput
        );
        assert_eq!(
            recover_with_bounded_permutations(&[1], &mut context, 0, |_| {
                PruneDecision::Eligible
            }),
            RecoveryOutcome::InvalidInput
        );
        assert_eq!(
            recover_with_bounded_permutations(&[1], &mut context, usize::MAX, |_| {
                PruneDecision::Eligible
            }),
            RecoveryOutcome::Selected {
                candidate_index: 0,
                fallback: false
            }
        );
    }
}
