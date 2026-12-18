//! Extensible, bounded case dispatch for optional scheduler pruning.
//!
//! Registration is a control-plane operation. Freeze the registry before sharing
//! it with scheduling workers. Evaluation is read-only and invokes only the
//! caller-supplied evaluator for the single highest-priority matching case.
//! This module classifies candidates; it does not admit or dispatch work.

use crate::chaos_pruning::PruneDecision;

pub const CHAOS_CASE_REGISTRY_MAX_CASES: usize = 128;
pub const CHAOS_CASE_MAX_MATCHES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WorkloadClass {
    General = 0,
    NumaBound = 1,
    Wasm = 2,
    Streaming = 3,
    Accelerator = 4,
    Distributed = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaseDescriptor {
    pub id: u32,
    pub priority: u16,
    pub workload_class: WorkloadClass,
    /// Required capability bits. All bits must be present on the candidate.
    pub required_capabilities: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaseInput {
    pub workload_class: WorkloadClass,
    pub available_capabilities: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseEvaluation {
    Eligible,
    FallbackEligible,
    Defer,
    HardReject,
}

impl From<CaseEvaluation> for PruneDecision {
    fn from(value: CaseEvaluation) -> Self {
        match value {
            CaseEvaluation::Eligible => Self::Eligible,
            CaseEvaluation::FallbackEligible => Self::FallbackEligible,
            CaseEvaluation::Defer => Self::Defer,
            CaseEvaluation::HardReject => Self::HardReject,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationError {
    Frozen,
    CapacityExceeded,
    DuplicateId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchOutcome {
    Matched { case_id: u32, decision: CaseEvaluation },
    Unmatched,
    Ambiguous,
    TooManyMatches,
}

#[derive(Debug, Default)]
pub struct CaseRegistry {
    cases: Vec<CaseDescriptor>,
    frozen: bool,
}

impl CaseRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a case before freeze. IDs are stable within a registry version.
    pub fn register(&mut self, descriptor: CaseDescriptor) -> Result<(), RegistrationError> {
        if self.frozen {
            return Err(RegistrationError::Frozen);
        }
        if self.cases.iter().any(|case| case.id == descriptor.id) {
            return Err(RegistrationError::DuplicateId);
        }
        if self.cases.len() >= CHAOS_CASE_REGISTRY_MAX_CASES {
            return Err(RegistrationError::CapacityExceeded);
        }
        self.cases.push(descriptor);
        Ok(())
    }

    /// Freeze registration before concurrent evaluation.
    pub fn freeze(&mut self) {
        self.cases.sort_unstable_by_key(|case| (std::cmp::Reverse(case.priority), case.id));
        self.frozen = true;
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub fn len(&self) -> usize {
        self.cases.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cases.is_empty()
    }

    /// Evaluate the unique highest-priority matching case.
    ///
    /// A case matches only when its workload class agrees and all required
    /// capability bits are present. More than the bounded match budget is
    /// reported explicitly. Equal highest priorities are ambiguous.
    pub fn evaluate<F>(&self, input: CaseInput, mut evaluator: F) -> DispatchOutcome
    where
        F: FnMut(&CaseDescriptor, CaseInput) -> CaseEvaluation,
    {
        if !self.frozen {
            return DispatchOutcome::Unmatched;
        }

        let mut selected: Option<&CaseDescriptor> = None;
        let mut match_count = 0usize;

        for case in &self.cases {
            if case.workload_class != input.workload_class
                || input.available_capabilities & case.required_capabilities
                    != case.required_capabilities
            {
                continue;
            }

            match_count += 1;
            if match_count > CHAOS_CASE_MAX_MATCHES {
                return DispatchOutcome::TooManyMatches;
            }

            match selected {
                None => selected = Some(case),
                Some(current) if case.priority > current.priority => selected = Some(case),
                Some(current) if case.priority == current.priority => {
                    return DispatchOutcome::Ambiguous;
                }
                Some(_) => {}
            }
        }

        match selected {
            Some(case) => DispatchOutcome::Matched {
                case_id: case.id,
                decision: evaluator(case, input),
            },
            None => DispatchOutcome::Unmatched,
        }
    }

    /// Adapter for the existing conditional-pruning decision model.
    ///
    /// Unknown or ambiguous dispatch is preserved as uncertainty, never
    /// converted into eligibility or a hard rejection.
    pub fn evaluate_for_pruning<F>(&self, input: CaseInput, evaluator: F) -> PruningDispatchOutcome
    where
        F: FnMut(&CaseDescriptor, CaseInput) -> CaseEvaluation,
    {
        match self.evaluate(input, evaluator) {
            DispatchOutcome::Matched { case_id, decision } => {
                PruningDispatchOutcome::Matched {
                    case_id,
                    decision: decision.into(),
                }
            }
            DispatchOutcome::Unmatched => PruningDispatchOutcome::Unmatched,
            DispatchOutcome::Ambiguous => PruningDispatchOutcome::Ambiguous,
            DispatchOutcome::TooManyMatches => PruningDispatchOutcome::TooManyMatches,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruningDispatchOutcome {
    Matched { case_id: u32, decision: PruneDecision },
    Unmatched,
    Ambiguous,
    TooManyMatches,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(id: u32, priority: u16, required_capabilities: u64) -> CaseDescriptor {
        CaseDescriptor {
            id,
            priority,
            workload_class: WorkloadClass::Accelerator,
            required_capabilities,
        }
    }

    fn input(capabilities: u64) -> CaseInput {
        CaseInput {
            workload_class: WorkloadClass::Accelerator,
            available_capabilities: capabilities,
        }
    }

    #[test]
    fn registry_requires_freeze_before_evaluation() {
        let mut registry = CaseRegistry::new();
        registry.register(descriptor(1, 10, 0)).unwrap();
        assert_eq!(registry.evaluate(input(0), |_, _| CaseEvaluation::Eligible), DispatchOutcome::Unmatched);
        registry.freeze();
        assert!(matches!(registry.evaluate(input(0), |_, _| CaseEvaluation::Eligible), DispatchOutcome::Matched { case_id: 1, .. }));
    }

    #[test]
    fn rejects_duplicate_ids_and_registration_after_freeze() {
        let mut registry = CaseRegistry::new();
        registry.register(descriptor(1, 10, 0)).unwrap();
        assert_eq!(registry.register(descriptor(1, 20, 0)), Err(RegistrationError::DuplicateId));
        registry.freeze();
        assert_eq!(registry.register(descriptor(2, 10, 0)), Err(RegistrationError::Frozen));
    }

    #[test]
    fn selects_highest_priority_matching_case() {
        let mut registry = CaseRegistry::new();
        registry.register(descriptor(1, 10, 0)).unwrap();
        registry.register(descriptor(2, 20, 0)).unwrap();
        registry.freeze();
        let result = registry.evaluate(input(0), |case, _| {
            if case.id == 2 { CaseEvaluation::Eligible } else { CaseEvaluation::HardReject }
        });
        assert_eq!(result, DispatchOutcome::Matched { case_id: 2, decision: CaseEvaluation::Eligible });
    }

    #[test]
    fn equal_highest_priority_is_ambiguous() {
        let mut registry = CaseRegistry::new();
        registry.register(descriptor(1, 10, 0)).unwrap();
        registry.register(descriptor(2, 10, 0)).unwrap();
        registry.freeze();
        assert_eq!(registry.evaluate(input(0), |_, _| CaseEvaluation::Eligible), DispatchOutcome::Ambiguous);
    }

    #[test]
    fn capability_requirements_filter_cases() {
        let mut registry = CaseRegistry::new();
        registry.register(descriptor(1, 10, 0b11)).unwrap();
        registry.freeze();
        assert_eq!(registry.evaluate(input(0b01), |_, _| CaseEvaluation::Eligible), DispatchOutcome::Unmatched);
        assert!(matches!(registry.evaluate(input(0b11), |_, _| CaseEvaluation::Eligible), DispatchOutcome::Matched { case_id: 1, .. }));
    }

    #[test]
    fn match_budget_is_enforced() {
        let mut registry = CaseRegistry::new();
        for id in 0..=CHAOS_CASE_MAX_MATCHES as u32 {
            registry.register(descriptor(id, 100 - id as u16, 0)).unwrap();
        }
        registry.freeze();
        assert_eq!(registry.evaluate(input(0), |_, _| CaseEvaluation::Eligible), DispatchOutcome::TooManyMatches);
    }

    #[test]
    fn pruning_adapter_preserves_unknown_as_unmatched() {
        let mut registry = CaseRegistry::new();
        registry.register(descriptor(1, 1, 0)).unwrap();
        registry.freeze();
        assert_eq!(registry.evaluate_for_pruning(input(0), |_, _| CaseEvaluation::Defer),
            PruningDispatchOutcome::Matched { case_id: 1, decision: PruneDecision::Defer });
        assert_eq!(registry.evaluate_for_pruning(
            CaseInput { workload_class: WorkloadClass::Wasm, available_capabilities: 0 },
            |_, _| CaseEvaluation::Eligible,
        ), PruningDispatchOutcome::Unmatched);
    }

    #[test]
    fn enforces_registry_capacity() {
        let mut registry = CaseRegistry::new();
        for id in 0..CHAOS_CASE_REGISTRY_MAX_CASES as u32 {
            registry.register(descriptor(id, 1, 0)).unwrap();
        }
        assert_eq!(registry.register(descriptor(999, 1, 0)), Err(RegistrationError::CapacityExceeded));
    }
}
