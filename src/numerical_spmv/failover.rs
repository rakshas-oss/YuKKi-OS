// SPDX-License-Identifier: GPL-3.0-only
//! Explicitly admitted, single-use standby workers for the stateless FP64 path.

use super::{
    partition_reservation, valid_node, DistributedEigenJob, LanczosCheckpoint, NumericalEigenpair,
    NumericalError, NumericalSolveOptions, PartitionPlan, PredictivePlanner,
    PredictiveReadinessSummary, PredictiveRecoveryUse, RecoveryDecisionMode,
    RecoveryEnvironmentDecision, RecoveryRanker, RowPartition, WorkerOffer, MAX_DISTRIBUTED_NODES,
};

/// Primary offers retain their canonical row boundaries. Standbys are additional
/// authorized FP64 workers and do not participate in initial planning.
pub struct NumericalContinuityOptions<'a> {
    pub solve: NumericalSolveOptions,
    pub checkpoint: Option<LanczosCheckpoint<'a>>,
    pub standbys: &'a [WorkerOffer],
}

/// A replacement actually selected during this invocation. Round is zero-based.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NumericalFailover {
    pub round: u32,
    pub partition_id: u16,
    pub unavailable_node: String,
    pub replacement_node: String,
    pub new_attempt: uuid::Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<RecoveryEnvironmentDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prediction: Option<PredictiveRecoveryUse>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NumericalContinuityResult {
    pub eigenpair: NumericalEigenpair,
    pub failovers: Vec<NumericalFailover>,
    pub predictive_readiness: Option<PredictiveReadinessSummary>,
}

pub(super) struct Standby {
    pub(super) node: String,
    pub(super) eligible: Vec<bool>,
    pub(super) used: bool,
}

pub(super) struct FailoverState {
    active: Vec<String>,
    standbys: Vec<Standby>,
    reservations: Vec<u64>,
    pub(super) events: Vec<NumericalFailover>,
}

impl FailoverState {
    pub(super) fn admit(
        job: &DistributedEigenJob,
        plan: &PartitionPlan,
        offers: &[WorkerOffer],
        coordinator: u64,
        accelerator: bool,
    ) -> Result<Self, NumericalError> {
        if offers.len() > MAX_DISTRIBUTED_NODES - plan.partitions.len()
            || offers.iter().any(|offer| {
                !valid_node(&offer.node_id)
                    || offer.max_rows == 0
                    || offer.max_nonzeros == 0
                    || offer.max_workspace_bytes == 0
                    || offer.compute_weight == 0
                    || plan.partitions.iter().any(|p| p.node_id == offer.node_id)
            })
        {
            return Err(NumericalError::InvalidConfiguration);
        }
        let mut ordered: Vec<_> = offers.iter().collect();
        ordered.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        if ordered
            .windows(2)
            .any(|pair| pair[0].node_id == pair[1].node_id)
        {
            return Err(NumericalError::InvalidConfiguration);
        }

        let reservations: Vec<u64> = plan
            .partitions
            .iter()
            .map(|partition| {
                partition_reservation(partition, plan.rows, accelerator)
                    .map(|(reserved, _)| reserved)
            })
            .collect::<Result<_, _>>()?;
        let mut total = coordinator;
        for &reserved in &reservations {
            total = total.checked_add(reserved).ok_or(NumericalError::Budget)?;
        }
        let mut standbys = Vec::with_capacity(ordered.len());
        for offer in ordered {
            let mut eligible = Vec::with_capacity(plan.partitions.len());
            let mut maximum = 0;
            for (partition, &reserved) in plan.partitions.iter().zip(&reservations) {
                let fits = partition.rows() <= offer.max_rows
                    && partition.nonzeros() <= offer.max_nonzeros
                    && reserved <= offer.max_workspace_bytes
                    && reserved <= job.max_workspace_bytes_per_node;
                eligible.push(fits);
                if fits {
                    maximum = maximum.max(reserved);
                }
            }
            // Reject unused/incompatible capacity declarations before dispatch.
            if maximum == 0 {
                return Err(NumericalError::Budget);
            }
            // Reserve the largest possible assignment for each standby, even
            // before a refusal. A standby cannot own two partitions.
            total = total.checked_add(maximum).ok_or(NumericalError::Budget)?;
            standbys.push(Standby {
                node: offer.node_id.clone(),
                eligible,
                used: false,
            });
        }
        if total > job.max_total_workspace_bytes {
            return Err(NumericalError::Budget);
        }
        Ok(Self {
            active: plan.partitions.iter().map(|p| p.node_id.clone()).collect(),
            standbys,
            reservations,
            events: Vec::with_capacity(offers.len()),
        })
    }

    pub(super) fn node(&self, index: usize) -> &str {
        &self.active[index]
    }

    pub(super) fn prepare_prediction(
        &self,
        round: u32,
        predictor: &mut PredictivePlanner<'_>,
        remaining: std::time::Duration,
    ) {
        predictor.prepare(
            round,
            &self.active,
            &self.standbys,
            &self.reservations,
            remaining,
        );
    }

    pub(super) fn replace(
        &mut self,
        index: usize,
        partition: &RowPartition,
        round: u32,
        new_attempt: uuid::Uuid,
        ranker: Option<&mut RecoveryRanker<'_>>,
        mut predictor: Option<&mut PredictivePlanner<'_>>,
    ) -> Result<(), NumericalError> {
        let preference = predictor.as_ref().and_then(|p| p.preference(index, round));
        let (selection, environment) = if let Some(ranker) = ranker {
            let mut eligible = [(0, ""); MAX_DISTRIBUTED_NODES];
            let mut count = 0;
            for (candidate_index, standby) in self.standbys.iter().enumerate() {
                if !standby.used && standby.eligible[index] {
                    eligible[count] = (candidate_index, standby.node.as_str());
                    count += 1;
                }
            }
            let (selection, decision) = ranker
                .select(
                    &eligible[..count],
                    &self.active[index],
                    self.reservations[index],
                    preference,
                )
                .ok_or(NumericalError::RecoveryExhausted)?;
            (selection, Some(decision))
        } else {
            let selection = self
                .standbys
                .iter()
                .position(|s| !s.used && s.eligible[index])
                .ok_or(NumericalError::RecoveryExhausted)?;
            (selection, None)
        };
        let used_prediction = environment
            .as_ref()
            .is_some_and(|decision| decision.mode == RecoveryDecisionMode::PredictionPrepared);
        let prediction = predictor
            .as_mut()
            .and_then(|p| p.finish_replacement(index, preference.is_some(), used_prediction));
        let replacement = &mut self.standbys[selection];
        replacement.used = true;
        let unavailable_node = std::mem::replace(&mut self.active[index], replacement.node.clone());
        self.events.push(NumericalFailover {
            round,
            partition_id: partition.partition_id,
            unavailable_node,
            replacement_node: replacement.node.clone(),
            new_attempt,
            environment,
            prediction,
        });
        Ok(())
    }
}
