//! Bounded deterministic planning and scalar collectives for distributed Lanczos.
//!
//! This module is a control-plane/numerical coordination foundation. It does
//! not open sockets, transfer CSR/vector data, execute SpMV, or claim that a
//! multi-node eigensolver is complete. Workers execute local partitions through
//! an execution backend; this module validates ownership and combines scalar
//! contributions in a stable partition order.

use thiserror::Error;

pub const MAX_DISTRIBUTED_NODES: usize = 64;
pub const MAX_DISTRIBUTED_ROWS: usize = 1_000_000;
pub const MAX_DISTRIBUTED_NONZEROS: u64 = 16_000_000;
pub const MAX_DISTRIBUTED_LANCZOS_ITERATIONS: usize = 256;
pub const MAX_NODE_ID_BYTES: usize = 128;
const VECTOR_BYTES: u64 = 8;
const CSR_VALUE_INDEX_BYTES: u64 = 12;
const ROW_OFFSET_BYTES: u64 = 8;
const WORKSPACE_VECTOR_OVERHEAD: u64 = 3;

#[derive(Debug, Clone, PartialEq)]
pub struct DistributedEigenJob {
    pub job_id: String,
    pub matrix_digest_sha256: String,
    pub rows: usize,
    pub nonzeros: u64,
    pub symmetric: bool,
    pub max_iterations: usize,
    pub tolerance: f64,
    pub seed: u64,
    pub max_workspace_bytes_per_node: u64,
    pub max_total_workspace_bytes: u64,
}

impl DistributedEigenJob {
    pub fn validate(&self) -> Result<(), DistributedEigenError> {
        if self.job_id.is_empty() || self.job_id.len() > MAX_NODE_ID_BYTES {
            return Err(DistributedEigenError::InvalidJob);
        }
        if self.matrix_digest_sha256.len() != 64
            || !self
                .matrix_digest_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(DistributedEigenError::InvalidJob);
        }
        if self.rows == 0
            || self.rows > MAX_DISTRIBUTED_ROWS
            || self.nonzeros > MAX_DISTRIBUTED_NONZEROS
            || !self.symmetric
            || self.max_iterations == 0
            || self.max_iterations > MAX_DISTRIBUTED_LANCZOS_ITERATIONS
            || !self.tolerance.is_finite()
            || self.tolerance <= 0.0
            || self.tolerance >= 1.0
            || self.seed == 0
            || self.max_workspace_bytes_per_node == 0
            || self.max_total_workspace_bytes == 0
        {
            return Err(DistributedEigenError::InvalidJob);
        }
        Ok(())
    }
}

/// A worker's advertised admission envelope. compute_weight is a relative
/// row-allocation hint, not a benchmarked throughput guarantee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerOffer {
    pub node_id: String,
    pub max_rows: usize,
    pub max_nonzeros: u64,
    pub max_workspace_bytes: u64,
    pub compute_weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowPartition {
    pub partition_id: u16,
    pub node_id: String,
    pub row_start: usize,
    pub row_end: usize,
    pub nonzero_start: u64,
    pub nonzero_end: u64,
    pub workspace_bytes: u64,
}

impl RowPartition {
    pub fn rows(&self) -> usize {
        self.row_end - self.row_start
    }

    pub fn nonzeros(&self) -> u64 {
        self.nonzero_end - self.nonzero_start
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionPlan {
    pub job_id: String,
    pub matrix_digest_sha256: String,
    pub rows: usize,
    pub nonzeros: u64,
    pub partitions: Vec<RowPartition>,
    pub total_workspace_bytes: u64,
}

impl PartitionPlan {
    /// Build stable contiguous row ownership from CSR row offsets.
    ///
    /// Offers are sorted by node ID before weighted allocation. The resulting
    /// partition IDs and row boundaries therefore do not depend on offer
    /// arrival order. This is a deterministic planning policy, not Chaos Engine
    /// scheduling and not a physical NUMA/device-placement guarantee.
    pub fn build(
        job: &DistributedEigenJob,
        row_offsets: &[u64],
        offers: &[WorkerOffer],
    ) -> Result<Self, DistributedEigenError> {
        job.validate()?;
        if row_offsets.len() != job.rows + 1
            || row_offsets.first() != Some(&0)
            || row_offsets.last() != Some(&job.nonzeros)
            || row_offsets.windows(2).any(|pair| pair[0] > pair[1])
        {
            return Err(DistributedEigenError::InvalidCsrOffsets);
        }
        if offers.len() < 2 || offers.len() > MAX_DISTRIBUTED_NODES || offers.len() > job.rows {
            return Err(DistributedEigenError::InvalidWorkerOffers);
        }

        let mut ordered = offers.to_vec();
        ordered.sort_by(|left, right| left.node_id.cmp(&right.node_id));
        let mut previous_id: Option<&str> = None;
        for offer in &ordered {
            if offer.node_id.is_empty()
                || offer.node_id.len() > MAX_NODE_ID_BYTES
                || offer.max_rows == 0
                || offer.max_nonzeros == 0
                || offer.max_workspace_bytes == 0
                || offer.compute_weight == 0
                || previous_id == Some(offer.node_id.as_str())
            {
                return Err(DistributedEigenError::InvalidWorkerOffers);
            }
            previous_id = Some(&offer.node_id);
        }

        let total_weight: u128 = ordered
            .iter()
            .map(|offer| u128::from(offer.compute_weight))
            .sum();
        let mut remaining_weight = total_weight;
        let mut row_start = 0usize;
        let mut total_workspace_bytes = 0u64;
        let mut partitions = Vec::with_capacity(ordered.len());

        for (index, offer) in ordered.iter().enumerate() {
            let workers_left = ordered.len() - index;
            let rows_remaining = job.rows - row_start;
            let rows_reserved_for_later = workers_left - 1;
            let max_assignable = offer
                .max_rows
                .min(rows_remaining.saturating_sub(rows_reserved_for_later));
            let later_capacity = ordered[index + 1..]
                .iter()
                .fold(0usize, |total, later| total.saturating_add(later.max_rows));
            let min_assignable = rows_remaining.saturating_sub(later_capacity).max(1);
            if min_assignable > max_assignable {
                return Err(DistributedEigenError::WorkerCapacityExceeded);
            }

            let weighted_rows = if workers_left == 1 {
                rows_remaining
            } else {
                ((rows_remaining as u128 * u128::from(offer.compute_weight)) / remaining_weight)
                    as usize
            };
            let assigned_rows = weighted_rows.clamp(min_assignable, max_assignable);
            let row_end = row_start
                .checked_add(assigned_rows)
                .ok_or(DistributedEigenError::ArithmeticOverflow)?;
            let nonzero_start = row_offsets[row_start];
            let nonzero_end = row_offsets[row_end];
            let partition_nonzeros = nonzero_end - nonzero_start;

            let iteration_vectors = u64::try_from(job.max_iterations)
                .map_err(|_| DistributedEigenError::ArithmeticOverflow)?
                .checked_add(WORKSPACE_VECTOR_OVERHEAD)
                .ok_or(DistributedEigenError::ArithmeticOverflow)?;
            let krylov_bytes = u64::try_from(assigned_rows)
                .map_err(|_| DistributedEigenError::ArithmeticOverflow)?
                .checked_mul(iteration_vectors)
                .and_then(|value| value.checked_mul(VECTOR_BYTES))
                .ok_or(DistributedEigenError::ArithmeticOverflow)?;
            let matrix_bytes = partition_nonzeros
                .checked_mul(CSR_VALUE_INDEX_BYTES)
                .and_then(|value| {
                    u64::try_from(assigned_rows)
                        .ok()
                        .and_then(|rows| rows.checked_add(1))
                        .and_then(|rows| rows.checked_mul(ROW_OFFSET_BYTES))
                        .and_then(|offset_bytes| value.checked_add(offset_bytes))
                })
                .ok_or(DistributedEigenError::ArithmeticOverflow)?;
            let workspace_bytes = matrix_bytes
                .checked_add(krylov_bytes)
                .ok_or(DistributedEigenError::ArithmeticOverflow)?;

            if partition_nonzeros > offer.max_nonzeros
                || workspace_bytes > offer.max_workspace_bytes
                || workspace_bytes > job.max_workspace_bytes_per_node
            {
                return Err(DistributedEigenError::WorkerCapacityExceeded);
            }
            total_workspace_bytes = total_workspace_bytes
                .checked_add(workspace_bytes)
                .ok_or(DistributedEigenError::ArithmeticOverflow)?;
            if total_workspace_bytes > job.max_total_workspace_bytes {
                return Err(DistributedEigenError::WorkspaceLimitExceeded);
            }

            partitions.push(RowPartition {
                partition_id: u16::try_from(index)
                    .map_err(|_| DistributedEigenError::ArithmeticOverflow)?,
                node_id: offer.node_id.clone(),
                row_start,
                row_end,
                nonzero_start,
                nonzero_end,
                workspace_bytes,
            });
            row_start = row_end;
            remaining_weight -= u128::from(offer.compute_weight);
        }

        if row_start != job.rows {
            return Err(DistributedEigenError::WorkerCapacityExceeded);
        }

        Ok(Self {
            job_id: job.job_id.clone(),
            matrix_digest_sha256: job.matrix_digest_sha256.clone(),
            rows: job.rows,
            nonzeros: job.nonzeros,
            partitions,
            total_workspace_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReductionPhase {
    LanczosAlpha,
    Reorthogonalization { basis_index: u16, pass: u8 },
    ResidualNorm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReductionIdentity {
    pub job_id: String,
    pub iteration: u16,
    pub phase: ReductionPhase,
}

/// One bounded scalar all-reduce round. Results are accepted exactly once per
/// partition and summed in ascending partition ID order, independent of
/// network arrival order. A missing or duplicate contribution is an error.
#[derive(Debug, Clone)]
pub struct CollectiveRound {
    identity: ReductionIdentity,
    partials: Vec<Option<f64>>,
}

impl CollectiveRound {
    pub fn new(
        identity: ReductionIdentity,
        partition_count: usize,
    ) -> Result<Self, DistributedEigenError> {
        if identity.job_id.is_empty()
            || identity.job_id.len() > MAX_NODE_ID_BYTES
            || partition_count < 2
            || partition_count > MAX_DISTRIBUTED_NODES
        {
            return Err(DistributedEigenError::InvalidCollective);
        }
        Ok(Self {
            identity,
            partials: vec![None; partition_count],
        })
    }

    pub fn submit(
        &mut self,
        identity: &ReductionIdentity,
        partition_id: usize,
        partial: f64,
    ) -> Result<(), DistributedEigenError> {
        if identity != &self.identity || partition_id >= self.partials.len() {
            return Err(DistributedEigenError::CollectiveIdentityMismatch);
        }
        if !partial.is_finite() {
            return Err(DistributedEigenError::NonFiniteContribution);
        }
        let slot = &mut self.partials[partition_id];
        if slot.is_some() {
            return Err(DistributedEigenError::DuplicateContribution);
        }
        *slot = Some(partial);
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.partials.iter().all(Option::is_some)
    }

    /// Deterministic compensated sum in partition order.
    pub fn finish(&self) -> Result<f64, DistributedEigenError> {
        if !self.is_complete() {
            return Err(DistributedEigenError::CollectiveIncomplete);
        }
        let mut sum = 0.0;
        let mut compensation = 0.0;
        for partial in &self.partials {
            let value = partial.ok_or(DistributedEigenError::CollectiveIncomplete)?;
            let adjusted = value - compensation;
            let next = sum + adjusted;
            compensation = (next - sum) - adjusted;
            sum = next;
            if !sum.is_finite() {
                return Err(DistributedEigenError::NumericalOverflow);
            }
        }
        Ok(sum)
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DistributedEigenError {
    #[error("distributed eigen job descriptor is invalid")]
    InvalidJob,
    #[error("CSR row offsets do not match the job dimensions or are not monotonic")]
    InvalidCsrOffsets,
    #[error("worker offers are invalid, duplicated, or outside the node limit")]
    InvalidWorkerOffers,
    #[error("worker capacity cannot satisfy the requested partition and workspace")]
    WorkerCapacityExceeded,
    #[error("aggregate distributed workspace exceeds the job limit")]
    WorkspaceLimitExceeded,
    #[error("distributed planning arithmetic overflowed")]
    ArithmeticOverflow,
    #[error("collective identity or participant count is invalid")]
    InvalidCollective,
    #[error("collective contribution does not match the active round")]
    CollectiveIdentityMismatch,
    #[error("a partition submitted more than one contribution")]
    DuplicateContribution,
    #[error("collective round is missing one or more partition contributions")]
    CollectiveIncomplete,
    #[error("collective contribution is not finite")]
    NonFiniteContribution,
    #[error("collective reduction overflowed")]
    NumericalOverflow,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> DistributedEigenJob {
        DistributedEigenJob {
            job_id: "job-001".into(),
            matrix_digest_sha256: "a".repeat(64),
            rows: 8,
            nonzeros: 24,
            symmetric: true,
            max_iterations: 16,
            tolerance: 1.0e-10,
            seed: 7,
            max_workspace_bytes_per_node: 64 * 1024,
            max_total_workspace_bytes: 128 * 1024,
        }
    }

    fn offers() -> Vec<WorkerOffer> {
        vec![
            WorkerOffer {
                node_id: "node-b".into(),
                max_rows: 8,
                max_nonzeros: 24,
                max_workspace_bytes: 64 * 1024,
                compute_weight: 3,
            },
            WorkerOffer {
                node_id: "node-a".into(),
                max_rows: 8,
                max_nonzeros: 24,
                max_workspace_bytes: 64 * 1024,
                compute_weight: 1,
            },
        ]
    }

    #[test]
    fn partition_plan_is_stable_and_covers_csr_rows_once() {
        let offsets = [0, 2, 4, 6, 9, 12, 15, 19, 24];
        let first = PartitionPlan::build(&job(), &offsets, &offers()).unwrap();
        let mut reversed = offers();
        reversed.reverse();
        let second = PartitionPlan::build(&job(), &offsets, &reversed).unwrap();

        assert_eq!(first, second);
        assert_eq!(first.partitions[0].node_id, "node-a");
        assert_eq!(first.partitions.first().unwrap().row_start, 0);
        assert_eq!(first.partitions.last().unwrap().row_end, 8);
        for pair in first.partitions.windows(2) {
            assert_eq!(pair[0].row_end, pair[1].row_start);
            assert_eq!(pair[0].nonzero_end, pair[1].nonzero_start);
        }
        assert_eq!(
            first
                .partitions
                .iter()
                .map(RowPartition::rows)
                .sum::<usize>(),
            8
        );
        assert_eq!(
            first
                .partitions
                .iter()
                .map(RowPartition::nonzeros)
                .sum::<u64>(),
            24
        );
    }

    #[test]
    fn rejects_malformed_csr_offsets_and_duplicate_workers() {
        assert_eq!(
            PartitionPlan::build(&job(), &[0, 3, 2, 24, 24, 24, 24, 24, 24], &offers()),
            Err(DistributedEigenError::InvalidCsrOffsets)
        );
        let mut duplicate = offers();
        duplicate[1].node_id = duplicate[0].node_id.clone();
        assert_eq!(
            PartitionPlan::build(&job(), &[0, 2, 4, 6, 9, 12, 15, 19, 24], &duplicate),
            Err(DistributedEigenError::InvalidWorkerOffers)
        );
    }

    #[test]
    fn rejects_worker_and_aggregate_workspace_overcommit() {
        let mut limited = offers();
        limited[0].max_workspace_bytes = 1;
        assert_eq!(
            PartitionPlan::build(&job(), &[0, 2, 4, 6, 9, 12, 15, 19, 24], &limited),
            Err(DistributedEigenError::WorkerCapacityExceeded)
        );
        let mut constrained = job();
        constrained.max_total_workspace_bytes = 1;
        assert_eq!(
            PartitionPlan::build(&constrained, &[0, 2, 4, 6, 9, 12, 15, 19, 24], &offers()),
            Err(DistributedEigenError::WorkspaceLimitExceeded)
        );
    }

    fn identity() -> ReductionIdentity {
        ReductionIdentity {
            job_id: "job-001".into(),
            iteration: 3,
            phase: ReductionPhase::LanczosAlpha,
        }
    }

    #[test]
    fn collective_is_order_independent_and_uses_partition_order() {
        let round_id = identity();
        let mut first = CollectiveRound::new(round_id.clone(), 3).unwrap();
        first.submit(&round_id, 2, 3.0).unwrap();
        first.submit(&round_id, 0, 1.0e16).unwrap();
        first.submit(&round_id, 1, -1.0e16).unwrap();

        let mut second = CollectiveRound::new(round_id.clone(), 3).unwrap();
        second.submit(&round_id, 0, 1.0e16).unwrap();
        second.submit(&round_id, 1, -1.0e16).unwrap();
        second.submit(&round_id, 2, 3.0).unwrap();

        assert_eq!(first.finish().unwrap(), second.finish().unwrap());
        assert_eq!(first.finish().unwrap(), 3.0);
    }

    #[test]
    fn collective_rejects_duplicates_mismatches_nonfinite_and_missing_values() {
        let round_id = identity();
        let mut round = CollectiveRound::new(round_id.clone(), 2).unwrap();
        assert_eq!(
            round.finish(),
            Err(DistributedEigenError::CollectiveIncomplete)
        );
        round.submit(&round_id, 0, 1.0).unwrap();
        assert_eq!(
            round.submit(&round_id, 0, 1.0),
            Err(DistributedEigenError::DuplicateContribution)
        );
        let wrong_round = ReductionIdentity {
            iteration: 4,
            ..round_id.clone()
        };
        assert_eq!(
            round.submit(&wrong_round, 1, 2.0),
            Err(DistributedEigenError::CollectiveIdentityMismatch)
        );
        assert_eq!(
            round.submit(&round_id, 1, f64::NAN),
            Err(DistributedEigenError::NonFiniteContribution)
        );
        round.submit(&round_id, 1, 2.0).unwrap();
        assert_eq!(round.finish().unwrap(), 3.0);
    }

    #[test]
    fn job_rejects_invalid_digest_symmetry_and_unbounded_parameters() {
        let mut invalid = job();
        invalid.matrix_digest_sha256 = "not-a-digest".into();
        assert_eq!(invalid.validate(), Err(DistributedEigenError::InvalidJob));
        let mut nonsymmetric = job();
        nonsymmetric.symmetric = false;
        assert_eq!(
            nonsymmetric.validate(),
            Err(DistributedEigenError::InvalidJob)
        );
        let mut too_large = job();
        too_large.max_iterations = MAX_DISTRIBUTED_LANCZOS_ITERATIONS + 1;
        assert_eq!(too_large.validate(), Err(DistributedEigenError::InvalidJob));
    }
}
