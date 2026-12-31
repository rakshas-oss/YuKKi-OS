// SPDX-License-Identifier: GPL-3.0-only
//! Bounded short-horizon readiness planning over already-admitted capacity.
//! This is a conservative trend extrapolator, not a statistical failure
//! probability, remote lease, preemptive dispatch, or hardware availability claim.

use std::time::{Duration, Instant};

use serde::Serialize;

use super::{
    failover::Standby, NumericalError, RecoveryEnvironmentFeed, RecoveryEnvironmentSnapshot,
    RecoveryObservation, MAX_DISTRIBUTED_NODES,
};

const MAX_PRESSURE: u16 = 10_000;
const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);
const MAX_HORIZON: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub struct PredictiveRecoveryOptions<'a> {
    pub environment: &'a RecoveryEnvironmentFeed,
    /// Desired lookahead, capped by evidence age, twice sample spacing and deadline.
    pub horizon: Duration,
    /// Prepare an assignment when an active node reaches this projected pressure.
    pub trigger_pressure_bps: u16,
}

impl PredictiveRecoveryOptions<'_> {
    pub(super) fn validate(self) -> Result<(), NumericalError> {
        if !self.environment.prediction_enabled()
            || self.horizon < MIN_SAMPLE_INTERVAL
            || self.horizon > MAX_HORIZON
            || !(1..=MAX_PRESSURE).contains(&self.trigger_pressure_bps)
        {
            return Err(NumericalError::InvalidConfiguration);
        }
        Ok(())
    }
}

/// A single exclusive, invocation-local readiness assignment from the already
/// admitted standby reservation. No remote memory allocation is performed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PredictiveAssignment {
    pub partition_id: u16,
    pub active_node: String,
    pub standby_node: String,
    pub required_workspace_bytes: u64,
    pub active_current_pressure_bps: u16,
    pub active_projected_pressure_bps: u16,
    pub standby_current_pressure_bps: u16,
    pub standby_projected_pressure_bps: u16,
    pub standby_projected_workspace_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PredictiveReadinessPlan {
    pub before_round: u32,
    pub previous_generation: u64,
    pub generation: u64,
    pub sample_interval_ms: u64,
    pub lookahead_ms: u64,
    pub forecastable_active_partitions: usize,
    pub at_risk_partitions: usize,
    pub uncovered_at_risk_partitions: usize,
    pub assignments: Vec<PredictiveAssignment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PredictiveRecoveryUse {
    pub previous_generation: u64,
    pub generation: u64,
    pub prepared_before_round: u32,
    pub assignment: PredictiveAssignment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct PredictiveReadinessSummary {
    pub planning_boundaries: u32,
    pub usable_forecast_boundaries: u32,
    pub unavailable_forecast_boundaries: u32,
    /// Count across boundaries; a repeated readiness assignment is counted again.
    pub prepared_assignments: u32,
    pub prepared_replacements_used: u32,
    pub forecast_preferences_rejected: u32,
    /// Most recent usable plan (historical audit, not an active reservation).
    pub last_plan: Option<PredictiveReadinessPlan>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct PredictionPreference {
    pub(super) standby_index: usize,
    pub(super) generation: u64,
    pub(super) valid_until: Instant,
}

#[derive(Clone, Copy, Debug)]
struct NodeForecast {
    current_pressure: u16,
    projected_pressure: u16,
    current_workspace: u64,
    projected_workspace: u64,
}

impl NodeForecast {
    fn pressure(self, required: u64) -> (u16, u16) {
        let memory = |available: u64| -> u16 {
            if available < required {
                MAX_PRESSURE
            } else if available == 0 {
                0
            } else {
                (u128::from(required) * u128::from(MAX_PRESSURE) / u128::from(available)) as u16
            }
        };
        (
            self.current_pressure.max(memory(self.current_workspace)),
            self.projected_pressure
                .max(memory(self.projected_workspace)),
        )
    }
}

fn pressures(o: &RecoveryObservation) -> [u16; 6] {
    [
        o.queue_pressure_bps,
        o.network_pressure_bps,
        o.execution_pressure_bps,
        o.thermal_pressure_bps,
        o.power_pressure_bps,
        o.recent_failure_pressure_bps,
    ]
}

fn forecast(
    previous: &RecoveryEnvironmentSnapshot,
    current: &RecoveryEnvironmentSnapshot,
    node: &str,
    projection_ms: u64,
    sample_ms: u64,
) -> Option<NodeForecast> {
    let old = previous.observation(node)?;
    let new = current.observation(node)?;
    // A changed failure domain may indicate a different environment. Do not
    // infer a trend across that transition or across a missing observation.
    if old.failure_domain != new.failure_domain {
        return None;
    }
    let before = pressures(old);
    let present = pressures(new);
    let current_pressure = present.into_iter().max()?;
    // Extrapolate only worsening conditions, never speculative improvement.
    // 128-bit integer intermediates avoid overflow for all admitted samples.
    let projected_pressure = before
        .into_iter()
        .zip(present)
        .map(|(old, new)| {
            let increase = u128::from(new.saturating_sub(old)) * u128::from(projection_ms)
                / u128::from(sample_ms);
            (u128::from(new) + increase).min(u128::from(MAX_PRESSURE)) as u16
        })
        .max()?;
    let decrease = u128::from(
        old.available_workspace_bytes
            .saturating_sub(new.available_workspace_bytes),
    ) * u128::from(projection_ms)
        / u128::from(sample_ms);
    Some(NodeForecast {
        current_pressure,
        projected_pressure,
        current_workspace: new.available_workspace_bytes,
        projected_workspace: u128::from(new.available_workspace_bytes).saturating_sub(decrease)
            as u64,
    })
}

fn domain_penalty(snapshot: &RecoveryEnvironmentSnapshot, active: &str, standby: &str) -> u32 {
    let domain = |node: &str| {
        snapshot
            .observation(node)
            .and_then(|o| o.failure_domain.as_deref())
    };
    match (domain(active), domain(standby)) {
        (Some(a), Some(b)) if a == b => 1000,
        (Some(_), Some(_)) => 0,
        _ => 500,
    }
}

pub(super) struct PredictivePlanner<'a> {
    options: PredictiveRecoveryOptions<'a>,
    valid_until: Option<Instant>,
    // Index into pre-admitted standby list, not an endpoint or grant.
    selected: [Option<usize>; MAX_DISTRIBUTED_NODES],
    summary: PredictiveReadinessSummary,
}

impl<'a> PredictivePlanner<'a> {
    pub(super) fn new(options: PredictiveRecoveryOptions<'a>) -> Self {
        Self {
            options,
            valid_until: None,
            selected: [None; MAX_DISTRIBUTED_NODES],
            summary: PredictiveReadinessSummary::default(),
        }
    }

    pub(super) fn prepare(
        &mut self,
        round: u32,
        active: &[String],
        standbys: &[Standby],
        reservations: &[u64],
        remaining: Duration,
    ) {
        self.summary.planning_boundaries += 1;
        self.valid_until = None;
        self.selected.fill(None);
        let now = Instant::now();
        let result = self
            .options
            .environment
            .with_fresh_pair(|previous, current, age, freshness| {
                // The latest sample may already be old; cap total extrapolation
                // from its timestamp to 2 sample intervals. Also expire the plan
                // when either evidence sample expires or the solve deadline arrives.
                let sample = Duration::from_millis(
                    current.observed_at_unix_ms - previous.observed_at_unix_ms,
                );
                if sample < MIN_SAMPLE_INTERVAL {
                    return None;
                }
                let lookahead = self
                    .options
                    .horizon
                    .min(remaining)
                    .min(freshness)
                    .min(sample.saturating_mul(2).saturating_sub(age));
                let lookahead_ms = lookahead.as_millis() as u64;
                if lookahead_ms == 0 {
                    return None;
                }
                let sample_ms = sample.as_millis() as u64;
                let projection_ms = age.saturating_add(lookahead).as_millis() as u64;

                // Forecast once per known active/standby node; no unbounded queue.
                let mut primary = [None; MAX_DISTRIBUTED_NODES];
                let mut standby_forecasts = [None; MAX_DISTRIBUTED_NODES];
                for (i, node) in active.iter().enumerate() {
                    primary[i] = forecast(previous, current, node, projection_ms, sample_ms);
                }
                for (i, standby) in standbys.iter().enumerate() {
                    if !standby.used {
                        standby_forecasts[i] =
                            forecast(previous, current, &standby.node, projection_ms, sample_ms);
                    }
                }

                // Risk-first deterministic greedy assignment: preserve existing
                // capacity eligibility and offer one standby to at most one active
                // partition. Do not consume Chaos state for speculative planning.
                let mut risks = [(0usize, 0u16, 0u16); MAX_DISTRIBUTED_NODES];
                let mut risk_count = 0;
                for (index, node_forecast) in primary.iter().take(active.len()).enumerate() {
                    if let Some(node_forecast) = node_forecast {
                        let (present, projected) = node_forecast.pressure(reservations[index]);
                        if projected >= self.options.trigger_pressure_bps {
                            risks[risk_count] = (index, present, projected);
                            risk_count += 1;
                        }
                    }
                }
                risks[..risk_count].sort_unstable_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
                let mut assigned = [false; MAX_DISTRIBUTED_NODES];
                let mut assignments = Vec::with_capacity(risk_count.min(standbys.len()));
                for &(p, present, projected) in &risks[..risk_count] {
                    let required = reservations[p];
                    let mut best: Option<(u32, usize, u16, u16)> = None;
                    for (i, standby) in standbys.iter().enumerate() {
                        if assigned[i] || standby.used || !standby.eligible[p] {
                            continue;
                        }
                        let Some(candidate) = standby_forecasts[i] else {
                            continue;
                        };
                        if candidate.current_workspace < required
                            || candidate.projected_workspace < required
                        {
                            continue;
                        }
                        let (candidate_present, candidate_projected) = candidate.pressure(required);
                        if candidate_projected >= self.options.trigger_pressure_bps {
                            continue;
                        }
                        let score = u32::from(candidate_projected)
                            + domain_penalty(current, &active[p], &standby.node);
                        let ranked = (score, i, candidate_present, candidate_projected);
                        if best.is_none_or(|previous| ranked < previous) {
                            best = Some(ranked);
                        }
                    }
                    if let Some((_, i, candidate_present, candidate_projected)) = best {
                        let Some(candidate) = standby_forecasts[i] else {
                            continue;
                        };
                        assigned[i] = true;
                        self.selected[p] = Some(i);
                        assignments.push(PredictiveAssignment {
                            partition_id: p as u16,
                            active_node: active[p].clone(),
                            standby_node: standbys[i].node.clone(),
                            required_workspace_bytes: required,
                            active_current_pressure_bps: present,
                            active_projected_pressure_bps: projected,
                            standby_current_pressure_bps: candidate_present,
                            standby_projected_pressure_bps: candidate_projected,
                            standby_projected_workspace_bytes: candidate.projected_workspace,
                        });
                    }
                }
                let report = PredictiveReadinessPlan {
                    before_round: round,
                    previous_generation: previous.generation,
                    generation: current.generation,
                    sample_interval_ms: sample_ms,
                    lookahead_ms,
                    forecastable_active_partitions: primary
                        .iter()
                        .take(active.len())
                        .flatten()
                        .count(),
                    at_risk_partitions: risk_count,
                    uncovered_at_risk_partitions: risk_count - assignments.len(),
                    assignments,
                };
                Some((report, now + lookahead))
            })
            .flatten();
        if let Some((plan, valid_until)) = result {
            self.summary.usable_forecast_boundaries += 1;
            self.summary.prepared_assignments += plan.assignments.len() as u32;
            self.summary.last_plan = Some(plan);
            self.valid_until = Some(valid_until);
        } else {
            self.summary.unavailable_forecast_boundaries += 1;
        }
    }

    pub(super) fn preference(&self, index: usize, round: u32) -> Option<PredictionPreference> {
        let plan = self.summary.last_plan.as_ref()?;
        let valid_until = self.valid_until?;
        if plan.before_round != round || Instant::now() > valid_until {
            return None;
        }
        Some(PredictionPreference {
            standby_index: self.selected[index]?,
            generation: plan.generation,
            valid_until,
        })
    }

    pub(super) fn finish_replacement(
        &mut self,
        index: usize,
        considered: bool,
        used: bool,
    ) -> Option<PredictiveRecoveryUse> {
        // Any actual reassignment retires all preparation for this round, even
        // when another partition refuses during replay. Replan at next boundary.
        self.valid_until = None;
        self.selected.fill(None);
        if !used {
            if considered {
                self.summary.forecast_preferences_rejected += 1;
            }
            return None;
        }
        let plan = self.summary.last_plan.as_ref()?;
        let assignment = plan
            .assignments
            .iter()
            .find(|a| usize::from(a.partition_id) == index)?
            .clone();
        self.summary.prepared_replacements_used += 1;
        Some(PredictiveRecoveryUse {
            previous_generation: plan.previous_generation,
            generation: plan.generation,
            prepared_before_round: plan.before_round,
            assignment,
        })
    }

    pub(super) fn finish(self) -> PredictiveReadinessSummary {
        self.summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn observation(node: &str, pressure: u16, available: u64) -> RecoveryObservation {
        RecoveryObservation {
            node_id: node.into(),
            available_workspace_bytes: available,
            queue_pressure_bps: pressure,
            network_pressure_bps: pressure,
            execution_pressure_bps: pressure,
            thermal_pressure_bps: pressure,
            power_pressure_bps: pressure,
            recent_failure_pressure_bps: pressure,
            failure_domain: Some("zone-a".into()),
        }
    }

    fn snapshot(
        generation: u64,
        ms: u64,
        observations: Vec<RecoveryObservation>,
    ) -> RecoveryEnvironmentSnapshot {
        RecoveryEnvironmentSnapshot {
            version: 1,
            generation,
            observed_at_unix_ms: ms,
            observations,
        }
    }

    #[test]
    fn conservative_forecast_clamps_worsening_and_never_credits_improvement() {
        let before = snapshot(
            1,
            1000,
            vec![
                observation("a", 2000, u64::MAX),
                observation("b", 8000, 100),
            ],
        );
        let after = snapshot(
            2,
            2000,
            vec![observation("a", 6500, 1), observation("b", 3000, 400)],
        );
        let a = forecast(&before, &after, "a", 2000, 1000).unwrap();
        assert_eq!(a.current_pressure, 6500);
        assert_eq!(a.projected_pressure, MAX_PRESSURE);
        assert_eq!(a.projected_workspace, 0);
        assert_eq!(a.pressure(100), (MAX_PRESSURE, MAX_PRESSURE));
        let b = forecast(&before, &after, "b", 2000, 1000).unwrap();
        assert_eq!(b.projected_pressure, 3000);
        assert_eq!(b.projected_workspace, 400);
        assert!(forecast(&before, &after, "missing", 2000, 1000).is_none());
        let mut moved = after.clone();
        moved.observations[0].failure_domain = Some("zone-b".into());
        assert!(forecast(&before, &moved, "a", 2000, 1000).is_none());
    }

    #[test]
    fn readiness_is_exclusive_and_respects_forecast_workspace_and_static_eligibility() {
        let feed = RecoveryEnvironmentFeed::new_predictive(Duration::from_secs(30)).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let old = [
            observation("p1", 1000, 1000),
            observation("p2", 3000, 1000),
            observation("a", 100, 1000),
            observation("b", 100, 1000),
            observation("c", 100, 1000),
            observation("d", 0, 1000),
        ];
        let mut new = old.clone();
        new[0].queue_pressure_bps = 9500;
        new[1].queue_pressure_bps = 8500;
        new[2].queue_pressure_bps = 200;
        new[3].available_workspace_bytes = 110; // currently enough, projected too little
        new[4].queue_pressure_bps = 1000;
        feed.publish(snapshot(1, now - 1000, old.to_vec())).unwrap();
        feed.publish(snapshot(2, now, new.to_vec())).unwrap();
        let mut planner = PredictivePlanner::new(PredictiveRecoveryOptions {
            environment: &feed,
            horizon: Duration::from_secs(1),
            trigger_pressure_bps: 8000,
        });
        let standbys = [
            Standby {
                node: "a".into(),
                eligible: vec![true, true],
                used: false,
            },
            Standby {
                node: "b".into(),
                eligible: vec![true, true],
                used: false,
            },
            Standby {
                node: "c".into(),
                eligible: vec![false, true],
                used: false,
            },
            Standby {
                node: "d".into(),
                eligible: vec![true, true],
                used: true,
            },
        ];
        planner.prepare(
            0,
            &["p1".into(), "p2".into()],
            &standbys,
            &[100, 100],
            Duration::from_secs(3),
        );
        let plan = planner.summary.last_plan.as_ref().unwrap();
        assert_eq!(plan.at_risk_partitions, 2);
        assert_eq!(plan.uncovered_at_risk_partitions, 0);
        assert_eq!(plan.assignments[0].standby_node, "a");
        assert_eq!(plan.assignments[1].standby_node, "c");
        assert_eq!(planner.preference(0, 0).unwrap().standby_index, 0);
        assert_eq!(planner.preference(1, 0).unwrap().standby_index, 2);
        assert!(planner.preference(0, 1).is_none());
        assert!(planner.finish_replacement(0, true, true).is_some());
        assert!(planner.preference(1, 0).is_none()); // invalidate on changed assignment
    }

    #[test]
    fn missing_pair_and_tiny_interval_disable_planning() {
        let feed = RecoveryEnvironmentFeed::new_predictive(Duration::from_secs(30)).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let mut planner = PredictivePlanner::new(PredictiveRecoveryOptions {
            environment: &feed,
            horizon: Duration::from_secs(1),
            trigger_pressure_bps: 8000,
        });
        feed.publish(snapshot(1, now - 1, vec![observation("a", 9000, 1000)]))
            .unwrap();
        planner.prepare(0, &["a".into()], &[], &[100], Duration::from_secs(3));
        assert_eq!(planner.summary.unavailable_forecast_boundaries, 1);
        feed.publish(snapshot(2, now, vec![observation("a", 9000, 1000)]))
            .unwrap();
        planner.prepare(1, &["a".into()], &[], &[100], Duration::from_secs(3));
        assert_eq!(planner.summary.unavailable_forecast_boundaries, 2);
        assert!(planner.summary.last_plan.is_none());
    }
}
