// SPDX-License-Identifier: GPL-3.0-only
//! Coordinator-owned environmental evidence for the recovery slow path.
//! Observations only rank already-authorized standbys; they never authorize
//! workers, select a device backend, or change numerical state or deadlines.

use std::{
    sync::{Mutex, TryLockError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{valid_node, PredictionPreference, MAX_DISTRIBUTED_NODES};
use crate::chaos_scheduler::ChaosSchedulerContext;

pub const RECOVERY_ENVIRONMENT_MAX_BYTES: usize = 64 * 1024;
pub const RECOVERY_ENVIRONMENT_MAX_AGE: Duration = Duration::from_secs(300);
const SCALE: u16 = 10_000;
const FACTORS: usize = 8;
// Queue, memory, link, execution, temperature, power, history, failure domain.
const BASE_WEIGHTS: [u32; FACTORS] = [3, 3, 2, 2, 2, 1, 3, 2];

/// A trusted collector's observation, normalized against operator-defined
/// targets. Pressure in basis points: 0 is unconstrained, 10000 is highest.
/// Available bytes refer to the same combined workspace reservation used by
/// admission (including device copies for an accelerator-configured solve).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryObservation {
    pub node_id: String,
    pub available_workspace_bytes: u64,
    pub queue_pressure_bps: u16,
    pub network_pressure_bps: u16,
    pub execution_pressure_bps: u16,
    pub thermal_pressure_bps: u16,
    pub power_pressure_bps: u16,
    pub recent_failure_pressure_bps: u16,
    /// Operator-attested shared failure domain, not a globally comparable NUMA ID.
    pub failure_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryEnvironmentSnapshot {
    pub version: u32,
    pub generation: u64,
    /// Timestamp from the coordinator-side trusted collector, not the worker.
    pub observed_at_unix_ms: u64,
    pub observations: Vec<RecoveryObservation>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecoveryEnvironmentError {
    #[error("recovery environment exceeds the byte limit")]
    TooLarge,
    #[error("invalid recovery environment, version, observation or age limit")]
    Invalid,
    #[error("recovery environment timestamp is future-dated or too old")]
    Stale,
    #[error("recovery environment generation or timestamp regressed")]
    Replay,
    #[error("recovery environment feed busy or unavailable")]
    Busy,
}

impl RecoveryEnvironmentSnapshot {
    pub fn parse_json(bytes: &[u8]) -> Result<Self, RecoveryEnvironmentError> {
        if bytes.len() > RECOVERY_ENVIRONMENT_MAX_BYTES {
            return Err(RecoveryEnvironmentError::TooLarge);
        }
        let snapshot: Self =
            serde_json::from_slice(bytes).map_err(|_| RecoveryEnvironmentError::Invalid)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    fn validate(&self) -> Result<(), RecoveryEnvironmentError> {
        if self.version != 1
            || self.generation == 0
            || self.observed_at_unix_ms == 0
            || self.observations.len() > MAX_DISTRIBUTED_NODES
        {
            return Err(RecoveryEnvironmentError::Invalid);
        }
        for (index, observation) in self.observations.iter().enumerate() {
            if !valid_node(&observation.node_id)
                || observation
                    .failure_domain
                    .as_deref()
                    .is_some_and(|domain| !valid_node(domain))
                || [
                    observation.queue_pressure_bps,
                    observation.network_pressure_bps,
                    observation.execution_pressure_bps,
                    observation.thermal_pressure_bps,
                    observation.power_pressure_bps,
                    observation.recent_failure_pressure_bps,
                ]
                .iter()
                .any(|&pressure| pressure > SCALE)
                || self.observations[..index]
                    .iter()
                    .any(|earlier| earlier.node_id == observation.node_id)
            {
                return Err(RecoveryEnvironmentError::Invalid);
            }
        }
        Ok(())
    }

    pub(super) fn observation(&self, node: &str) -> Option<&RecoveryObservation> {
        self.observations.iter().find(|o| o.node_id == node)
    }
}

struct Published {
    snapshot: RecoveryEnvironmentSnapshot,
    age_at_publish: Duration,
    published: Instant,
    previous: Option<Box<Published>>,
}

/// Bounded, trusted in-process observation feed. A collector may publish
/// fresher snapshots during execution. Recovery never waits on the feed lock,
/// calls a collector or performs I/O. Only explicit predictive mode retains
/// one previous bounded snapshot.
pub struct RecoveryEnvironmentFeed {
    max_age: Duration,
    predictive: bool,
    latest: Mutex<Option<Published>>,
}

impl RecoveryEnvironmentFeed {
    pub fn new(max_age: Duration) -> Result<Self, RecoveryEnvironmentError> {
        if max_age.is_zero() || max_age > RECOVERY_ENVIRONMENT_MAX_AGE {
            return Err(RecoveryEnvironmentError::Invalid);
        }
        Ok(Self {
            max_age,
            predictive: false,
            latest: Mutex::new(None),
        })
    }

    /// Retain at most one prior validated observation for short-horizon trends.
    /// The normal environmental feed continues to retain only the latest.
    pub fn new_predictive(max_age: Duration) -> Result<Self, RecoveryEnvironmentError> {
        let mut feed = Self::new(max_age)?;
        feed.predictive = true;
        Ok(feed)
    }

    pub(super) fn prediction_enabled(&self) -> bool {
        self.predictive
    }

    /// Borrow one fully fresh, strictly time-ordered pair, without waiting.
    /// The callback is internal, synchronous and bounded; it cannot perform I/O.
    pub(super) fn with_fresh_pair<R>(
        &self,
        use_pair: impl FnOnce(
            &RecoveryEnvironmentSnapshot,
            &RecoveryEnvironmentSnapshot,
            Duration,
            Duration,
        ) -> R,
    ) -> Option<R> {
        if !self.predictive {
            return None;
        }
        let latest = self.latest.try_lock().ok()?;
        let current = latest.as_ref()?;
        let previous = current.previous.as_ref()?;
        let now = Instant::now();
        let age = current
            .age_at_publish
            .saturating_add(now.saturating_duration_since(current.published));
        let previous_age = previous
            .age_at_publish
            .saturating_add(now.saturating_duration_since(previous.published))
            .max(
                age.saturating_add(Duration::from_millis(
                    current
                        .snapshot
                        .observed_at_unix_ms
                        .saturating_sub(previous.snapshot.observed_at_unix_ms),
                )),
            );
        if age > self.max_age
            || previous_age > self.max_age
            || previous.snapshot.observed_at_unix_ms >= current.snapshot.observed_at_unix_ms
        {
            return None;
        }
        // If either observation expires, the prepared recommendation expires.
        let freshness = self.max_age.saturating_sub(age.max(previous_age));
        Some(use_pair(
            &previous.snapshot,
            &current.snapshot,
            age,
            freshness,
        ))
    }

    pub fn publish(
        &self,
        snapshot: RecoveryEnvironmentSnapshot,
    ) -> Result<(), RecoveryEnvironmentError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RecoveryEnvironmentError::Stale)?;
        self.publish_at(snapshot, now, Instant::now())
    }

    fn publish_at(
        &self,
        snapshot: RecoveryEnvironmentSnapshot,
        now: Duration,
        monotonic: Instant,
    ) -> Result<(), RecoveryEnvironmentError> {
        snapshot.validate()?;
        let observed = Duration::from_millis(snapshot.observed_at_unix_ms);
        let mut age = now
            .checked_sub(observed)
            .filter(|age| *age <= self.max_age)
            .ok_or(RecoveryEnvironmentError::Stale)?;
        // Do not retain potentially oversized capacities of caller-created
        // Vec/String allocations. Clone only validated, bounded contents.
        let snapshot = snapshot.clone();
        let mut latest = self
            .latest
            .try_lock()
            .map_err(|_| RecoveryEnvironmentError::Busy)?;
        if latest.as_ref().is_some_and(|previous| {
            snapshot.generation <= previous.snapshot.generation
                || snapshot.observed_at_unix_ms < previous.snapshot.observed_at_unix_ms
        }) {
            return Err(RecoveryEnvironmentError::Replay);
        }
        if let Some(previous) = latest.as_ref() {
            // A wall-clock rollback must not make old evidence younger, even
            // if a new generation repeats the same sample timestamp. Subtract
            // actual sample time advancement from elapsed monotonic age.
            let elapsed = monotonic.saturating_duration_since(previous.published);
            let advance = Duration::from_millis(
                snapshot.observed_at_unix_ms - previous.snapshot.observed_at_unix_ms,
            );
            age = age.max(
                previous
                    .age_at_publish
                    .saturating_add(elapsed)
                    .saturating_sub(advance),
            );
            if age > self.max_age {
                return Err(RecoveryEnvironmentError::Stale);
            }
        }
        let previous = if self.predictive {
            // Same-time replacements may supersede values but are not a new
            // trend sample. Keep the last distinct earlier sample if present.
            latest.take().and_then(|mut previous| {
                if previous.snapshot.observed_at_unix_ms == snapshot.observed_at_unix_ms {
                    previous.previous.take()
                } else {
                    previous.previous = None;
                    Some(Box::new(previous))
                }
            })
        } else {
            None
        };
        *latest = Some(Published {
            snapshot,
            age_at_publish: age,
            published: monotonic,
            previous,
        });
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDecisionMode {
    EnvironmentRanked,
    PredictionPrepared,
    MissingObservation,
    StaleSnapshot,
    FeedUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RecoveryFactors {
    pub queue: u32,
    pub memory: u32,
    pub network: u32,
    pub execution: u32,
    pub thermal: u32,
    pub power: u32,
    pub recent_failure: u32,
    pub shared_failure_domain: u32,
}

impl From<[u32; FACTORS]> for RecoveryFactors {
    fn from(p: [u32; FACTORS]) -> Self {
        Self {
            queue: p[0],
            memory: p[1],
            network: p[2],
            execution: p[3],
            thermal: p[4],
            power: p[5],
            recent_failure: p[6],
            shared_failure_domain: p[7],
        }
    }
}

/// Invocation-local audit of the selected replacement. Weights are common to
/// every scored candidate; exact integer scores, not rounded display values,
/// determine an equal-cost tie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryEnvironmentDecision {
    pub mode: RecoveryDecisionMode,
    pub generation: Option<u64>,
    pub age_ms: Option<u64>,
    pub admitted_candidates: usize,
    pub scored_candidates: usize,
    pub observed_insufficient_workspace: usize,
    pub effective_weights: Option<RecoveryFactors>,
    pub selected_pressures_bps: Option<RecoveryFactors>,
    pub selected_score_bps: Option<u16>,
    pub exact_tie_count: usize,
    pub chaos_used: bool,
}

pub(super) struct RecoveryRanker<'a> {
    feed: &'a RecoveryEnvironmentFeed,
    chaos: ChaosSchedulerContext,
}

impl<'a> RecoveryRanker<'a> {
    pub(super) fn new(feed: &'a RecoveryEnvironmentFeed, seed: u64) -> Self {
        Self {
            feed,
            chaos: ChaosSchedulerContext::new(seed),
        }
    }

    /// Inputs are the already eligible, unused standbys in canonical node order.
    /// Returns their original index, or None if no candidate can be selected.
    pub(super) fn select(
        &mut self,
        eligible: &[(usize, &str)],
        failed: &str,
        required: u64,
        preference: Option<PredictionPreference>,
    ) -> Option<(usize, RecoveryEnvironmentDecision)> {
        self.select_at(eligible, failed, required, Instant::now(), preference)
    }

    fn select_at(
        &mut self,
        eligible: &[(usize, &str)],
        failed: &str,
        required: u64,
        now: Instant,
        preference: Option<PredictionPreference>,
    ) -> Option<(usize, RecoveryEnvironmentDecision)> {
        let first = eligible.first()?.0;
        debug_assert!(eligible.len() <= MAX_DISTRIBUTED_NODES);
        let mut decision = RecoveryEnvironmentDecision {
            mode: RecoveryDecisionMode::MissingObservation,
            generation: None,
            age_ms: None,
            admitted_candidates: eligible.len(),
            scored_candidates: 0,
            observed_insufficient_workspace: 0,
            effective_weights: None,
            selected_pressures_bps: None,
            selected_score_bps: None,
            exact_tie_count: 0,
            chaos_used: false,
        };
        let latest = match self.feed.latest.try_lock() {
            Ok(latest) => latest,
            Err(TryLockError::WouldBlock | TryLockError::Poisoned(_)) => {
                decision.mode = RecoveryDecisionMode::FeedUnavailable;
                return Some((first, decision));
            }
        };
        let Some(entry) = latest.as_ref() else {
            return Some((first, decision));
        };
        let age = entry
            .age_at_publish
            .saturating_add(now.saturating_duration_since(entry.published));
        decision.generation = Some(entry.snapshot.generation);
        decision.age_ms = Some(age.as_millis().min(u128::from(u64::MAX)) as u64);
        if age > self.feed.max_age {
            decision.mode = RecoveryDecisionMode::StaleSnapshot;
            return Some((first, decision));
        }
        let failed_domain = entry
            .snapshot
            .observation(failed)
            .and_then(|o| o.failure_domain.as_deref());
        let mut pressures = [None; MAX_DISTRIBUTED_NODES];
        let mut peaks = [0u32; FACTORS];
        let mut first_unknown = None;
        for (slot, &(index, node)) in eligible.iter().enumerate() {
            let Some(observation) = entry.snapshot.observation(node) else {
                first_unknown.get_or_insert(index);
                continue;
            };
            if observation.available_workspace_bytes < required {
                decision.observed_insufficient_workspace += 1;
                continue;
            }
            let memory = if observation.available_workspace_bytes == 0 {
                0
            } else {
                (u128::from(required) * u128::from(SCALE)
                    / u128::from(observation.available_workspace_bytes)) as u32
            };
            let domain = match (failed_domain, observation.failure_domain.as_deref()) {
                (Some(a), Some(b)) if a == b => u32::from(SCALE),
                (Some(_), Some(_)) => 0,
                _ => u32::from(SCALE) / 2,
            };
            let p = [
                u32::from(observation.queue_pressure_bps),
                memory,
                u32::from(observation.network_pressure_bps),
                u32::from(observation.execution_pressure_bps),
                u32::from(observation.thermal_pressure_bps),
                u32::from(observation.power_pressure_bps),
                u32::from(observation.recent_failure_pressure_bps),
                domain,
            ];
            for (peak, value) in peaks.iter_mut().zip(p) {
                *peak = (*peak).max(value);
            }
            pressures[slot] = Some(p);
            decision.scored_candidates += 1;
        }
        if decision.scored_candidates == 0 {
            // A current observation below the reservation is a veto, not a
            // candidate that missing evidence or Chaos can reintroduce.
            return first_unknown.map(|index| (index, decision));
        }
        // Titrate importance to the stressed factors in this eligible cohort.
        // Each weight is between one and two times its configured base weight.
        let weights = std::array::from_fn(|i| BASE_WEIGHTS[i] * (u32::from(SCALE) + peaks[i]));
        let denominator: u64 = weights.iter().map(|&w| u64::from(w)).sum();
        let mut best = u64::MAX;
        let mut tied = [0usize; MAX_DISTRIBUTED_NODES];
        let mut tie_count = 0;
        for (slot, pressure) in pressures.iter().take(eligible.len()).enumerate() {
            let Some(p) = pressure else { continue };
            let score: u64 = p
                .iter()
                .zip(weights)
                .map(|(&v, w)| u64::from(v) * u64::from(w))
                .sum();
            if score < best {
                best = score;
                tie_count = 0;
            }
            if score == best {
                tied[tie_count] = slot;
                tie_count += 1;
            }
        }
        // A forecast preference is only an explicit policy option. It must
        // still match the current generation, validity window, eligible list
        // and a fresh, capacity-sufficient observation under this same lock.
        let prepared = preference
            .filter(|p| p.generation == entry.snapshot.generation && now <= p.valid_until)
            .and_then(|p| {
                eligible
                    .iter()
                    .position(|(index, _)| *index == p.standby_index)
            })
            .filter(|&slot| pressures[slot].is_some());
        let selected = if let Some(slot) = prepared {
            decision.mode = RecoveryDecisionMode::PredictionPrepared;
            slot
        } else {
            // Only exact top-rank ties advance the invocation-owned Chaos stream.
            decision.mode = RecoveryDecisionMode::EnvironmentRanked;
            decision.exact_tie_count = tie_count;
            decision.chaos_used = tie_count > 1;
            tied[self.chaos.next_tie_index(tie_count)]
        };
        let selected_pressure = pressures[selected]?;
        let selected_score: u64 = selected_pressure
            .iter()
            .zip(weights)
            .map(|(&v, w)| u64::from(v) * u64::from(w))
            .sum();
        decision.effective_weights = Some(weights.into());
        decision.selected_pressures_bps = Some(selected_pressure.into());
        decision.selected_score_bps = Some((selected_score / denominator) as u16);
        Some((eligible[selected].0, decision))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(node: &str, pressure: u16, bytes: u64, domain: &str) -> RecoveryObservation {
        RecoveryObservation {
            node_id: node.into(),
            available_workspace_bytes: bytes,
            queue_pressure_bps: pressure,
            network_pressure_bps: pressure,
            execution_pressure_bps: pressure,
            thermal_pressure_bps: pressure,
            power_pressure_bps: pressure,
            recent_failure_pressure_bps: pressure,
            failure_domain: Some(domain.into()),
        }
    }

    fn snapshot(
        generation: u64,
        observations: Vec<RecoveryObservation>,
    ) -> RecoveryEnvironmentSnapshot {
        RecoveryEnvironmentSnapshot {
            version: 1,
            generation,
            observed_at_unix_ms: 10_000,
            observations,
        }
    }

    #[test]
    fn stressed_factors_are_titrated_after_capacity_and_identity_filtering() {
        let feed = RecoveryEnvironmentFeed::new(Duration::from_secs(10)).unwrap();
        let now = Instant::now();
        let mut hot = observation("node-c", 9_000, 20_000, "rack-a");
        hot.thermal_pressure_bps = 10_000;
        let cool = observation("node-d", 1_000, 100_000, "rack-b");
        feed.publish_at(
            snapshot(
                1,
                vec![
                    observation("failed", 0, 1, "rack-a"),
                    hot,
                    cool,
                    observation("node-e", 0, 99, "rack-b"), // insufficient capacity
                    observation("unconfigured", 10_000, 1_000_000, "rack-b"),
                ],
            ),
            Duration::from_secs(10),
            now,
        )
        .unwrap();
        let mut ranker = RecoveryRanker::new(&feed, 42);
        let initial = ranker.chaos.checkpoint();
        let (index, report) = ranker
            .select_at(
                &[(0, "node-c"), (1, "node-d"), (2, "node-e"), (3, "missing")],
                "failed",
                100,
                now,
                None,
            )
            .unwrap();
        assert_eq!(index, 1);
        assert_eq!(report.mode, RecoveryDecisionMode::EnvironmentRanked);
        assert_eq!(report.admitted_candidates, 4);
        assert_eq!(report.scored_candidates, 2);
        assert_eq!(report.observed_insufficient_workspace, 1);
        let weights = report.effective_weights.unwrap();
        assert_eq!(weights.thermal, BASE_WEIGHTS[4] * 20_000);
        assert_eq!(weights.queue, BASE_WEIGHTS[0] * 19_000);
        assert_eq!(weights.shared_failure_domain, BASE_WEIGHTS[7] * 20_000);
        assert_eq!(report.selected_pressures_bps.unwrap().memory, 10);
        assert_eq!(
            report.selected_pressures_bps.unwrap().shared_failure_domain,
            0
        );
        assert!(!report.chaos_used);
        assert_eq!(ranker.chaos.checkpoint(), initial);
        // Hard capacity evidence can only reduce the original eligible set.
        assert!(ranker
            .select_at(&[(2, "node-e")], "failed", 100, now, None)
            .is_none());
        let (index, report) = ranker
            .select_at(&[(2, "node-e"), (3, "missing")], "failed", 100, now, None)
            .unwrap();
        assert_eq!(index, 3);
        assert_eq!(report.mode, RecoveryDecisionMode::MissingObservation);
        assert_eq!(report.observed_insufficient_workspace, 1);
    }

    #[test]
    fn only_exact_fresh_ties_consume_owned_chaos_state() {
        let feed = RecoveryEnvironmentFeed::new(Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        feed.publish_at(
            snapshot(
                1,
                vec![
                    observation("a", 1, 100, "rack"),
                    observation("b", 1, 100, "rack"),
                    observation("excluded", 0, 1000, "rack"),
                ],
            ),
            Duration::from_secs(10),
            now,
        )
        .unwrap();
        let mut ranker = RecoveryRanker::new(&feed, 9);
        let mut expected = ChaosSchedulerContext::new(9);
        let choices = [(4, "a"), (6, "b")];
        let (index, report) = ranker.select_at(&choices, "failed", 1, now, None).unwrap();
        assert_eq!(index, choices[expected.next_tie_index(2)].0);
        assert_eq!(ranker.chaos.checkpoint(), expected.checkpoint());
        assert!(report.chaos_used);
        assert_eq!(report.exact_tie_count, 2);
        let saved = ranker.chaos.checkpoint();
        let (index, report) = ranker
            .select_at(&choices, "failed", 1, now + Duration::from_secs(3), None)
            .unwrap();
        assert_eq!(index, 4);
        assert_eq!(report.mode, RecoveryDecisionMode::StaleSnapshot);
        assert!(!report.chaos_used);
        assert_eq!(ranker.chaos.checkpoint(), saved);
        let _held = feed.latest.lock().unwrap();
        let (index, report) = ranker.select_at(&choices, "failed", 1, now, None).unwrap();
        assert_eq!(index, 4);
        assert_eq!(report.mode, RecoveryDecisionMode::FeedUnavailable);
        assert_eq!(ranker.chaos.checkpoint(), saved);
    }

    #[test]
    fn predictive_preference_cannot_bypass_fresh_capacity_or_expiry() {
        let feed = RecoveryEnvironmentFeed::new_predictive(Duration::from_secs(10)).unwrap();
        let now = Instant::now();
        feed.publish_at(
            snapshot(
                2,
                vec![
                    observation("a", 10, 1000, "rack"),
                    observation("b", 50, 1000, "rack"),
                    observation("c", 0, 1, "rack"),
                ],
            ),
            Duration::from_secs(10),
            now,
        )
        .unwrap();
        let mut ranker = RecoveryRanker::new(&feed, 42);
        let eligible = [(0, "a"), (1, "b"), (2, "c")];
        let preference = |standby_index, generation, valid_until| PredictionPreference {
            standby_index,
            generation,
            valid_until,
        };
        let (selected, decision) = ranker
            .select_at(
                &eligible,
                "failed",
                100,
                now,
                Some(preference(1, 2, now + Duration::from_secs(1))),
            )
            .unwrap();
        assert_eq!(selected, 1);
        assert_eq!(decision.mode, RecoveryDecisionMode::PredictionPrepared);
        assert!(!decision.chaos_used);
        for invalid in [
            preference(1, 1, now + Duration::from_secs(1)),
            preference(1, 2, now - Duration::from_millis(1)),
            preference(2, 2, now + Duration::from_secs(1)),
            preference(9, 2, now + Duration::from_secs(1)),
        ] {
            let (selected, decision) = ranker
                .select_at(&eligible, "failed", 100, now, Some(invalid))
                .unwrap();
            assert_eq!(selected, 0);
            assert_eq!(decision.mode, RecoveryDecisionMode::EnvironmentRanked);
        }
    }

    #[test]
    fn predictive_history_is_opt_in_bounded_and_distinct_in_time() {
        let now = Instant::now();
        let feed = RecoveryEnvironmentFeed::new_predictive(Duration::from_secs(10)).unwrap();
        let normal = RecoveryEnvironmentFeed::new(Duration::from_secs(10)).unwrap();
        for collector in [&feed, &normal] {
            for (generation, timestamp) in [(1, 10_000), (2, 11_000), (3, 11_000), (4, 12_000)] {
                let mut value = snapshot(generation, vec![observation("a", 1, 100, "rack")]);
                value.observed_at_unix_ms = timestamp;
                collector
                    .publish_at(value, Duration::from_secs(12), now)
                    .unwrap();
                if generation == 3 && collector.prediction_enabled() {
                    assert_eq!(
                        collector.with_fresh_pair(|old, current, _, _| (
                            old.generation,
                            current.generation
                        )),
                        Some((1, 3))
                    );
                }
            }
        }
        assert_eq!(
            feed.with_fresh_pair(|old, current, _, _| (old.generation, current.generation)),
            Some((3, 4))
        );
        assert!(normal.with_fresh_pair(|_, _, _, _| ()).is_none());
        let stored = feed.latest.lock().unwrap();
        assert!(stored
            .as_ref()
            .unwrap()
            .previous
            .as_ref()
            .unwrap()
            .previous
            .is_none());
    }

    #[test]
    fn expired_previous_sample_does_not_support_prediction() {
        let feed = RecoveryEnvironmentFeed::new_predictive(Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        feed.publish_at(
            snapshot(1, vec![]),
            Duration::from_secs(10),
            now - Duration::from_secs(3),
        )
        .unwrap();
        let mut second = snapshot(2, vec![]);
        second.observed_at_unix_ms = 13_000;
        feed.publish_at(second, Duration::from_secs(13), now)
            .unwrap();
        assert!(feed.with_fresh_pair(|_, _, _, _| ()).is_none());
    }

    #[test]
    fn wall_clock_rollback_cannot_refresh_old_observation() {
        let feed = RecoveryEnvironmentFeed::new(Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let a = observation("a", 0, 100, "rack");
        feed.publish_at(snapshot(1, vec![a.clone()]), Duration::from_secs(11), now)
            .unwrap();
        assert_eq!(
            feed.publish_at(
                snapshot(2, vec![a.clone()]),
                Duration::from_secs(10),
                now + Duration::from_secs(2)
            )
            .unwrap_err(),
            RecoveryEnvironmentError::Stale
        );
        // A genuinely later sampled generation is eligible again.
        let mut fresh = snapshot(2, vec![a]);
        fresh.observed_at_unix_ms = 13_000;
        feed.publish_at(fresh, Duration::from_secs(13), now + Duration::from_secs(2))
            .unwrap();
    }

    #[test]
    fn snapshot_validation_rejects_bounds_duplicates_replay_and_bad_time() {
        let feed = RecoveryEnvironmentFeed::new(Duration::from_secs(2)).unwrap();
        let now = Instant::now();
        let a = observation("a", 5, 100, "rack");
        let valid = snapshot(1, vec![a.clone()]);
        let bytes = serde_json::to_vec(&valid).unwrap();
        assert!(RecoveryEnvironmentSnapshot::parse_json(&bytes).is_ok());
        assert_eq!(
            RecoveryEnvironmentSnapshot::parse_json(&vec![
                b' ';
                RECOVERY_ENVIRONMENT_MAX_BYTES + 1
            ])
            .unwrap_err(),
            RecoveryEnvironmentError::TooLarge
        );
        assert!(RecoveryEnvironmentFeed::new(Duration::ZERO).is_err());
        assert!(RecoveryEnvironmentFeed::new(Duration::from_secs(301)).is_err());
        assert_eq!(
            feed.publish_at(valid.clone(), Duration::from_secs(9), now)
                .unwrap_err(),
            RecoveryEnvironmentError::Stale
        );
        assert_eq!(
            feed.publish_at(valid.clone(), Duration::from_secs(13), now)
                .unwrap_err(),
            RecoveryEnvironmentError::Stale
        );
        assert_eq!(
            feed.publish_at(
                snapshot(1, vec![a.clone(), a.clone()]),
                Duration::from_secs(10),
                now
            )
            .unwrap_err(),
            RecoveryEnvironmentError::Invalid
        );
        let mut invalid = a.clone();
        invalid.power_pressure_bps = 10_001;
        assert_eq!(
            feed.publish_at(snapshot(1, vec![invalid]), Duration::from_secs(10), now)
                .unwrap_err(),
            RecoveryEnvironmentError::Invalid
        );
        assert_eq!(
            feed.publish_at(
                snapshot(1, vec![a; MAX_DISTRIBUTED_NODES + 1]),
                Duration::from_secs(10),
                now
            )
            .unwrap_err(),
            RecoveryEnvironmentError::Invalid
        );
        feed.publish_at(valid.clone(), Duration::from_secs(10), now)
            .unwrap();
        assert_eq!(
            feed.publish_at(valid.clone(), Duration::from_secs(10), now)
                .unwrap_err(),
            RecoveryEnvironmentError::Replay
        );
        let mut older = valid;
        older.generation = 2;
        older.observed_at_unix_ms -= 1;
        assert_eq!(
            feed.publish_at(older, Duration::from_secs(10), now)
                .unwrap_err(),
            RecoveryEnvironmentError::Replay
        );
    }
}
