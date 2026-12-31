// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::sync::Mutex;

#[derive(Clone, Copy)]
enum Failure {
    Refuse,
    Transport,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Request {
    node: String,
    round: usize,
    attempt: [u8; 16],
    partition: usize,
}

struct WorkerFaults {
    failures: Vec<(&'static str, usize, Failure)>,
    requests: Mutex<Vec<Request>>,
    first_response: Mutex<Option<Vec<u8>>>,
}

impl WorkerFaults {
    fn new(failures: Vec<(&'static str, usize, Failure)>) -> Self {
        Self {
            failures,
            requests: Mutex::new(Vec::new()),
            first_response: Mutex::new(None),
        }
    }
}

impl NumericalTransport for WorkerFaults {
    async fn exchange<'a>(
        &'a self,
        node: &'a str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, NumericalError> {
        let round = read_u32(&request, 56);
        self.requests.lock().unwrap().push(Request {
            node: node.into(),
            round,
            attempt: request[8..24].try_into().unwrap(),
            partition: u16::from_be_bytes(request[60..62].try_into().unwrap()) as usize,
        });
        if let Some((_, _, failure)) = self
            .failures
            .iter()
            .find(|(n, r, _)| *n == node && round >= *r)
        {
            match failure {
                Failure::Refuse => return Err(NumericalError::WorkerUnavailable),
                Failure::Transport => return Err(NumericalError::Transport),
                Failure::Stale => return Ok(self.first_response.lock().unwrap().clone().unwrap()),
            }
        }
        let response = FixtureTransport { corrupt: false }
            .exchange(node, request)
            .await?;
        self.first_response
            .lock()
            .unwrap()
            .get_or_insert_with(|| response.clone());
        Ok(response)
    }
}

fn standby(id: &str) -> WorkerOffer {
    WorkerOffer {
        node_id: id.into(),
        ..offers()[0].clone()
    }
}

async fn run(
    job: &DistributedEigenJob,
    workers: &[WorkerOffer],
    standbys: &[WorkerOffer],
    fault: &impl NumericalTransport,
    stop: &AtomicBool,
    opts: NumericalSolveOptions,
) -> Result<NumericalContinuityResult, NumericalError> {
    solve_distributed_lanczos_with_failover(
        matrix(),
        job,
        workers,
        fault,
        stop,
        NumericalContinuityOptions {
            solve: opts,
            standbys,
            checkpoint: None,
        },
    )
    .await
}

#[tokio::test]
async fn two_failures_replay_entire_round_and_use_each_standby_once() {
    let fault = WorkerFaults::new(vec![
        ("node-b", 1, Failure::Refuse),
        ("node-c", 2, Failure::Refuse),
    ]);
    let recovered = run(
        &job(),
        &offers(),
        &[standby("node-d"), standby("node-c")],
        &fault,
        &AtomicBool::new(false),
        options(),
    )
    .await
    .unwrap();
    let events = &recovered.failovers;
    assert_eq!(events.len(), 2);
    assert_eq!((events[0].round, events[0].partition_id), (1, 1));
    assert_eq!(
        (
            events[0].unavailable_node.as_str(),
            events[0].replacement_node.as_str()
        ),
        ("node-b", "node-c")
    );
    assert_eq!(
        (
            events[1].unavailable_node.as_str(),
            events[1].replacement_node.as_str()
        ),
        ("node-c", "node-d")
    );
    assert_eq!(events[1].round, 2);
    assert_ne!(events[0].new_attempt, events[1].new_attempt);
    assert_eq!(
        *events[1].new_attempt.as_bytes(),
        recovered.eigenpair.attempt
    );
    let calls = fault.requests.lock().unwrap().clone();
    let schedule: Vec<_> = calls
        .iter()
        .map(|r| (r.round, r.partition, r.node.as_str()))
        .collect();
    assert_eq!(
        schedule,
        [
            (0, 0, "node-a"),
            (0, 1, "node-b"),
            (1, 0, "node-a"),
            (1, 1, "node-b"),
            (1, 0, "node-a"),
            (1, 1, "node-c"),
            (2, 0, "node-a"),
            (2, 1, "node-c"),
            (2, 0, "node-a"),
            (2, 1, "node-d"),
        ]
    );
    assert!(calls[..4].iter().all(|r| r.attempt == calls[0].attempt));
    assert!(calls[4..8]
        .iter()
        .all(|r| r.attempt == *events[0].new_attempt.as_bytes()));
    assert!(calls[8..]
        .iter()
        .all(|r| r.attempt == *events[1].new_attempt.as_bytes()));
    let mut control = solve_distributed_lanczos(
        matrix(),
        &job(),
        &offers(),
        &FixtureTransport { corrupt: false },
        &AtomicBool::new(false),
        options(),
    )
    .await
    .unwrap();
    control.attempt = recovered.eigenpair.attempt;
    assert_eq!(control, recovered.eigenpair);
}

#[tokio::test]
async fn exhaustion_and_untrusted_or_stale_responses_are_terminal() {
    let stop = AtomicBool::new(false);
    let standby = [standby("node-c")];
    for (failures, expected) in [
        (
            vec![
                ("node-b", 0, Failure::Refuse),
                ("node-c", 0, Failure::Refuse),
            ],
            "exhausted",
        ),
        (vec![("node-b", 0, Failure::Transport)], "transport"),
        (
            vec![
                ("node-b", 0, Failure::Refuse),
                ("node-c", 0, Failure::Stale),
            ],
            "wire",
        ),
    ] {
        let fault = WorkerFaults::new(failures);
        let result = run(&job(), &offers(), &standby, &fault, &stop, options()).await;
        match expected {
            "exhausted" => assert!(matches!(result, Err(NumericalError::RecoveryExhausted))),
            "transport" => {
                assert!(matches!(result, Err(NumericalError::Transport)));
                assert_eq!(fault.requests.lock().unwrap().len(), 2);
            }
            _ => assert!(matches!(result, Err(NumericalError::Wire))),
        }
    }
    let fault = WorkerFaults::new(vec![("node-b", 0, Failure::Refuse)]);
    assert!(matches!(
        run(&job(), &offers(), &[], &fault, &stop, options()).await,
        Err(NumericalError::WorkerUnavailable)
    ));
}

#[tokio::test]
async fn admission_rejects_duplicate_capacity_and_aggregate_budget_before_io() {
    let fault = WorkerFaults::new(vec![]);
    let stop = AtomicBool::new(false);
    let workers = offers();
    let job = job();
    for standbys in [
        vec![standby("node-a")],
        vec![standby("node-c"), standby("node-c")],
        vec![standby("invalid node")],
        (0..63).map(|i| standby(&format!("spare-{i}"))).collect(),
    ] {
        assert!(matches!(
            run(&job, &workers, &standbys, &fault, &stop, options()).await,
            Err(NumericalError::InvalidConfiguration)
        ));
    }
    let mut tiny = standby("node-c");
    tiny.max_workspace_bytes = 1;
    assert!(matches!(
        run(&job, &workers, &[tiny], &fault, &stop, options()).await,
        Err(NumericalError::Budget)
    ));
    let plan = PartitionPlan::build(&job, matrix().row_offsets, &workers).unwrap();
    let coordinator = check_budget(&job, &plan, &workers, options(), false, false).unwrap();
    let primary: u64 = plan
        .partitions
        .iter()
        .map(|p| partition_reservation(p, plan.rows, false).unwrap().0)
        .sum();
    let mut limited = job.clone();
    limited.max_total_workspace_bytes = coordinator + primary;
    assert!(matches!(
        run(
            &limited,
            &workers,
            &[standby("node-c")],
            &fault,
            &stop,
            options()
        )
        .await,
        Err(NumericalError::Budget)
    ));
    assert!(fault.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn insufficient_shard_capacity_is_skipped_and_no_worker_is_shared() {
    let mut small = standby("node-c");
    small.max_rows = 1;
    // The first primary owns one row, the second two rows.
    let fault = WorkerFaults::new(vec![("node-b", 0, Failure::Refuse)]);
    let result = run(
        &job(),
        &offers(),
        &[small.clone(), standby("node-d")],
        &fault,
        &AtomicBool::new(false),
        options(),
    )
    .await
    .unwrap();
    assert_eq!(result.failovers[0].replacement_node, "node-d");
    assert!(matches!(
        run(
            &job(),
            &offers(),
            &[small],
            &fault,
            &AtomicBool::new(false),
            options()
        )
        .await,
        Err(NumericalError::RecoveryExhausted)
    ));
}

#[tokio::test]
async fn failover_respects_cancellation_and_original_deadline() {
    let stop = AtomicBool::new(true);
    let standby = [standby("node-c")];
    let fault = WorkerFaults::new(vec![("node-b", 0, Failure::Refuse)]);
    assert!(matches!(
        run(&job(), &offers(), &standby, &fault, &stop, options()).await,
        Err(NumericalError::Cancelled)
    ));
    assert!(fault.requests.lock().unwrap().is_empty());
    stop.store(false, Ordering::Release);
    let mut opts = options();
    opts.timeout = Duration::from_millis(20);
    assert!(matches!(
        run(&job(), &offers(), &standby, &StalledTransport, &stop, opts).await,
        Err(NumericalError::Deadline)
    ));
}

#[tokio::test]
async fn prior_attempt_reply_for_the_same_partition_and_round_is_rejected() {
    struct Replay(Mutex<Option<Vec<u8>>>);

    impl NumericalTransport for Replay {
        async fn exchange<'a>(
            &'a self,
            node: &'a str,
            request: Vec<u8>,
        ) -> Result<Vec<u8>, NumericalError> {
            if node == "node-b" {
                return Err(NumericalError::WorkerUnavailable);
            }
            if let Some(saved) = self.0.lock().unwrap().as_ref() {
                return Ok(saved.clone());
            }
            let response = FixtureTransport { corrupt: false }
                .exchange(node, request)
                .await?;
            *self.0.lock().unwrap() = Some(response.clone());
            Ok(response)
        }
    }

    // node-a returns a byte-for-byte previous response for the same shard
    // and input after node-b fails. Only the new attempt differs.
    let result = run(
        &job(),
        &offers(),
        &[standby("node-c")],
        &Replay(Mutex::new(None)),
        &AtomicBool::new(false),
        options(),
    )
    .await;
    assert!(matches!(result, Err(NumericalError::Wire)));
}

#[test]
fn opted_in_accelerator_reserves_device_copy_for_primary_and_standby() {
    let job = job();
    let workers = offers();
    let plan = PartitionPlan::build(&job, matrix().row_offsets, &workers).unwrap();
    let cpu = plan
        .partitions
        .iter()
        .map(|p| partition_reservation(p, plan.rows, false).unwrap().0)
        .sum::<u64>();
    let gpu = plan
        .partitions
        .iter()
        .map(|p| partition_reservation(p, plan.rows, true).unwrap().0)
        .sum::<u64>();
    assert!(gpu > cpu);
    let coordinator = check_budget(&job, &plan, &workers, options(), false, false).unwrap();
    let mut limited = job.clone();
    limited.max_total_workspace_bytes = coordinator + cpu;
    assert!(matches!(
        check_budget(&limited, &plan, &workers, options(), false, true),
        Err(NumericalError::Budget)
    ));
    let cpu_max = plan
        .partitions
        .iter()
        .map(|p| partition_reservation(p, plan.rows, false).unwrap().0)
        .max()
        .unwrap();
    limited.max_total_workspace_bytes = coordinator + cpu + cpu_max;
    assert!(
        FailoverState::admit(&limited, &plan, &[standby("node-c")], coordinator, false).is_ok()
    );
    assert!(matches!(
        FailoverState::admit(&limited, &plan, &[standby("node-c")], coordinator, true),
        Err(NumericalError::Budget)
    ));
}

fn environment_snapshot(generation: u64, pressures: &[(&str, u16)]) -> RecoveryEnvironmentSnapshot {
    RecoveryEnvironmentSnapshot {
        version: 1,
        generation,
        observed_at_unix_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
        observations: pressures
            .iter()
            .map(|&(node, pressure)| RecoveryObservation {
                node_id: node.into(),
                available_workspace_bytes: 2 << 20,
                queue_pressure_bps: pressure,
                network_pressure_bps: pressure,
                execution_pressure_bps: pressure,
                thermal_pressure_bps: pressure,
                power_pressure_bps: pressure,
                recent_failure_pressure_bps: pressure,
                failure_domain: Some("rack-a".into()),
            })
            .collect(),
    }
}

struct UpdatingEnvironmentTransport<'a> {
    faults: WorkerFaults,
    feed: &'a RecoveryEnvironmentFeed,
}

impl NumericalTransport for UpdatingEnvironmentTransport<'_> {
    async fn exchange<'a>(
        &'a self,
        node: &'a str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, NumericalError> {
        let result = self.faults.exchange(node, request).await;
        if matches!(result, Err(NumericalError::WorkerUnavailable)) {
            let (generation, pressures) = if node == "node-b" {
                (
                    2,
                    [
                        ("node-c", 8_000),
                        ("node-d", 1_000),
                        ("node-e", 6_000),
                        ("node-f", 0),
                    ],
                )
            } else {
                (
                    3,
                    [
                        ("node-c", 7_000),
                        ("node-d", 0),
                        ("node-e", 1_000),
                        ("node-f", 0),
                    ],
                )
            };
            self.feed
                .publish(environment_snapshot(generation, &pressures))
                .unwrap();
        }
        result
    }
}

#[tokio::test]
async fn live_environment_updates_rank_only_eligible_unused_standbys_and_keep_residual() {
    let feed = RecoveryEnvironmentFeed::new(Duration::from_secs(30)).unwrap();
    feed.publish(environment_snapshot(1, &[("node-c", 0), ("node-d", 9_000)]))
        .unwrap();
    let transport = UpdatingEnvironmentTransport {
        faults: WorkerFaults::new(vec![
            ("node-b", 1, Failure::Refuse),
            ("node-d", 2, Failure::Refuse),
        ]),
        feed: &feed,
    };
    let mut too_small = standby("node-f");
    too_small.max_rows = 1; // admitted for the other shard, not B's two rows
    let standbys = [
        standby("node-c"),
        standby("node-d"),
        standby("node-e"),
        too_small,
    ];
    let recovered = solve_distributed_lanczos_with_environment(
        matrix(),
        &job(),
        &offers(),
        &transport,
        &AtomicBool::new(false),
        NumericalContinuityOptions {
            solve: options(),
            checkpoint: None,
            standbys: &standbys,
        },
        &feed,
    )
    .await
    .unwrap();
    assert_eq!(recovered.failovers.len(), 2);
    for (event, node, generation) in [
        (&recovered.failovers[0], "node-d", 2),
        (&recovered.failovers[1], "node-e", 3),
    ] {
        assert_eq!(event.replacement_node, node);
        let decision = event.environment.as_ref().unwrap();
        assert_eq!(decision.generation, Some(generation));
        assert_eq!(decision.mode, RecoveryDecisionMode::EnvironmentRanked);
        assert!(!decision.chaos_used);
    }
    assert_eq!(
        recovered.failovers[0]
            .environment
            .as_ref()
            .unwrap()
            .admitted_candidates,
        3
    );
    assert_eq!(
        recovered.failovers[1]
            .environment
            .as_ref()
            .unwrap()
            .admitted_candidates,
        2
    );
    let calls = transport.faults.requests.lock().unwrap();
    assert!(!calls.iter().any(|r| r.node == "node-f"));
    assert!(recovered.eigenpair.residual_norm < 1e-10);
    assert!((recovered.eigenpair.eigenvalue - 4.0).abs() < 1e-10);
}

#[tokio::test]
async fn environmental_ranking_cannot_expand_budget_or_recover_terminal_transport() {
    let feed = RecoveryEnvironmentFeed::new(Duration::from_secs(30)).unwrap();
    feed.publish(environment_snapshot(1, &[("node-c", 0)]))
        .unwrap();
    let workers = offers();
    let job = job();
    let plan = PartitionPlan::build(&job, matrix().row_offsets, &workers).unwrap();
    let coordinator = check_budget(&job, &plan, &workers, options(), false, false).unwrap();
    let standbys = [standby("node-c")];
    let transport = WorkerFaults::new(vec![("node-b", 0, Failure::Transport)]);
    let stop = AtomicBool::new(false);
    let mut small = options();
    small.max_coordinator_workspace_bytes = coordinator;
    assert!(matches!(
        solve_distributed_lanczos_with_environment(
            matrix(),
            &job,
            &workers,
            &transport,
            &stop,
            NumericalContinuityOptions {
                solve: small,
                checkpoint: None,
                standbys: &standbys
            },
            &feed
        )
        .await,
        Err(NumericalError::Budget)
    ));
    assert!(transport.requests.lock().unwrap().is_empty());
    assert!(matches!(
        solve_distributed_lanczos_with_environment(
            matrix(),
            &job,
            &workers,
            &transport,
            &stop,
            NumericalContinuityOptions {
                solve: options(),
                checkpoint: None,
                standbys: &standbys
            },
            &feed
        )
        .await,
        Err(NumericalError::Transport)
    ));
    assert!(!transport
        .requests
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.node == "node-c"));
}

fn trend_feed() -> RecoveryEnvironmentFeed {
    let feed = RecoveryEnvironmentFeed::new_predictive(Duration::from_secs(30)).unwrap();
    let current = environment_snapshot(
        2,
        &[
            ("node-a", 0),
            ("node-b", 6500),
            ("node-c", 2000),
            ("node-d", 2500),
        ],
    );
    let mut previous = environment_snapshot(
        1,
        &[
            ("node-a", 0),
            ("node-b", 1000),
            ("node-c", 0),
            ("node-d", 2500),
        ],
    );
    previous.observed_at_unix_ms = current.observed_at_unix_ms - 1000;
    feed.publish(previous).unwrap();
    feed.publish(current).unwrap();
    feed
}

fn prediction_options(feed: &RecoveryEnvironmentFeed) -> PredictiveRecoveryOptions<'_> {
    PredictiveRecoveryOptions {
        environment: feed,
        horizon: Duration::from_secs(1),
        trigger_pressure_bps: 8000,
    }
}

#[tokio::test]
async fn prediction_prepares_before_failure_and_only_uses_plan_on_real_refusal() {
    let feed = trend_feed();
    let standby_offers = [standby("node-c"), standby("node-d")];
    let healthy = WorkerFaults::new(vec![]);
    let continuity = || NumericalContinuityOptions {
        solve: options(),
        checkpoint: None,
        standbys: &standby_offers,
    };
    let baseline = solve_distributed_lanczos_with_prediction(
        matrix(),
        &job(),
        &offers(),
        &healthy,
        &AtomicBool::new(false),
        continuity(),
        prediction_options(&feed),
    )
    .await
    .unwrap();
    assert!(baseline.failovers.is_empty());
    let readiness = baseline.predictive_readiness.unwrap();
    assert!(readiness.prepared_assignments >= 1);
    assert_eq!(readiness.prepared_replacements_used, 0);
    assert!(!healthy
        .requests
        .lock()
        .unwrap()
        .iter()
        .any(|request| request.node == "node-c" || request.node == "node-d"));
    let faults = WorkerFaults::new(vec![("node-b", 1, Failure::Refuse)]);
    let result = solve_distributed_lanczos_with_prediction(
        matrix(),
        &job(),
        &offers(),
        &faults,
        &AtomicBool::new(false),
        continuity(),
        prediction_options(&feed),
    )
    .await
    .unwrap();
    let event = &result.failovers[0];
    assert_eq!(event.round, 1);
    // C is cheaper NOW, but D is forecast to remain less stressed.
    assert_eq!(event.replacement_node, "node-d");
    let prepared = event.prediction.as_ref().unwrap();
    assert_eq!(prepared.generation, 2);
    assert_eq!(prepared.prepared_before_round, 1);
    assert!(prepared.assignment.active_current_pressure_bps < 8000);
    assert!(prepared.assignment.active_projected_pressure_bps >= 8000);
    let environment = event.environment.as_ref().unwrap();
    assert_eq!(environment.mode, RecoveryDecisionMode::PredictionPrepared);
    assert!(!environment.chaos_used);
    assert_eq!(
        result
            .predictive_readiness
            .unwrap()
            .prepared_replacements_used,
        1
    );
    assert_eq!(result.eigenpair.eigenvalue, baseline.eigenpair.eigenvalue);
    assert!(result.eigenpair.residual_norm < 1e-10);

    let faults = WorkerFaults::new(vec![("node-b", 1, Failure::Refuse)]);
    let measured_only = solve_distributed_lanczos_with_environment(
        matrix(),
        &job(),
        &offers(),
        &faults,
        &AtomicBool::new(false),
        continuity(),
        &feed,
    )
    .await
    .unwrap();
    assert_eq!(measured_only.failovers[0].replacement_node, "node-c");
    assert!(measured_only.predictive_readiness.is_none());
}

struct ChangedPredictionTransport<'a> {
    faults: WorkerFaults,
    feed: &'a RecoveryEnvironmentFeed,
}

impl NumericalTransport for ChangedPredictionTransport<'_> {
    async fn exchange<'a>(
        &'a self,
        node: &'a str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, NumericalError> {
        let response = self.faults.exchange(node, request).await;
        if matches!(response, Err(NumericalError::WorkerUnavailable)) {
            self.feed
                .publish(environment_snapshot(
                    3,
                    &[("node-b", 9000), ("node-c", 0), ("node-d", 9000)],
                ))
                .unwrap();
        }
        response
    }
}

#[tokio::test]
async fn changed_generation_invalidates_prepared_candidate_and_preserves_current_ranking() {
    let feed = trend_feed();
    let transport = ChangedPredictionTransport {
        faults: WorkerFaults::new(vec![("node-b", 1, Failure::Refuse)]),
        feed: &feed,
    };
    let result = solve_distributed_lanczos_with_prediction(
        matrix(),
        &job(),
        &offers(),
        &transport,
        &AtomicBool::new(false),
        NumericalContinuityOptions {
            solve: options(),
            checkpoint: None,
            standbys: &[standby("node-c"), standby("node-d")],
        },
        prediction_options(&feed),
    )
    .await
    .unwrap();
    let event = &result.failovers[0];
    assert_eq!(event.replacement_node, "node-c");
    assert!(event.prediction.is_none());
    let decision = event.environment.as_ref().unwrap();
    assert_eq!(decision.generation, Some(3));
    assert_eq!(decision.mode, RecoveryDecisionMode::EnvironmentRanked);
    assert_eq!(
        result
            .predictive_readiness
            .unwrap()
            .forecast_preferences_rejected,
        1
    );
    assert!(result.eigenpair.residual_norm < 1e-10);
}

#[tokio::test]
async fn prediction_requires_explicit_history_and_workspace_and_cannot_recover_terminal_errors() {
    let feed = trend_feed();
    let stop = AtomicBool::new(false);
    let workers = offers();
    let standbys = [standby("node-c"), standby("node-d")];
    let fault = WorkerFaults::new(vec![("node-b", 0, Failure::Transport)]);
    let normal = RecoveryEnvironmentFeed::new(Duration::from_secs(30)).unwrap();
    assert!(matches!(
        solve_distributed_lanczos_with_prediction(
            matrix(),
            &job(),
            &workers,
            &fault,
            &stop,
            NumericalContinuityOptions {
                solve: options(),
                checkpoint: None,
                standbys: &standbys
            },
            prediction_options(&normal),
        )
        .await,
        Err(NumericalError::InvalidConfiguration)
    ));
    let job = job();
    let plan = PartitionPlan::build(&job, matrix().row_offsets, &workers).unwrap();
    let mut budget = options();
    budget.max_coordinator_workspace_bytes =
        check_budget(&job, &plan, &workers, options(), false, false).unwrap() + 40 * 1024;
    assert!(matches!(
        solve_distributed_lanczos_with_prediction(
            matrix(),
            &job,
            &workers,
            &fault,
            &stop,
            NumericalContinuityOptions {
                solve: budget,
                checkpoint: None,
                standbys: &standbys
            },
            prediction_options(&feed),
        )
        .await,
        Err(NumericalError::Budget)
    ));
    assert!(fault.requests.lock().unwrap().is_empty());
    assert!(matches!(
        solve_distributed_lanczos_with_prediction(
            matrix(),
            &job,
            &workers,
            &fault,
            &stop,
            NumericalContinuityOptions {
                solve: options(),
                checkpoint: None,
                standbys: &standbys
            },
            prediction_options(&feed),
        )
        .await,
        Err(NumericalError::Transport)
    ));
    assert!(!fault
        .requests
        .lock()
        .unwrap()
        .iter()
        .any(|request| request.node == "node-c" || request.node == "node-d"));
}
