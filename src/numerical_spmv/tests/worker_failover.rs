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
