// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::{fs, path::PathBuf, sync::Mutex};

const KEY: &[u8; 32] = &[0x7c; 32];

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("yukki-lanczos-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn config(&self, mode: CheckpointMode) -> LanczosCheckpoint<'_> {
        LanczosCheckpoint {
            directory: &self.0,
            mode,
            key: KEY,
        }
    }

    async fn run(
        &self,
        mode: CheckpointMode,
        transport: &impl NumericalTransport,
    ) -> Result<NumericalEigenpair, NumericalError> {
        solve_distributed_lanczos_with_checkpoint(
            matrix(),
            &job(),
            &offers(),
            transport,
            &AtomicBool::new(false),
            options(),
            self.config(mode),
        )
        .await
    }

    async fn interrupt(&self) -> [u8; 16] {
        let transport = RecordingTransport {
            fail_after: Some(3),
            ..Default::default()
        };
        let result = self.run(CheckpointMode::Create, &transport).await;
        assert!(matches!(result, Err(NumericalError::Transport)));
        let calls = transport.calls.into_inner().unwrap();
        assert_eq!(calls.iter().map(|x| x.1).collect::<Vec<_>>(), [0, 0, 1, 1]);
        calls[0].0
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct RecordingTransport {
    calls: Mutex<Vec<([u8; 16], usize)>>,
    fail_after: Option<usize>,
}

impl NumericalTransport for RecordingTransport {
    async fn exchange<'a>(
        &'a self,
        node: &'a str,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, NumericalError> {
        {
            let mut calls = self.calls.lock().unwrap();
            calls.push((request[8..24].try_into().unwrap(), read_u32(&request, 56)));
            if self.fail_after == Some(calls.len() - 1) {
                return Err(NumericalError::Transport);
            }
        }
        FixtureTransport { corrupt: false }
            .exchange(node, request)
            .await
    }
}

#[tokio::test]
async fn partial_round_is_replayed_under_a_new_attempt_with_identical_results() {
    let dir = Directory::new();
    let previous = dir.interrupt().await;
    fs::write(dir.0.join("lanczos.pending"), b"interrupted write").unwrap();
    let transport = RecordingTransport::default();
    let mut shuffled = offers();
    shuffled.reverse();
    let stop = AtomicBool::new(false);
    let resumed = solve_distributed_lanczos_with_checkpoint(
        matrix(),
        &job(),
        &shuffled,
        &transport,
        &stop,
        options(),
        dir.config(CheckpointMode::Resume),
    )
    .await
    .unwrap();
    assert_ne!(previous, resumed.attempt);
    let calls = transport.calls.into_inner().unwrap();
    assert!(calls.iter().all(|x| x.0 == resumed.attempt));
    assert_eq!(calls.iter().map(|x| x.1).collect::<Vec<_>>(), [1, 1, 2, 2]);
    assert!(!dir.0.join("lanczos.pending").exists());
    let mut control = solve_distributed_lanczos(
        matrix(),
        &job(),
        &offers(),
        &FixtureTransport { corrupt: false },
        &stop,
        options(),
    )
    .await
    .unwrap();
    control.attempt = resumed.attempt;
    assert_eq!(control, resumed);
    // The newest checkpoint now contains two full rounds and no final result.
    let again = RecordingTransport::default();
    let result = dir.run(CheckpointMode::Resume, &again).await.unwrap();
    assert_ne!(result.attempt, resumed.attempt);
    assert_eq!(again.calls.into_inner().unwrap(), [(result.attempt, 2); 2]);
    assert_eq!(result.eigenvector, resumed.eigenvector);
}

#[tokio::test]
async fn resume_rejects_incompatible_jobs_plans_and_keys_before_dispatch() {
    let dir = Directory::new();
    dir.interrupt().await;
    let transport = RecordingTransport::default();
    let stop = AtomicBool::new(false);
    let changed = NumericalCsr {
        values: &[4.0, 1.0, 1.0, 3.0, 1.0],
        ..matrix()
    };
    for variation in 0..8 {
        let mut job = job();
        let mut workers = offers();
        let mut input = matrix();
        let mut config = dir.config(CheckpointMode::Resume);
        match variation {
            0 => job.seed += 1,
            1 => job.job_id.push('x'),
            2 => job.tolerance *= 2.0,
            3 => job.max_iterations -= 1,
            4 => workers[0].node_id = "node-c".into(),
            5 => workers[0].compute_weight = 2,
            6 => {
                input = changed;
                job.matrix_digest_sha256 = matrix_digest_hex(&input.digest().unwrap());
            }
            _ => config.key = &[0x2a; 32],
        }
        let result = solve_distributed_lanczos_with_checkpoint(
            input,
            &job,
            &workers,
            &transport,
            &stop,
            options(),
            config,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(NumericalError::Checkpoint(CheckpointError::Invalid))
            ),
            "variation {variation}: {result:?}"
        );
    }
    assert!(transport.calls.into_inner().unwrap().is_empty());
}

#[tokio::test]
async fn missing_corrupt_and_oversized_files_never_fall_back_or_overwrite() {
    let dir = Directory::new();
    let transport = RecordingTransport::default();
    let path = dir.0.join("lanczos.chk");
    assert!(matches!(
        dir.run(CheckpointMode::Resume, &transport).await,
        Err(NumericalError::Checkpoint(CheckpointError::Io(_)))
    ));
    dir.interrupt().await;
    let original = fs::read(&path).unwrap();
    assert!(matches!(
        dir.run(CheckpointMode::Create, &transport).await,
        Err(NumericalError::Checkpoint(CheckpointError::Exists))
    ));
    assert_eq!(fs::read(&path).unwrap(), original);
    let mut damaged = original.clone();
    damaged[45] ^= 1;
    for bytes in [
        damaged,
        original[..original.len() - 1].to_vec(),
        vec![0; 8192],
        Vec::new(),
    ] {
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            dir.run(CheckpointMode::Resume, &transport).await,
            Err(NumericalError::Checkpoint(CheckpointError::Invalid))
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    assert!(transport.calls.into_inner().unwrap().is_empty());
}

#[tokio::test]
async fn cancellation_deadline_and_storage_failure_preserve_the_previous_boundary() {
    let dir = Directory::new();
    dir.interrupt().await;
    let path = dir.0.join("lanczos.chk");
    let previous = fs::read(&path).unwrap();
    let stop = AtomicBool::new(false);
    let mut short = options();
    short.timeout = Duration::from_millis(30);
    let result = solve_distributed_lanczos_with_checkpoint(
        matrix(),
        &job(),
        &offers(),
        &StalledTransport,
        &stop,
        short,
        dir.config(CheckpointMode::Resume),
    )
    .await;
    assert!(matches!(result, Err(NumericalError::Deadline)));
    stop.store(true, Ordering::Release);
    let result = solve_distributed_lanczos_with_checkpoint(
        matrix(),
        &job(),
        &offers(),
        &StalledTransport,
        &stop,
        options(),
        dir.config(CheckpointMode::Resume),
    )
    .await;
    assert!(matches!(result, Err(NumericalError::Cancelled)));
    let pending = dir.0.join("lanczos.pending");
    fs::create_dir(&pending).unwrap();
    assert!(matches!(
        dir.run(CheckpointMode::Resume, &FixtureTransport { corrupt: false })
            .await,
        Err(NumericalError::Checkpoint(CheckpointError::Io(_)))
    ));
    assert_eq!(fs::read(&path).unwrap(), previous);
    fs::remove_dir(pending).unwrap();
    dir.run(CheckpointMode::Resume, &FixtureTransport { corrupt: false })
        .await
        .unwrap();
}

#[tokio::test]
async fn competing_coordinators_and_insufficient_snapshot_budget_are_rejected() {
    let dir = Directory::new();
    let job = job();
    let workers = offers();
    let stop = AtomicBool::new(false);
    let transport = RecordingTransport::default();
    let plan = PartitionPlan::build(&job, matrix().row_offsets, &workers).unwrap();
    let (session, _) = checkpoint::Session::open(
        dir.config(CheckpointMode::Create),
        &job,
        &plan,
        matrix().digest().unwrap(),
        &stop,
        Instant::now() + options().timeout,
    )
    .await
    .unwrap();
    assert!(matches!(
        dir.run(CheckpointMode::Create, &transport).await,
        Err(NumericalError::Checkpoint(CheckpointError::Busy))
    ));
    drop(session);
    let mut limited = options();
    limited.max_coordinator_workspace_bytes =
        check_budget(&job, &plan, &workers, options(), false, false).unwrap();
    let result = solve_distributed_lanczos_with_checkpoint(
        matrix(),
        &job,
        &workers,
        &transport,
        &stop,
        limited,
        dir.config(CheckpointMode::Create),
    )
    .await;
    assert!(matches!(result, Err(NumericalError::Budget)));
    assert!(transport.calls.into_inner().unwrap().is_empty());
}

#[tokio::test]
async fn restored_solve_still_checks_the_original_matrix_residual() {
    let dir = Directory::new();
    dir.interrupt().await;
    assert!(matches!(
        dir.run(CheckpointMode::Resume, &ZeroTransport).await,
        Err(NumericalError::NotConverged)
    ));
}
