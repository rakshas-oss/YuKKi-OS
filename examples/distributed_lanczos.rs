//! Explicit native-only YCSR1 -> authenticated two-or-more-worker Lanczos example.
#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::{
        collections::BTreeMap,
        fs::File,
        io::Read,
        path::Path,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Duration,
    };

    use serde::Deserialize;
    use yukkios::{
        distributed_eigensolver::{DistributedEigenJob, WorkerOffer, MAX_DISTRIBUTED_NODES},
        numerical_spmv::{
            matrix_digest_hex, solve_distributed_lanczos_with_environment,
            solve_distributed_lanczos_with_failover, solve_distributed_lanczos_with_prediction,
            CheckpointMode, LanczosCheckpoint, MtlsNumericalTransport, NumericalBackend,
            NumericalContinuityOptions, NumericalCsr, NumericalSolveOptions, NumericalWorkerConfig,
            PredictiveRecoveryOptions, RecoveryEnvironmentFeed, RecoveryEnvironmentSnapshot,
            MAX_NUMERICAL_NONZEROS, MAX_NUMERICAL_ROWS,
        },
    };
    use zeroize::Zeroizing;

    const MAX_MATRIX_BYTES: usize = 24 + (MAX_NUMERICAL_ROWS + 1) * 8 + MAX_NUMERICAL_NONZEROS * 12;
    const MAX_CONFIG_BYTES: usize = 256 * 1024;
    const MAX_PEM_BYTES: usize = 128 * 1024;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Worker {
        node_id: String,
        origin: String,
        identity_path: String,
        ca_path: String,
        max_rows: usize,
        max_nonzeros: u64,
        max_workspace_bytes: u64,
        compute_weight: u32,
        #[serde(default)]
        backend: Option<NumericalBackend>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryConfig {
        max_age_seconds: u64,
        snapshot: RecoveryEnvironmentSnapshot,
        #[serde(default)]
        prediction: Option<PredictionConfig>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PredictionConfig {
        horizon_seconds: u64,
        trigger_pressure_bps: u16,
        previous_snapshot: RecoveryEnvironmentSnapshot,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        job_id: String,
        max_iterations: usize,
        tolerance: f64,
        seed: u64,
        timeout_seconds: u64,
        max_workspace_bytes_per_node: u64,
        max_total_workspace_bytes: u64,
        max_coordinator_workspace_bytes: u64,
        workers: Vec<Worker>,
        #[serde(default)]
        standby_workers: Vec<Worker>,
        #[serde(default)]
        recovery_environment: Option<RecoveryConfig>,
    }

    type AnyError = Box<dyn std::error::Error>;

    fn read_limited(path: &str, limit: usize) -> Result<Vec<u8>, AnyError> {
        let mut data = Vec::new();
        File::open(path)?
            .take((limit + 1) as u64)
            .read_to_end(&mut data)?;
        if data.len() > limit {
            return Err("input exceeds configured byte ceiling".into());
        }
        Ok(data)
    }

    struct OwnedCsr {
        rows: usize,
        offsets: Vec<u64>,
        columns: Vec<u32>,
        values: Vec<f64>,
    }

    impl OwnedCsr {
        fn read(bytes: &[u8]) -> Result<Self, AnyError> {
            if bytes.len() < 24 || &bytes[..8] != b"YCSR1\0\0\0" {
                return Err("invalid YCSR1 header".into());
            }
            let rows = usize::try_from(u64::from_le_bytes(bytes[8..16].try_into()?))?;
            let nnz = usize::try_from(u64::from_le_bytes(bytes[16..24].try_into()?))?;
            if !(2..=MAX_NUMERICAL_ROWS).contains(&rows)
                || nnz > MAX_NUMERICAL_NONZEROS
                || bytes.len() != 24 + (rows + 1) * 8 + nnz * 12
            {
                return Err("YCSR1 dimensions or length outside numerical preview bounds".into());
            }
            let offset_end = 24 + (rows + 1) * 8;
            let column_end = offset_end + nnz * 4;
            let (offset_chunks, _) = bytes[24..offset_end].as_chunks::<8>();
            let (column_chunks, _) = bytes[offset_end..column_end].as_chunks::<4>();
            let (value_chunks, _) = bytes[column_end..].as_chunks::<8>();
            let offsets = offset_chunks
                .iter()
                .copied()
                .map(u64::from_le_bytes)
                .collect();
            let columns = column_chunks
                .iter()
                .copied()
                .map(u32::from_le_bytes)
                .collect();
            let values = value_chunks
                .iter()
                .copied()
                .map(f64::from_le_bytes)
                .collect();
            Ok(Self {
                rows,
                offsets,
                columns,
                values,
            })
        }

        fn view(&self) -> NumericalCsr<'_> {
            NumericalCsr {
                rows: self.rows,
                row_offsets: &self.offsets,
                column_indices: &self.columns,
                values: &self.values,
            }
        }
    }

    pub async fn run() -> Result<(), AnyError> {
        let args: Vec<_> = std::env::args().collect();
        const USAGE: &str = "usage: distributed_lanczos MATRIX.ycsr1 CONFIG.json \
            [--checkpoint DIR KEY_FILE | --resume DIR KEY_FILE]";
        let checkpoint = match args.as_slice() {
            [_, _, _] => None,
            [_, _, _, flag, directory, key_file] => {
                let mode = match flag.as_str() {
                    "--checkpoint" => CheckpointMode::Create,
                    "--resume" => CheckpointMode::Resume,
                    _ => return Err(USAGE.into()),
                };
                let mut key = Zeroizing::new([0u8; 32]);
                let mut file = File::open(key_file)?;
                let metadata = file.metadata()?;
                if !metadata.is_file() || metadata.len() != key.len() as u64 {
                    return Err(
                        "checkpoint key must be a file containing exactly 32 raw bytes".into(),
                    );
                }
                file.read_exact(key.as_mut())?;
                Some((mode, Path::new(directory), key))
            }
            _ => return Err(USAGE.into()),
        };
        let matrix = OwnedCsr::read(&read_limited(&args[1], MAX_MATRIX_BYTES)?)?;
        let config: Config = serde_json::from_slice(&read_limited(&args[2], MAX_CONFIG_BYTES)?)?;
        if !(2..=MAX_DISTRIBUTED_NODES).contains(&config.workers.len())
            || config.workers.len() + config.standby_workers.len() > MAX_DISTRIBUTED_NODES
            || config.timeout_seconds == 0
            || config.timeout_seconds > 600
        {
            return Err("invalid worker count or deadline".into());
        }

        let environment = match config.recovery_environment {
            Some(recovery) => {
                let max_age = Duration::from_secs(recovery.max_age_seconds);
                let (feed, prediction) = if let Some(prediction) = recovery.prediction {
                    let feed = RecoveryEnvironmentFeed::new_predictive(max_age)?;
                    feed.publish(prediction.previous_snapshot)?;
                    (
                        feed,
                        Some((
                            Duration::from_secs(prediction.horizon_seconds),
                            prediction.trigger_pressure_bps,
                        )),
                    )
                } else {
                    (RecoveryEnvironmentFeed::new(max_age)?, None)
                };
                feed.publish(recovery.snapshot)?;
                Some((feed, prediction))
            }
            None => None,
        };
        let all_workers: Vec<_> = config
            .workers
            .iter()
            .chain(&config.standby_workers)
            .collect();
        let mut materials = Vec::with_capacity(all_workers.len());
        for worker in &all_workers {
            materials.push((
                Zeroizing::new(read_limited(&worker.identity_path, MAX_PEM_BYTES)?),
                read_limited(&worker.ca_path, MAX_PEM_BYTES)?,
            ));
        }
        let worker_configs: Vec<_> = all_workers
            .iter()
            .zip(&materials)
            .map(|(worker, (identity, ca))| NumericalWorkerConfig {
                node_id: &worker.node_id,
                origin: &worker.origin,
                client_identity_pem: identity.as_slice(),
                server_ca_pem: ca,
            })
            .collect();
        let offers: Vec<_> = all_workers
            .iter()
            .map(|worker| WorkerOffer {
                node_id: worker.node_id.clone(),
                max_rows: worker.max_rows,
                max_nonzeros: worker.max_nonzeros,
                max_workspace_bytes: worker.max_workspace_bytes,
                compute_weight: worker.compute_weight,
            })
            .collect();
        let backends: BTreeMap<_, _> = all_workers
            .iter()
            .filter_map(|worker| {
                worker
                    .backend
                    .map(|backend| (worker.node_id.as_str(), backend))
            })
            .collect();
        let transport = MtlsNumericalTransport::new_with_backends(
            &worker_configs,
            &backends,
            Duration::from_secs(config.timeout_seconds.min(30)),
        )?;
        let view = matrix.view();
        let job = DistributedEigenJob {
            job_id: config.job_id,
            matrix_digest_sha256: matrix_digest_hex(&view.digest()?),
            rows: view.rows,
            nonzeros: view.values.len() as u64,
            symmetric: true,
            max_iterations: config.max_iterations,
            tolerance: config.tolerance,
            seed: config.seed,
            max_workspace_bytes_per_node: config.max_workspace_bytes_per_node,
            max_total_workspace_bytes: config.max_total_workspace_bytes,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let trigger = stop.clone();
        let signal = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                trigger.store(true, Ordering::Release);
            }
        });
        let options = NumericalSolveOptions {
            timeout: Duration::from_secs(config.timeout_seconds),
            max_coordinator_workspace_bytes: config.max_coordinator_workspace_bytes,
        };
        let checkpoint = checkpoint
            .as_ref()
            .map(|(mode, directory, key)| LanczosCheckpoint {
                mode: *mode,
                directory,
                key,
            });
        let (primaries, standbys) = offers.split_at(config.workers.len());
        let continuity = NumericalContinuityOptions {
            solve: options,
            checkpoint,
            standbys,
        };
        let result = if let Some((feed, prediction)) = &environment {
            if let Some((horizon, trigger_pressure_bps)) = prediction {
                solve_distributed_lanczos_with_prediction(
                    view,
                    &job,
                    primaries,
                    &transport,
                    &stop,
                    continuity,
                    PredictiveRecoveryOptions {
                        environment: feed,
                        horizon: *horizon,
                        trigger_pressure_bps: *trigger_pressure_bps,
                    },
                )
                .await
            } else {
                solve_distributed_lanczos_with_environment(
                    view, &job, primaries, &transport, &stop, continuity, feed,
                )
                .await
            }
        } else {
            solve_distributed_lanczos_with_failover(
                view, &job, primaries, &transport, &stop, continuity,
            )
            .await
        };
        signal.abort();
        let result = result?;
        let pair = result.eigenpair;
        let mut output = serde_json::json!({
            "attempt": uuid::Uuid::from_bytes(pair.attempt).to_string(),
            "matrix_digest_sha256": matrix_digest_hex(&pair.matrix_digest),
            "eigenvalue": pair.eigenvalue,
            "eigenvector": pair.eigenvector,
            "residual_norm": pair.residual_norm,
            "iterations": pair.iterations
        });
        if !standbys.is_empty() {
            output["failovers"] = serde_json::to_value(result.failovers)?;
        }
        if let Some(readiness) = result.predictive_readiness {
            output["predictive_readiness"] = serde_json::to_value(readiness)?;
        }
        println!("{output}");
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    native::run().await
}

#[cfg(target_arch = "wasm32")]
fn main() {}
