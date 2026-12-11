use crate::{Nxr1Frame, SpatiotemporalFrame};
use std::time::Instant;

pub struct ADIAutoTuner {
    pub optimal_queue_depth: usize,
    pub active_hardware_profile: String,
}

impl ADIAutoTuner {
    pub fn new() -> Self {
        println!(
            "\x1b[38;5;136m[AUTO-TUNE] Initializing RIU ADI Dynamic Integration Suite...\x1b[0m"
        );
        Self {
            optimal_queue_depth: 60,
            active_hardware_profile: "64-BIT_ELECTRICAL_FLAT".to_string(),
        }
    }

    pub fn test_encoding_throughput(&self) -> bool {
        let mut frame = Nxr1Frame {
            seq_id: 0,
            x: 0.1,
            y: 0.2,
            z: 0.3,
            u: 0.0,
            v: 0.0,
            w: 0.0,
            fluidity: 0.9,
            drag: 0.1,
            divergence: 0.0,
            payload: vec![0xA5; 256],
        };
        let start = Instant::now();
        let mut encoded_bytes = 0usize;
        for seq_id in 0..10_000 {
            frame.seq_id = seq_id;
            match frame.encode() {
                Ok(encoded) => {
                    encoded_bytes = encoded_bytes.saturating_add(encoded.len());
                    std::hint::black_box(encoded);
                }
                Err(error) => {
                    eprintln!("[TEST: ENCODING] NXR1 serialization failed: {error}");
                    return false;
                }
            }
        }
        let duration = start.elapsed();
        let frames_per_second = 10_000.0 / duration.as_secs_f64().max(f64::MIN_POSITIVE);
        println!(
            "\x1b[38;5;37m[TEST: ENCODING] 10k NXR1 frames ({} bytes) encoded in {:?} ({:.0} frames/s)\x1b[0m",
            encoded_bytes, duration, frames_per_second
        );
        encoded_bytes > 0
    }

    /// Diagnostic queue-allocation timing only. Queue capacity is selected by
    /// measured dataset benchmark profiles, not by this synthetic allocation check.
    pub fn test_enquing_efficiency(&self) -> bool {
        let dummy = SpatiotemporalFrame {
            seq_id: 1,
            x: 0.1,
            y: 0.2,
            z: 0.3,
            u: 0.0,
            v: 0.0,
            w: 0.0,
            fluidity: 0.9,
            drag: 0.1,
            divergence: 0.0,
            payload: [0x00; 16],
        };
        let mut test_queue = Vec::with_capacity(1000);
        let start = Instant::now();
        for _ in 0..1000 {
            test_queue.push(dummy);
        }
        let duration = start.elapsed();
        println!(
            "\x1b[38;5;37m[TEST: ENQUING] 1K Frames Queued in {:?}\x1b[0m",
            duration
        );
        println!(
            "[TEST: ENQUING] Queue depth remains benchmark-controlled (current: {})",
            self.optimal_queue_depth
        );
        true
    }

    pub fn test_data_acquisition(&self) -> bool {
        let acquired_bytes: usize =
            std::mem::size_of::<SpatiotemporalFrame>() * self.optimal_queue_depth;
        println!(
            "\x1b[38;5;37m[TEST: ACQUISITION] Validated block size: {} bytes\x1b[0m",
            acquired_bytes
        );
        acquired_bytes.is_multiple_of(8)
    }

    /// Run basic hardware diagnostics. Runtime queue depth is selected by a
    /// dataset benchmark profile via `apply_dataset_benchmark`.
    pub fn execute_hardware_calibration(&mut self) {
        assert!(self.test_encoding_throughput(), "Encoding Check Failed.");
        assert!(self.test_enquing_efficiency(), "Queue Allocation Failed.");
        assert!(self.test_data_acquisition(), "Acquisition Alignment Fault.");
        println!(
            "\x1b[38;5;136m[AUTO-TUNE] Diagnostics complete. Queue depth remains benchmark-controlled at {}\x1b[0m",
            self.optimal_queue_depth
        );
    }
}

impl Default for ADIAutoTuner {
    fn default() -> Self {
        Self::new()
    }
}


/// Number of fresh Throughput-class broker completions required per feedback
/// window. The controller does no work on the request fast path beyond adding
/// two integer observations to its caller-owned accumulator.
pub const ADI_FEEDBACK_WINDOW_SAMPLES: usize = 32;
const ADI_FEEDBACK_CONFIRM_WINDOWS: u8 = 2;
const ADI_FEEDBACK_MIN_DEPTH: usize = 1;
const ADI_FEEDBACK_MAX_DEPTH: usize = 1024;

/// A bounded recommendation produced from completed BRK2 worker telemetry.
/// This changes YuKKi-OS's future queue/batch policy target; it does not resize
/// Overhauled's internal queues or alter already-submitted work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdiRuntimeAdjustment {
    pub previous_queue_depth: usize,
    pub recommended_queue_depth: usize,
    pub mean_queue_wait_us: u64,
    pub mean_service_time_us: u64,
    pub samples: usize,
}

/// Opt-in, caller-owned feedback state for ADI.
///
/// Construct this after applying a dataset benchmark so the benchmark-selected
/// depth becomes the anchor. Only Throughput-class BRK2 observations are
/// accepted because this controller tunes the dataset/batch queue policy, not
/// control, real-time, exact-CPU, or inference pools.
pub struct AdiRuntimeFeedback {
    baseline_queue_depth: usize,
    minimum_queue_depth: usize,
    maximum_queue_depth: usize,
    window_samples: usize,
    queue_wait_total_us: u128,
    service_time_total_us: u128,
    pressure_windows: u8,
    underutilized_windows: u8,
}

impl AdiRuntimeFeedback {
    /// Enable feedback using the tuner's current (ideally benchmark-selected)
    /// queue depth as the immutable reference point.
    pub fn new(tuner: &ADIAutoTuner) -> Self {
        let baseline = tuner
            .optimal_queue_depth
            .clamp(ADI_FEEDBACK_MIN_DEPTH, ADI_FEEDBACK_MAX_DEPTH);
        Self {
            baseline_queue_depth: baseline,
            minimum_queue_depth: (baseline.saturating_mul(3) / 4).max(ADI_FEEDBACK_MIN_DEPTH),
            maximum_queue_depth: (baseline.saturating_mul(5).saturating_add(3) / 4)
                .clamp(ADI_FEEDBACK_MIN_DEPTH, ADI_FEEDBACK_MAX_DEPTH),
            window_samples: 0,
            queue_wait_total_us: 0,
            service_time_total_us: 0,
            pressure_windows: 0,
            underutilized_windows: 0,
        }
    }

    /// Consume one fresh broker completion. Returns an adjustment only after
    /// two consecutive 32-sample windows agree, providing hysteresis and a
    /// two-window cooldown between changes. Non-Throughput classes are ignored.
    pub fn observe(
        &mut self,
        tuner: &mut ADIAutoTuner,
        telemetry: &crate::worker_policy::WorkerTelemetry,
    ) -> Option<AdiRuntimeAdjustment> {
        if telemetry.worker_class != crate::worker_policy::WorkerClass::Throughput {
            return None;
        }

        self.window_samples += 1;
        self.queue_wait_total_us = self
            .queue_wait_total_us
            .saturating_add(u128::from(telemetry.queue_wait_us));
        self.service_time_total_us = self
            .service_time_total_us
            .saturating_add(u128::from(telemetry.service_time_us));

        if self.window_samples < ADI_FEEDBACK_WINDOW_SAMPLES {
            return None;
        }

        let samples = self.window_samples;
        let mean_queue_wait_us = (self.queue_wait_total_us / samples as u128)
            .min(u128::from(u64::MAX)) as u64;
        let mean_service_time_us = (self.service_time_total_us / samples as u128)
            .min(u128::from(u64::MAX)) as u64;
        self.window_samples = 0;
        self.queue_wait_total_us = 0;
        self.service_time_total_us = 0;

        // Queue wait dominating service indicates sustained admission pressure.
        // A queue wait below one quarter of service time indicates headroom.
        // The wide neutral band prevents noisy measurements from oscillating.
        let increase_depth = if mean_queue_wait_us > mean_service_time_us {
            self.pressure_windows = self.pressure_windows.saturating_add(1);
            self.underutilized_windows = 0;
            if self.pressure_windows >= ADI_FEEDBACK_CONFIRM_WINDOWS {
                Some(false)
            } else {
                None
            }
        } else if u128::from(mean_queue_wait_us).saturating_mul(4)
            < u128::from(mean_service_time_us)
        {
            self.underutilized_windows = self.underutilized_windows.saturating_add(1);
            self.pressure_windows = 0;
            if self.underutilized_windows >= ADI_FEEDBACK_CONFIRM_WINDOWS {
                Some(true)
            } else {
                None
            }
        } else {
            self.pressure_windows = 0;
            self.underutilized_windows = 0;
            None
        }?;

        let previous_queue_depth = tuner
            .optimal_queue_depth
            .clamp(self.minimum_queue_depth, self.maximum_queue_depth);
        let step = (previous_queue_depth / 10).max(1);
        let recommended_queue_depth = if increase_depth {
            previous_queue_depth
                .saturating_add(step)
                .min(self.maximum_queue_depth)
        } else {
            previous_queue_depth
                .saturating_sub(step)
                .max(self.minimum_queue_depth)
        };

        // Reset confirmation counters even at a bound: two new complete
        // windows are required before another policy decision is considered.
        self.pressure_windows = 0;
        self.underutilized_windows = 0;
        if recommended_queue_depth == previous_queue_depth {
            return None;
        }

        tuner.optimal_queue_depth = recommended_queue_depth;
        Some(AdiRuntimeAdjustment {
            previous_queue_depth,
            recommended_queue_depth,
            mean_queue_wait_us,
            mean_service_time_us,
            samples,
        })
    }

    /// Return the immutable benchmark-relative safety envelope.
    pub fn queue_depth_bounds(&self) -> (usize, usize) {
        (self.minimum_queue_depth, self.maximum_queue_depth)
    }

    /// Return the benchmark-selected anchor used for this feedback session.
    pub fn baseline_queue_depth(&self) -> usize {
        self.baseline_queue_depth
    }
}
