//! Tests for ADI Auto-Tuning Suite
//! Validates hardware calibration, throughput, and queueing efficiency

use yukkios::adi_auto_tune::ADIAutoTuner;
use yukkios::SpatiotemporalFrame;

#[test]
fn test_adi_auto_tuner_initialization() {
    let tuner = ADIAutoTuner::new();
    assert_eq!(
        tuner.optimal_queue_depth, 60,
        "Default queue depth should be 60"
    );
    assert_eq!(
        tuner.active_hardware_profile, "64-BIT_ELECTRICAL_FLAT",
        "Default hardware profile mismatch"
    );
}

#[test]
fn test_encoding_throughput_passes() {
    let tuner = ADIAutoTuner::new();
    let result = tuner.test_encoding_throughput();
    assert!(
        result,
        "Encoding throughput test should pass on modern hardware"
    );
}

#[test]
fn test_enquing_efficiency_does_not_override_dataset_policy() {
    let tuner = ADIAutoTuner::new();
    tuner.test_enquing_efficiency();
    // Synthetic allocation timing is diagnostic; dataset benchmarks select depth.
    assert_eq!(tuner.optimal_queue_depth, 60);
}

#[test]
fn test_data_acquisition_alignment() {
    let tuner = ADIAutoTuner::new();
    let result = tuner.test_data_acquisition();
    assert!(result, "Data acquisition must pass 8-byte alignment check");
}

#[test]
fn test_hardware_calibration_completes() {
    let mut tuner = ADIAutoTuner::new();
    tuner.execute_hardware_calibration();
    // After calibration, queue depth must be set
    assert!(
        tuner.optimal_queue_depth > 0,
        "Queue depth should be positive after calibration"
    );
}

#[test]
fn test_frame_size_calculation() {
    let _frame = SpatiotemporalFrame {
        seq_id: 0,
        x: 0.0,
        y: 0.0,
        z: 0.0,
        u: 0.0,
        v: 0.0,
        w: 0.0,
        fluidity: 0.0,
        drag: 0.0,
        divergence: 0.0,
        payload: [0u8; 16],
    };

    let frame_size = std::mem::size_of::<SpatiotemporalFrame>();
    assert_eq!(
        frame_size, 88,
        "SpatiotemporalFrame must be exactly 88 bytes"
    );

    // Verify alignment
    assert_eq!(frame_size % 8, 0, "Frame size must be 8-byte aligned");
}

#[test]
fn test_queue_depth_scaling() {
    let tuner = ADIAutoTuner::new();
    tuner.test_enquing_efficiency();

    let depth = tuner.optimal_queue_depth;
    let frame_size = std::mem::size_of::<SpatiotemporalFrame>();
    let total_bytes = depth * frame_size;

    // Sanity check: queue should not exceed 64 KB for typical 60-120 depth
    assert!(
        total_bytes < 64 * 1024,
        "Queue memory footprint too large: {} bytes",
        total_bytes
    );
}


#[cfg(test)]
mod runtime_feedback_tests {
    use super::*;
    use yukkios::{
        adi_auto_tune::{AdiRuntimeFeedback, ADI_FEEDBACK_WINDOW_SAMPLES},
        worker_policy::{WorkerClass, WorkerTelemetry},
    };

    fn telemetry(class: WorkerClass, queue_wait_us: u64, service_time_us: u64) -> WorkerTelemetry {
        WorkerTelemetry {
            worker_class: class,
            queue_wait_us,
            service_time_us,
            worker_id: 7,
            numa_node: Some(0),
        }
    }

    fn feed_window(
        feedback: &mut AdiRuntimeFeedback,
        tuner: &mut ADIAutoTuner,
        queue_wait_us: u64,
        service_time_us: u64,
    ) -> Option<yukkios::adi_auto_tune::AdiRuntimeAdjustment> {
        let mut adjustment = None;
        for _ in 0..ADI_FEEDBACK_WINDOW_SAMPLES {
            adjustment = feedback
                .observe(
                    tuner,
                    &telemetry(WorkerClass::Throughput, queue_wait_us, service_time_us),
                )
                .or(adjustment);
        }
        adjustment
    }

    #[test]
    fn feedback_requires_two_pressure_windows_then_reduces_future_depth() {
        let mut tuner = ADIAutoTuner::new();
        tuner.optimal_queue_depth = 100;
        let mut feedback = AdiRuntimeFeedback::new(&tuner);

        assert!(feed_window(&mut feedback, &mut tuner, 200, 100).is_none());
        let adjustment = feed_window(&mut feedback, &mut tuner, 200, 100).unwrap();

        assert_eq!(adjustment.previous_queue_depth, 100);
        assert_eq!(adjustment.recommended_queue_depth, 90);
        assert_eq!(adjustment.mean_queue_wait_us, 200);
        assert_eq!(adjustment.mean_service_time_us, 100);
        assert_eq!(tuner.optimal_queue_depth, 90);
    }

    #[test]
    fn feedback_increases_depth_only_after_confirmed_headroom() {
        let mut tuner = ADIAutoTuner::new();
        tuner.optimal_queue_depth = 100;
        let mut feedback = AdiRuntimeFeedback::new(&tuner);

        assert!(feed_window(&mut feedback, &mut tuner, 10, 100).is_none());
        let adjustment = feed_window(&mut feedback, &mut tuner, 10, 100).unwrap();
        assert_eq!(adjustment.recommended_queue_depth, 110);
    }

    #[test]
    fn non_throughput_classes_do_not_influence_dataset_policy() {
        let mut tuner = ADIAutoTuner::new();
        let mut feedback = AdiRuntimeFeedback::new(&tuner);
        for _ in 0..(ADI_FEEDBACK_WINDOW_SAMPLES * 4) {
            assert!(feedback
                .observe(&mut tuner, &telemetry(WorkerClass::Control, 10_000, 1))
                .is_none());
        }
        assert_eq!(tuner.optimal_queue_depth, 60);
    }

    #[test]
    fn feedback_stays_within_benchmark_relative_bounds() {
        let mut tuner = ADIAutoTuner::new();
        tuner.optimal_queue_depth = 100;
        let mut feedback = AdiRuntimeFeedback::new(&tuner);
        assert_eq!(feedback.baseline_queue_depth(), 100);
        assert_eq!(feedback.queue_depth_bounds(), (75, 125));

        for _ in 0..40 {
            let _ = feed_window(&mut feedback, &mut tuner, 10_000, 1);
        }
        assert_eq!(tuner.optimal_queue_depth, 75);

        for _ in 0..40 {
            let _ = feed_window(&mut feedback, &mut tuner, 0, 100_000);
        }
        assert_eq!(tuner.optimal_queue_depth, 125);
    }

    #[test]
    fn neutral_windows_reset_hysteresis_without_adjustment() {
        let mut tuner = ADIAutoTuner::new();
        tuner.optimal_queue_depth = 100;
        let mut feedback = AdiRuntimeFeedback::new(&tuner);
        assert!(feed_window(&mut feedback, &mut tuner, 200, 100).is_none());
        assert!(feed_window(&mut feedback, &mut tuner, 100, 100).is_none());
        assert!(feed_window(&mut feedback, &mut tuner, 200, 100).is_none());
        assert_eq!(tuner.optimal_queue_depth, 100);
    }
}
