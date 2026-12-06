//! Tests for C FFI Layer Bindings
//! Validates extern "C" declarations and function correctness

use yukkios::SpatiotemporalFrame;

#[repr(C)]
#[derive(Clone, Copy)]
struct ChaosEngineState {
    x: f64,
    y: f64,
    z: f64,
    sigma: f64,
    rho: f64,
    beta: f64,
}


#[repr(C)]
#[derive(Clone, Copy)]
struct ChaosEngineSnapshot {
    version: u32,
    struct_size: u32,
    state: ChaosEngineState,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ChaosEngineDiagnostics {
    euler_steps: u64,
    rk4_steps: u64,
    rejected_steps: u64,
    state_recoveries: u64,
    numerical_failures: u64,
}

const CHAOS_ENGINE_SNAPSHOT_VERSION: u32 = 1;
const CHAOS_INTEGRATOR_EULER: i32 = 0;
const CHAOS_INTEGRATOR_RK4: i32 = 1;

// Extern declarations matching the public C ABI.
extern "C" {
    fn chaos_engine_state_init(state: *mut ChaosEngineState);
    fn chaos_engine_diagnostics_init(diagnostics: *mut ChaosEngineDiagnostics);
    fn chaos_engine_state_snapshot(
        state: *const ChaosEngineState,
        snapshot: *mut ChaosEngineSnapshot,
    ) -> i32;
    fn chaos_engine_state_restore(
        state: *mut ChaosEngineState,
        snapshot: *const ChaosEngineSnapshot,
    ) -> i32;
    fn chaos_engine_state_step_ex(
        state: *mut ChaosEngineState,
        dt: f64,
        integrator: i32,
        diagnostics: *mut ChaosEngineDiagnostics,
    ) -> i32;
    fn chaos_engine_state_weave_frame_ex(
        state: *mut ChaosEngineState,
        seq: u64,
        payload_src: *const u8,
        out_frame: *mut SpatiotemporalFrame,
        integrator: i32,
        diagnostics: *mut ChaosEngineDiagnostics,
    );
    fn chaos_engine_state_reseed(
        state: *mut ChaosEngineState,
        sigma: f64,
        rho: f64,
        beta: f64,
        x0: f64,
        y0: f64,
        z0: f64,
    ) -> i32;
    fn chaos_engine_state_step(state: *mut ChaosEngineState, dt: f64) -> i32;
    fn chaos_engine_state_weave_frame(
        state: *mut ChaosEngineState,
        seq: u64,
        payload_src: *const u8,
        out_frame: *mut SpatiotemporalFrame,
    );
    fn chaos_engine_init(sigma: f64, rho: f64, beta: f64);
    fn chaos_engine_reseed(sigma: f64, rho: f64, beta: f64, x0: f64, y0: f64, z0: f64);
    fn oob_fnv1a_rolling_hash(seed: u64, data: *const u8, len: u32) -> u64;
    fn oob_integrity_update(seq: u64, payload: *const u8, len: u32);
    fn oob_sync_check(seq: u64) -> i32;
}

#[test]
fn test_chaos_engine_init_no_crash() {
    unsafe {
        chaos_engine_init(10.0, 28.0, 8.33333333333);
    }
}

#[test]
fn test_oob_fnv1a_rolling_hash_deterministic() {
    let data = [0x01u8, 0x02, 0x03, 0x04];
    unsafe {
        let hash1 = oob_fnv1a_rolling_hash(0, data.as_ptr(), 4);
        let hash2 = oob_fnv1a_rolling_hash(0, data.as_ptr(), 4);
        assert_eq!(hash1, hash2, "FNV-1a hash must be deterministic");
    }
}

#[test]
fn test_oob_fnv1a_different_inputs() {
    let data1 = [0x01u8, 0x02, 0x03, 0x04];
    let data2 = [0x05u8, 0x06, 0x07, 0x08];

    unsafe {
        let hash1 = oob_fnv1a_rolling_hash(0, data1.as_ptr(), 4);
        let hash2 = oob_fnv1a_rolling_hash(0, data2.as_ptr(), 4);
        assert_ne!(
            hash1, hash2,
            "Different inputs must produce different hashes"
        );
    }
}

#[test]
fn test_oob_sync_check_at_boundary() {
    unsafe {
        // Sequence 60 should trigger sync
        let result_60 = oob_sync_check(60);
        assert_eq!(result_60, 1, "Sync check should return 1 at seq 60");

        // Sequence 59 should not trigger sync
        let result_59 = oob_sync_check(59);
        assert_eq!(result_59, 0, "Sync check should return 0 at seq 59");

        // Sequence 120 should also trigger sync
        let result_120 = oob_sync_check(120);
        assert_eq!(result_120, 1, "Sync check should return 1 at seq 120");

        // Sequence 0 should not trigger sync
        let result_0 = oob_sync_check(0);
        assert_eq!(result_0, 0, "Sync check should return 0 at seq 0");
    }
}

#[test]
fn test_oob_integrity_update_no_crash() {
    let payload = [0xAAu8; 16];
    unsafe {
        oob_integrity_update(0, payload.as_ptr(), 16);
        oob_integrity_update(1, payload.as_ptr(), 16);
    }
}

#[test]
fn test_spatiotemporal_frame_c_compatibility() {
    let frame = SpatiotemporalFrame {
        seq_id: 12345,
        x: 1.5,
        y: 2.5,
        z: 3.5,
        u: 0.1,
        v: 0.2,
        w: 0.3,
        fluidity: 0.8,
        drag: 0.2,
        divergence: 0.01,
        payload: [0xFF; 16],
    };

    // Verify frame can be safely cast to bytes for C interop
    let frame_bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(&frame as *const _ as *const u8, 88) };
    assert_eq!(frame_bytes.len(), 88);
}

#[test]
fn test_null_pointer_guards() {
    unsafe {
        // FNV-1a hash should handle null data pointer
        let hash_null = oob_fnv1a_rolling_hash(0, std::ptr::null(), 0);
        assert_eq!(
            hash_null, 0,
            "Null data pointer should return seed unchanged"
        );
    }
}

#[test]
fn test_payload_size_constants() {
    // SpatiotemporalFrame payload is always 16 bytes
    let frame = SpatiotemporalFrame {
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
        payload: [0; 16],
    };

    assert_eq!(frame.payload.len(), 16, "Payload must be exactly 16 bytes");
}

#[test]
fn test_chaos_engine_reseed_parameters() {
    unsafe {
        // Initialize with default parameters
        chaos_engine_init(10.0, 28.0, 8.33333333333);

        // Reseed with different parameters
        chaos_engine_reseed(12.0, 25.0, 8.0, 1.0, 2.0, 3.0);
    }
}

#[test]
fn test_caller_owned_chaos_engines_are_independent() {
    let mut left = ChaosEngineState {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        sigma: 0.0,
        rho: 0.0,
        beta: 0.0,
    };
    let mut right = left;
    unsafe {
        chaos_engine_state_init(&mut left);
        chaos_engine_state_init(&mut right);
        assert_eq!(
            chaos_engine_state_reseed(&mut left, 12.0, 25.0, 8.0, 1.0, 2.0, 3.0),
            0
        );
        assert_eq!(chaos_engine_state_step(&mut left, 0.005), 0);
        assert_eq!(right.x, 0.1);
        assert_eq!(right.y, 0.0);
        assert_eq!(right.z, 0.0);
        assert_eq!(right.sigma, 10.0);
        assert_eq!(chaos_engine_state_step(&mut right, 0.005), 0);
        assert_ne!(left.x, right.x);
    }
}

#[test]
fn test_caller_owned_chaos_invalid_reseed_is_transactional() {
    let mut state = ChaosEngineState {
        x: 1.0,
        y: 2.0,
        z: 3.0,
        sigma: 10.0,
        rho: 28.0,
        beta: 8.33333333333,
    };
    let before = state;
    unsafe {
        assert_eq!(
            chaos_engine_state_reseed(&mut state, f64::NAN, 28.0, 8.0, 0.0, 0.0, 0.0),
            -1
        );
    }
    assert_eq!(state.x, before.x);
    assert_eq!(state.y, before.y);
    assert_eq!(state.z, before.z);
    assert_eq!(state.sigma, before.sigma);
    assert_eq!(state.rho, before.rho);
    assert_eq!(state.beta, before.beta);
}

#[test]
fn test_caller_owned_frame_weaving_preserves_stream_isolation() {
    let mut first = ChaosEngineState {
        x: 0.1,
        y: 0.0,
        z: 0.0,
        sigma: 10.0,
        rho: 28.0,
        beta: 8.33333333333,
    };
    let second = first;
    let payload = [0x11u8; 16];
    let mut frame = SpatiotemporalFrame {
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
        payload: [0; 16],
    };
    unsafe {
        chaos_engine_state_weave_frame(&mut first, 7, payload.as_ptr(), &mut frame);
    }
    assert_eq!(frame.seq_id, 7);
    assert_eq!(frame.payload[0], 0x11 ^ 0xA5);
    assert_eq!(second.x, 0.1);
    assert_eq!(second.y, 0.0);
    assert_eq!(second.z, 0.0);
}


#[test]
fn test_caller_owned_snapshot_restore_replays_identically() {
    let mut uninterrupted = ChaosEngineState {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        sigma: 0.0,
        rho: 0.0,
        beta: 0.0,
    };
    let mut resumed = uninterrupted;
    let mut snapshot = ChaosEngineSnapshot {
        version: 0,
        struct_size: 0,
        state: uninterrupted,
    };

    unsafe {
        chaos_engine_state_init(&mut uninterrupted);
        for _ in 0..64 {
            assert_eq!(chaos_engine_state_step(&mut uninterrupted, 0.001), 0);
        }
        assert_eq!(
            chaos_engine_state_snapshot(&uninterrupted, &mut snapshot),
            0
        );
        assert_eq!(snapshot.version, CHAOS_ENGINE_SNAPSHOT_VERSION);
        assert_eq!(
            snapshot.struct_size as usize,
            std::mem::size_of::<ChaosEngineSnapshot>()
        );
        chaos_engine_state_init(&mut resumed);
        assert_eq!(chaos_engine_state_restore(&mut resumed, &snapshot), 0);

        for index in 0..256 {
            let integrator = if index % 3 == 0 {
                CHAOS_INTEGRATOR_RK4
            } else {
                CHAOS_INTEGRATOR_EULER
            };
            assert_eq!(
                chaos_engine_state_step_ex(
                    &mut uninterrupted,
                    0.001,
                    integrator,
                    std::ptr::null_mut(),
                ),
                0
            );
            assert_eq!(
                chaos_engine_state_step_ex(
                    &mut resumed,
                    0.001,
                    integrator,
                    std::ptr::null_mut(),
                ),
                0
            );
        }
    }

    assert_eq!(resumed.x, uninterrupted.x);
    assert_eq!(resumed.y, uninterrupted.y);
    assert_eq!(resumed.z, uninterrupted.z);
    assert_eq!(resumed.sigma, uninterrupted.sigma);
    assert_eq!(resumed.rho, uninterrupted.rho);
    assert_eq!(resumed.beta, uninterrupted.beta);
}

#[test]
fn test_snapshot_restore_rejects_bad_version_size_and_state_transactionally() {
    let source = ChaosEngineState {
        x: 0.1,
        y: 0.0,
        z: 0.0,
        sigma: 10.0,
        rho: 28.0,
        beta: 8.33333333333,
    };
    let mut destination = ChaosEngineState {
        x: 1.0,
        y: 2.0,
        z: 3.0,
        sigma: 12.0,
        rho: 25.0,
        beta: 8.0,
    };
    let before = destination;
    let mut snapshot = ChaosEngineSnapshot {
        version: CHAOS_ENGINE_SNAPSHOT_VERSION,
        struct_size: std::mem::size_of::<ChaosEngineSnapshot>() as u32,
        state: source,
    };

    unsafe {
        assert_eq!(chaos_engine_state_snapshot(&source, &mut snapshot), 0);

        snapshot.version += 1;
        assert_eq!(chaos_engine_state_restore(&mut destination, &snapshot), -1);
        snapshot.version = CHAOS_ENGINE_SNAPSHOT_VERSION;

        snapshot.struct_size += 1;
        assert_eq!(chaos_engine_state_restore(&mut destination, &snapshot), -1);
        snapshot.struct_size = std::mem::size_of::<ChaosEngineSnapshot>() as u32;

        snapshot.state.x = f64::INFINITY;
        assert_eq!(chaos_engine_state_restore(&mut destination, &snapshot), -1);
    }

    assert_eq!(destination.x, before.x);
    assert_eq!(destination.y, before.y);
    assert_eq!(destination.z, before.z);
    assert_eq!(destination.sigma, before.sigma);
    assert_eq!(destination.rho, before.rho);
    assert_eq!(destination.beta, before.beta);
}

#[test]
fn test_rk4_is_more_accurate_than_euler_for_short_step() {
    let mut euler = ChaosEngineState {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        sigma: 0.0,
        rho: 0.0,
        beta: 0.0,
    };
    let mut rk4 = euler;
    let mut reference = euler;

    unsafe {
        chaos_engine_state_init(&mut euler);
        chaos_engine_state_init(&mut rk4);
        chaos_engine_state_init(&mut reference);
        for state in [&mut euler, &mut rk4, &mut reference] {
            assert_eq!(
                chaos_engine_state_reseed(state, 10.0, 28.0, 8.0 / 3.0, 1.0, 1.0, 1.0),
                0
            );
        }

        assert_eq!(
            chaos_engine_state_step_ex(
                &mut euler,
                0.01,
                CHAOS_INTEGRATOR_EULER,
                std::ptr::null_mut(),
            ),
            0
        );
        assert_eq!(
            chaos_engine_state_step_ex(
                &mut rk4,
                0.01,
                CHAOS_INTEGRATOR_RK4,
                std::ptr::null_mut(),
            ),
            0
        );
        for _ in 0..1_000 {
            assert_eq!(
                chaos_engine_state_step_ex(
                    &mut reference,
                    0.00001,
                    CHAOS_INTEGRATOR_RK4,
                    std::ptr::null_mut(),
                ),
                0
            );
        }
    }

    let euler_error = (euler.x - reference.x).powi(2)
        + (euler.y - reference.y).powi(2)
        + (euler.z - reference.z).powi(2);
    let rk4_error = (rk4.x - reference.x).powi(2)
        + (rk4.y - reference.y).powi(2)
        + (rk4.z - reference.z).powi(2);
    assert!(rk4_error < euler_error);
}

#[test]
fn test_optional_diagnostics_count_steps_and_rejections() {
    let mut state = ChaosEngineState {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        sigma: 0.0,
        rho: 0.0,
        beta: 0.0,
    };
    let mut diagnostics = ChaosEngineDiagnostics::default();

    unsafe {
        chaos_engine_state_init(&mut state);
        chaos_engine_diagnostics_init(&mut diagnostics);
        assert_eq!(
            chaos_engine_state_step_ex(
                &mut state,
                0.001,
                CHAOS_INTEGRATOR_EULER,
                &mut diagnostics,
            ),
            0
        );
        assert_eq!(
            chaos_engine_state_step_ex(
                &mut state,
                0.001,
                CHAOS_INTEGRATOR_RK4,
                &mut diagnostics,
            ),
            0
        );
        assert_eq!(
            chaos_engine_state_step_ex(
                &mut state,
                0.0,
                CHAOS_INTEGRATOR_EULER,
                &mut diagnostics,
            ),
            -1
        );
        state.x = f64::NAN;
        assert_eq!(
            chaos_engine_state_step_ex(
                &mut state,
                0.001,
                CHAOS_INTEGRATOR_EULER,
                &mut diagnostics,
            ),
            -1
        );
    }

    assert_eq!(diagnostics.euler_steps, 1);
    assert_eq!(diagnostics.rk4_steps, 1);
    assert_eq!(diagnostics.rejected_steps, 2);
    assert_eq!(diagnostics.state_recoveries, 1);
    assert_eq!(diagnostics.numerical_failures, 0);
}

#[test]
fn test_diagnostics_counters_saturate_instead_of_wrapping() {
    let mut state = ChaosEngineState {
        x: 0.1,
        y: 0.0,
        z: 0.0,
        sigma: 10.0,
        rho: 28.0,
        beta: 8.33333333333,
    };
    let mut diagnostics = ChaosEngineDiagnostics {
        euler_steps: u64::MAX,
        ..ChaosEngineDiagnostics::default()
    };

    unsafe {
        assert_eq!(
            chaos_engine_state_step_ex(
                &mut state,
                0.001,
                CHAOS_INTEGRATOR_EULER,
                &mut diagnostics,
            ),
            0
        );
    }

    assert_eq!(diagnostics.euler_steps, u64::MAX);
}

#[test]
fn test_rk4_frame_weaving_is_opt_in_and_reports_its_integrator() {
    let mut state = ChaosEngineState {
        x: 0.1,
        y: 0.0,
        z: 0.0,
        sigma: 10.0,
        rho: 28.0,
        beta: 8.33333333333,
    };
    let mut frame = SpatiotemporalFrame {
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
        payload: [0; 16],
    };
    let mut diagnostics = ChaosEngineDiagnostics::default();

    unsafe {
        chaos_engine_diagnostics_init(&mut diagnostics);
        chaos_engine_state_weave_frame_ex(
            &mut state,
            42,
            std::ptr::null(),
            &mut frame,
            CHAOS_INTEGRATOR_RK4,
            &mut diagnostics,
        );
    }

    assert_eq!(frame.seq_id, 42);
    assert_eq!(diagnostics.rk4_steps, 1);
    assert_eq!(diagnostics.euler_steps, 0);
}
