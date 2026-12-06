//! Focused microbenchmarks for the optional Lorenz integrators.
//! These isolate numerical-step cost; they are not end-to-end workload claims.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use std::hint::black_box;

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
#[derive(Clone, Copy, Default)]
struct ChaosEngineDiagnostics {
    euler_steps: u64,
    rk4_steps: u64,
    rejected_steps: u64,
    state_recoveries: u64,
    numerical_failures: u64,
}

const CHAOS_INTEGRATOR_EULER: i32 = 0;
const CHAOS_INTEGRATOR_RK4: i32 = 1;

// Cargo's standalone bench target does not inherit the native library
// link directive from the package library target. Link the build.rs-produced
// archive explicitly so this benchmark exercises the real C implementation.
#[link(name = "yukki_native", kind = "static")]
extern "C" {
    fn chaos_engine_state_step_ex(
        state: *mut ChaosEngineState,
        dt: f64,
        integrator: i32,
        diagnostics: *mut ChaosEngineDiagnostics,
    ) -> i32;
}

const INITIAL_STATE: ChaosEngineState = ChaosEngineState {
    x: 1.0,
    y: 1.0,
    z: 1.0,
    sigma: 10.0,
    rho: 28.0,
    beta: 8.0 / 3.0,
};

fn bench_integrators(c: &mut Criterion) {
    c.bench_function("lorenz_euler_step_without_diagnostics", |b| {
        b.iter_batched(
            || INITIAL_STATE,
            |mut state| {
                let result = unsafe {
                    chaos_engine_state_step_ex(
                        &mut state,
                        black_box(0.001),
                        CHAOS_INTEGRATOR_EULER,
                        std::ptr::null_mut(),
                    )
                };
                black_box((result, state));
            },
            BatchSize::SmallInput,
        )
    });

    c.bench_function("lorenz_rk4_step_without_diagnostics", |b| {
        b.iter_batched(
            || INITIAL_STATE,
            |mut state| {
                let result = unsafe {
                    chaos_engine_state_step_ex(
                        &mut state,
                        black_box(0.001),
                        CHAOS_INTEGRATOR_RK4,
                        std::ptr::null_mut(),
                    )
                };
                black_box((result, state));
            },
            BatchSize::SmallInput,
        )
    });

    c.bench_function("lorenz_euler_step_with_diagnostics", |b| {
        b.iter_batched(
            || (INITIAL_STATE, ChaosEngineDiagnostics::default()),
            |(mut state, mut diagnostics)| {
                let result = unsafe {
                    chaos_engine_state_step_ex(
                        &mut state,
                        black_box(0.001),
                        CHAOS_INTEGRATOR_EULER,
                        &mut diagnostics,
                    )
                };
                black_box((result, state, diagnostics));
            },
            BatchSize::SmallInput,
        )
    });

    c.bench_function("lorenz_rk4_step_with_diagnostics", |b| {
        b.iter_batched(
            || (INITIAL_STATE, ChaosEngineDiagnostics::default()),
            |(mut state, mut diagnostics)| {
                let result = unsafe {
                    chaos_engine_state_step_ex(
                        &mut state,
                        black_box(0.001),
                        CHAOS_INTEGRATOR_RK4,
                        &mut diagnostics,
                    )
                };
                black_box((result, state, diagnostics));
            },
            BatchSize::SmallInput,
        )
    });
}

criterion_group!(chaos_engine_integrator_benches, bench_integrators);
criterion_main!(chaos_engine_integrator_benches);
