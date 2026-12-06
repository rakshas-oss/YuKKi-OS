#include "laminar_api.h"
#include <math.h>
#include <string.h>
#include <stdlib.h>

/* Legacy payload binding; compatibility transform, not cryptography. */
#pragma pack(push, 1)
typedef struct {
    uint32_t binding_tag;
    uint8_t  payload_mask[16];
    uint32_t binding_mode;
} LegacyPayloadBinding;
#pragma pack(pop)

#define CHAOS_MAX_ABS_STATE 1.0e6
#define CHAOS_MAX_PARAMETER 1.0e3
#define CHAOS_MAX_STEP 0.01
#define CHAOS_SCHEDULER_STEP 0.001

static int chaos_parameters_valid(double sigma, double rho, double beta) {
    return isfinite(sigma) && isfinite(rho) && isfinite(beta) &&
           sigma > 0.0 && sigma <= CHAOS_MAX_PARAMETER &&
           fabs(rho) <= CHAOS_MAX_PARAMETER &&
           beta > 0.0 && beta <= CHAOS_MAX_PARAMETER;
}

static int chaos_coordinates_valid(double x, double y, double z) {
    return isfinite(x) && isfinite(y) && isfinite(z) &&
           fabs(x) <= CHAOS_MAX_ABS_STATE &&
           fabs(y) <= CHAOS_MAX_ABS_STATE &&
           fabs(z) <= CHAOS_MAX_ABS_STATE;
}

static int chaos_engine_state_valid(const ChaosEngineState *state) {
    return state &&
           chaos_coordinates_valid(state->x, state->y, state->z) &&
           chaos_parameters_valid(state->sigma, state->rho, state->beta);
}

static void chaos_engine_state_reset_coordinates(ChaosEngineState *state) {
    state->x = 0.1;
    state->y = 0.0;
    state->z = 0.0;
}

void chaos_engine_state_init(ChaosEngineState *state) {
    if (!state) return;
    state->sigma = 10.0;
    state->rho = 28.0;
    state->beta = 8.33333333333;
    chaos_engine_state_reset_coordinates(state);
}

int chaos_engine_state_reseed(ChaosEngineState *state,
                              double sigma, double rho, double beta,
                              double x0, double y0, double z0) {
    if (!state || !chaos_parameters_valid(sigma, rho, beta) ||
        !chaos_coordinates_valid(x0, y0, z0)) return -1;
    state->sigma = sigma;
    state->rho = rho;
    state->beta = beta;
    state->x = x0;
    state->y = y0;
    state->z = z0;
    return 0;
}

static void chaos_diagnostics_increment(uint64_t *counter) {
    if (counter && *counter != UINT64_MAX) ++(*counter);
}

void chaos_engine_diagnostics_init(ChaosEngineDiagnostics *diagnostics) {
    if (!diagnostics) return;
    memset(diagnostics, 0, sizeof(*diagnostics));
}

static int chaos_lorenz_derivative(const ChaosEngineState *state,
                                   double x, double y, double z,
                                   double *dx, double *dy, double *dz) {
    if (!state || !dx || !dy || !dz ||
        !chaos_coordinates_valid(x, y, z)) return 0;
    *dx = state->sigma * (y - x);
    *dy = x * (state->rho - z) - y;
    *dz = x * y - state->beta * z;
    return isfinite(*dx) && isfinite(*dy) && isfinite(*dz);
}

int chaos_engine_state_step_ex(ChaosEngineState *state, double dt,
                               ChaosEngineIntegrator integrator,
                               ChaosEngineDiagnostics *diagnostics) {
    double next_x, next_y, next_z;
    double k1x, k1y, k1z;
    double k2x, k2y, k2z;
    double k3x, k3y, k3z;
    double k4x, k4y, k4z;

    if (!state) {
        if (diagnostics) chaos_diagnostics_increment(&diagnostics->rejected_steps);
        return -1;
    }
    if (!chaos_engine_state_valid(state)) {
        chaos_engine_state_init(state);
        if (diagnostics) {
            chaos_diagnostics_increment(&diagnostics->state_recoveries);
            chaos_diagnostics_increment(&diagnostics->rejected_steps);
        }
        return -1;
    }
    if (!isfinite(dt) || dt == 0.0 || fabs(dt) > CHAOS_MAX_STEP ||
        (integrator != CHAOS_INTEGRATOR_EULER &&
         integrator != CHAOS_INTEGRATOR_RK4)) {
        chaos_engine_state_reset_coordinates(state);
        if (diagnostics) chaos_diagnostics_increment(&diagnostics->rejected_steps);
        return -1;
    }

    if (integrator == CHAOS_INTEGRATOR_EULER) {
        if (!chaos_lorenz_derivative(state, state->x, state->y, state->z,
                                     &k1x, &k1y, &k1z)) goto numerical_failure;
        next_x = state->x + dt * k1x;
        next_y = state->y + dt * k1y;
        next_z = state->z + dt * k1z;
    } else {
        if (!chaos_lorenz_derivative(state, state->x, state->y, state->z,
                                     &k1x, &k1y, &k1z)) goto numerical_failure;
        if (!chaos_lorenz_derivative(state,
                state->x + 0.5 * dt * k1x,
                state->y + 0.5 * dt * k1y,
                state->z + 0.5 * dt * k1z,
                &k2x, &k2y, &k2z)) goto numerical_failure;
        if (!chaos_lorenz_derivative(state,
                state->x + 0.5 * dt * k2x,
                state->y + 0.5 * dt * k2y,
                state->z + 0.5 * dt * k2z,
                &k3x, &k3y, &k3z)) goto numerical_failure;
        if (!chaos_lorenz_derivative(state,
                state->x + dt * k3x,
                state->y + dt * k3y,
                state->z + dt * k3z,
                &k4x, &k4y, &k4z)) goto numerical_failure;

        next_x = state->x + (dt / 6.0) * (k1x + 2.0 * k2x + 2.0 * k3x + k4x);
        next_y = state->y + (dt / 6.0) * (k1y + 2.0 * k2y + 2.0 * k3y + k4y);
        next_z = state->z + (dt / 6.0) * (k1z + 2.0 * k2z + 2.0 * k3z + k4z);
    }

    if (!chaos_coordinates_valid(next_x, next_y, next_z)) goto numerical_failure;

    state->x = next_x;
    state->y = next_y;
    state->z = next_z;
    if (diagnostics) {
        if (integrator == CHAOS_INTEGRATOR_EULER) {
            chaos_diagnostics_increment(&diagnostics->euler_steps);
        } else {
            chaos_diagnostics_increment(&diagnostics->rk4_steps);
        }
    }
    return 0;

numerical_failure:
    chaos_engine_state_reset_coordinates(state);
    if (diagnostics) {
        chaos_diagnostics_increment(&diagnostics->numerical_failures);
        chaos_diagnostics_increment(&diagnostics->rejected_steps);
    }
    return -1;
}

int chaos_engine_state_step(ChaosEngineState *state, double dt) {
    return chaos_engine_state_step_ex(state, dt, CHAOS_INTEGRATOR_EULER, NULL);
}

int chaos_engine_state_snapshot(const ChaosEngineState *state,
                                ChaosEngineSnapshot *snapshot) {
    ChaosEngineSnapshot candidate;
    if (!state || !snapshot || !chaos_engine_state_valid(state)) return -1;
    candidate.version = CHAOS_ENGINE_SNAPSHOT_VERSION;
    candidate.struct_size = (uint32_t)sizeof(candidate);
    candidate.state = *state;
    *snapshot = candidate;
    return 0;
}

int chaos_engine_state_restore(ChaosEngineState *state,
                               const ChaosEngineSnapshot *snapshot) {
    if (!state || !snapshot ||
        snapshot->version != CHAOS_ENGINE_SNAPSHOT_VERSION ||
        snapshot->struct_size != (uint32_t)sizeof(*snapshot) ||
        !chaos_engine_state_valid(&snapshot->state)) return -1;
    *state = snapshot->state;
    return 0;
}

int chaos_engine_state_resync(ChaosEngineState *state,
                              double x, double y, double z) {
    if (!state || !chaos_coordinates_valid(x, y, z)) return -1;
    if (!chaos_parameters_valid(state->sigma, state->rho, state->beta)) {
        chaos_engine_state_init(state);
    }
    state->x = x;
    state->y = y;
    state->z = z;
    return 0;
}

double chaos_engine_state_signal(ChaosEngineState *state) {
    if (!state) return 0.0;
    if (!chaos_engine_state_valid(state)) chaos_engine_state_init(state);
    if (chaos_engine_state_step(state, CHAOS_SCHEDULER_STEP) != 0) return 0.0;
    return state->x / (1.0 + fabs(state->x));
}

/* The sole process-global object exists only for the historical ABI wrappers.
 * New consumers should allocate ChaosEngineState in their own context. */
static ChaosEngineState legacy_chaos_state = {
    0.1, 0.0, 0.0, 10.0, 28.0, 8.33333333333
};

void chaos_scheduler_state_init(ChaosSchedulerState *state) {
    chaos_engine_state_init(state);
}

double chaos_scheduler_tiebreak(ChaosSchedulerState *state) {
    return chaos_engine_state_signal(state);
}

/* ABI-compatible singleton wrappers. These retain their historical shared
 * state semantics and require external synchronization when used concurrently. */
void chaos_engine_init(double sigma, double rho, double beta) {
    if (!chaos_parameters_valid(sigma, rho, beta)) return;
    (void)chaos_engine_state_reseed(&legacy_chaos_state, sigma, rho, beta,
                                    0.1, 0.0, 0.0);
}

void chaos_engine_reseed(double sigma, double rho, double beta,
                         double x0, double y0, double z0) {
    (void)chaos_engine_state_reseed(&legacy_chaos_state, sigma, rho, beta,
                                    x0, y0, z0);
}

void generate_lorenz_step(double dt) {
    if (chaos_engine_state_step(&legacy_chaos_state, dt) != 0) {
        /* Preserve the old void API while making invalid input recover safely. */
        chaos_engine_state_reset_coordinates(&legacy_chaos_state);
    }
}

/* Legacy 16-byte payload compatibility transform (C99 compatible). */
int legacy_payload_bind(const uint8_t *raw_payload, size_t len, LegacyPayloadBinding *out_binding) {
    if (!raw_payload || !out_binding) return -1;
    out_binding->binding_tag = 0xAE509001;
    out_binding->binding_mode = 0x3; /* legacy mode marker */

    for (int i = 0; i < 16; i++) {
        out_binding->payload_mask[i] = (i < (int)len) ? (raw_payload[i] ^ 0xA5) : 0x00;
    }
    return 0;
}

/* Retain the historical exported symbol for binary compatibility. */
int unclonable_clifford_bind(const uint8_t *raw_payload, size_t len,
                             LegacyPayloadBinding *out_binding) {
    return legacy_payload_bind(raw_payload, len, out_binding);
}

void chaos_engine_state_weave_frame_ex(ChaosEngineState *state, uint64_t seq,
                                       const uint8_t *payload_src,
                                       SpatiotemporalFrame *out_frame,
                                       ChaosEngineIntegrator integrator,
                                       ChaosEngineDiagnostics *diagnostics) {
    double speed;
    if (!state || !out_frame) return;
    if (payload_src) {
        double sigma = 10.0 + (payload_src[0] / 255.0);
        double rho = 28.0 + (payload_src[1] / 255.0);
        double beta = 8.0 + (payload_src[2] / 255.0);
        if (!chaos_parameters_valid(sigma, rho, beta)) return;
        state->sigma = sigma;
        state->rho = rho;
        state->beta = beta;
    }
    (void)chaos_engine_state_step_ex(state, 0.005, integrator, diagnostics);
    out_frame->seq_id = seq;
    out_frame->x = state->x;
    out_frame->y = state->y;
    out_frame->z = state->z;
    out_frame->u = state->x * 0.125;
    out_frame->v = state->y * 0.25;
    out_frame->w = state->z * 0.5;
    speed = sqrt(state->x * state->x + state->y * state->y + state->z * state->z);
    out_frame->fluidity = (float)(1.0 / (1.0 + exp(-speed / 10.0)));
    out_frame->drag = (float)(1.0f - out_frame->fluidity);
    out_frame->divergence = 0.0;
    memset(out_frame->payload, 0, 16);
    if (payload_src) {
        LegacyPayloadBinding binding;
        if (legacy_payload_bind(payload_src, 16, &binding) == 0) {
            memcpy(out_frame->payload, binding.payload_mask, 16);
        }
    }
}

void chaos_engine_state_weave_frame(ChaosEngineState *state, uint64_t seq,
                                    const uint8_t *payload_src,
                                    SpatiotemporalFrame *out_frame) {
    chaos_engine_state_weave_frame_ex(state, seq, payload_src, out_frame,
                                      CHAOS_INTEGRATOR_EULER, NULL);
}

void weave_spatiotemporal_frame(uint64_t seq, const uint8_t *payload_src,
                                SpatiotemporalFrame *out_frame) {
    chaos_engine_state_weave_frame(&legacy_chaos_state, seq, payload_src, out_frame);
}

/* ===========================================================================
 * OOB Integrity Engine — v6.4.3 Out-of-Band Integrity Edition
 *
 * oob_fnv1a_rolling_hash: FNV-1a–style rolling hash for lightweight OOB
 *   integrity verification of the frame stream.
 *   IMPORTANT: This is an FNV-1a derivative, NOT a BLAKE3 or cryptographic
 *   hash. It is suitable only for non-adversarial integrity checks.
 *
 * 60-frame sync: every OOB_SYNC_PERIOD frames the caller is signalled to
 *   perform an out-of-band integrity sync (oob_sync_check returns 1).
 *
 * Node quarantine/blacklist: up to OOB_MAX_QUARANTINE node UUIDs may be
 *   registered as quarantined via oob_quarantine_node; oob_is_quarantined
 *   returns 1 for any blacklisted UUID prefix (first 36 chars).
 * =========================================================================== */

#define OOB_SYNC_PERIOD    60
#define OOB_MAX_QUARANTINE 64
#define OOB_UUID_LEN       36

/* FNV-1a 64-bit constants */
#define FNV1A_64_OFFSET  UINT64_C(14695981039346656037)
#define FNV1A_64_PRIME   UINT64_C(1099511628211)

static uint64_t g_oob_rolling_hash = FNV1A_64_OFFSET;

/* Quarantine table — static storage, no dynamic allocation required. */
static char g_quarantine_table[OOB_MAX_QUARANTINE][OOB_UUID_LEN + 1];
static int  g_quarantine_count = 0;

/*
 * oob_fnv1a_rolling_hash — FNV-1a derivative rolling hash.
 *
 * Feeds each byte of `data` through the FNV-1a 64-bit algorithm starting
 * from `seed`.  Returns the updated hash state.  NOT a BLAKE3 shim.
 */
uint64_t oob_fnv1a_rolling_hash(uint64_t seed, const uint8_t *data, uint32_t len) {
    uint64_t h = seed;
    uint32_t i;
    if (!data) return h;
    for (i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= FNV1A_64_PRIME;
    }
    return h;
}

/*
 * oob_integrity_update — incorporate one frame's payload into the rolling hash.
 */
void oob_integrity_update(uint64_t seq, const uint8_t *payload, uint32_t len) {
    /* Mix the sequence number into the hash first for ordering sensitivity. */
    uint8_t seq_bytes[8];
    uint32_t i;
    for (i = 0; i < 8; i++) {
        seq_bytes[i] = (uint8_t)(seq >> (i * 8));
    }
    g_oob_rolling_hash = oob_fnv1a_rolling_hash(g_oob_rolling_hash, seq_bytes, 8);
    if (payload && len > 0) {
        g_oob_rolling_hash = oob_fnv1a_rolling_hash(g_oob_rolling_hash, payload, len);
    }
}

/*
 * oob_sync_check — returns 1 when seq is at a 60-frame sync boundary.
 *
 * The caller should perform an OOB integrity sync (e.g., broadcast the
 * current rolling hash to peers for comparison) at every boundary.
 */
int oob_sync_check(uint64_t seq) {
    return (seq > 0 && (seq % OOB_SYNC_PERIOD) == 0) ? 1 : 0;
}

/*
 * oob_quarantine_node — blacklist a node UUID.
 *
 * Only the first OOB_UUID_LEN characters of node_uuid are stored.
 * No-ops if the table is full or uuid is NULL.
 */
void oob_quarantine_node(const char *node_uuid) {
    int i;
    if (!node_uuid || g_quarantine_count >= OOB_MAX_QUARANTINE) return;
    /* Avoid duplicate entries. */
    for (i = 0; i < g_quarantine_count; i++) {
        if (strncmp(g_quarantine_table[i], node_uuid, OOB_UUID_LEN) == 0) return;
    }
    strncpy(g_quarantine_table[g_quarantine_count], node_uuid, OOB_UUID_LEN);
    g_quarantine_table[g_quarantine_count][OOB_UUID_LEN] = '\0';
    g_quarantine_count++;
}

/*
 * oob_is_quarantined — returns 1 if node_uuid is in the quarantine table.
 */
int oob_is_quarantined(const char *node_uuid) {
    int i;
    if (!node_uuid) return 0;
    for (i = 0; i < g_quarantine_count; i++) {
        if (strncmp(g_quarantine_table[i], node_uuid, OOB_UUID_LEN) == 0) return 1;
    }
    return 0;
}

/*
 * force_lorenz_resync — forcibly sets the Lorenz attractor state to the
 * provided (x, y, z) coordinates, triggering an immediate resynchronisation.
 */
void force_lorenz_resync(double x, double y, double z) {
    (void)chaos_engine_state_resync(&legacy_chaos_state, x, y, z);
}
