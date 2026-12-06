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

static int chaos_scheduler_state_valid(const ChaosSchedulerState *state) {
    return state &&
           chaos_coordinates_valid(state->x, state->y, state->z) &&
           chaos_parameters_valid(state->sigma, state->rho, state->beta);
}

static double x_state = 0.1;
static double y_state = 0.0;
static double z_state = 0.0;
static double sigma_param = 10.0;
static double rho_param = 28.0;
static double beta_param = 8.33333333333;

/* Independent, caller-owned Lorenz state for scheduling hints. Unlike the
 * legacy frame engine above, these functions have no shared mutable state. */
void chaos_scheduler_state_init(ChaosSchedulerState *state) {
    if (!state) return;
    state->x = 0.1; state->y = 0.0; state->z = 0.0;
    state->sigma = 10.0; state->rho = 28.0; state->beta = 8.33333333333;
}

double chaos_scheduler_tiebreak(ChaosSchedulerState *state) {
    double dx, dy, dz;
    if (!state) return 0.0;
    if (!chaos_scheduler_state_valid(state)) chaos_scheduler_state_init(state);
    dx = state->sigma * (state->y - state->x);
    dy = state->x * (state->rho - state->z) - state->y;
    dz = state->x * state->y - state->beta * state->z;
    state->x += dx * CHAOS_SCHEDULER_STEP;
    state->y += dy * CHAOS_SCHEDULER_STEP;
    state->z += dz * CHAOS_SCHEDULER_STEP;
    if (!chaos_coordinates_valid(state->x, state->y, state->z)) {
        chaos_scheduler_state_init(state);
        return 0.0;
    }
    /* Bounded advisory signal only; never a load or compute-cost estimate. */
    return state->x / (1.0 + fabs(state->x));
}

void chaos_engine_init(double sigma, double rho, double beta) {
    if (!chaos_parameters_valid(sigma, rho, beta)) return;
    sigma_param = sigma; rho_param = rho; beta_param = beta;
    x_state = 0.1; y_state = 0.0; z_state = 0.0;
}

void chaos_engine_reseed(double sigma, double rho, double beta,
                         double x0, double y0, double z0) {
    if (!chaos_parameters_valid(sigma, rho, beta) ||
        !chaos_coordinates_valid(x0, y0, z0)) return;
    sigma_param = sigma; rho_param = rho; beta_param = beta;
    x_state = x0; y_state = y0; z_state = z0;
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

void generate_lorenz_step(double dt) {
    double dx, dy, dz;
    if (!isfinite(dt) || dt == 0.0 || fabs(dt) > CHAOS_MAX_STEP ||
        !chaos_parameters_valid(sigma_param, rho_param, beta_param) ||
        !chaos_coordinates_valid(x_state, y_state, z_state)) {
        x_state = 0.1; y_state = 0.0; z_state = 0.0;
        return;
    }
    dx = sigma_param * (y_state - x_state);
    dy = x_state * (rho_param - z_state) - y_state;
    dz = x_state * y_state - beta_param * z_state;
    
    x_state += dx * dt; y_state += dy * dt; z_state += dz * dt;
    
    if (!chaos_coordinates_valid(x_state, y_state, z_state)) {
        x_state = 0.1; y_state = 0.0; z_state = 0.0;
    }
}

void weave_spatiotemporal_frame(uint64_t seq, const uint8_t* payload_src, SpatiotemporalFrame* out_frame) {
    if (!out_frame) return;
    if (payload_src) {
        sigma_param = 10.0 + (payload_src[0] / 255.0);
        rho_param   = 28.0 + (payload_src[1] / 255.0);
        beta_param  =  8.0 + (payload_src[2] / 255.0);
    }
    generate_lorenz_step(0.005);
    out_frame->seq_id = seq;
    out_frame->x = x_state;
    out_frame->y = y_state;
    out_frame->z = z_state;
    out_frame->u = x_state * 0.125;
    out_frame->v = y_state * 0.25;
    out_frame->w = z_state * 0.5;
    
    double speed = sqrt(x_state * x_state + y_state * y_state + z_state * z_state);
    out_frame->fluidity = (float)(1.0 / (1.0 + exp(-speed / 10.0)));
    out_frame->drag = (float)(1.0f - out_frame->fluidity);
    out_frame->divergence = 0.0;
    
    memset(out_frame->payload, 0, 16);
    if (payload_src) { 
        LegacyPayloadBinding secure_slab;
        legacy_payload_bind(payload_src, 16, &secure_slab);
        memcpy(out_frame->payload, secure_slab.payload_mask, 16); 
    }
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
    if (!chaos_coordinates_valid(x, y, z)) return;
    x_state = x;
    y_state = y;
    z_state = z;
}
