/*
 * Copyright (c) 2026, The Discrete developers
 *
 * This file is part of Discrete (LGPL-3.0). It is compiled only when CMake is
 * given DISCRETE_XI_PROOF_VOLEITH_DIR, and then links libtalos_voleith, which is
 * AGPL-3.0: a binary built with this backend is subject to the AGPL.
 *
 * xi-proof backend over VOLE-in-the-head (FAEST v3 CRT prover, em_192f_v3).
 * Relation (spec v0.6, 8.2): rho_key = SHAKE256(xi || 06 || 05)[0..32], with xi
 * as 256 private message bits, 16 private bits pinned to the constants 06 05,
 * and rho_key as 256 public instance bits. The bound context is the
 * Fiat-Shamir seed.
 *
 * The library must carry the Discrete root-seed patch
 * (tests/vectors/xi_proof/adapters/voleith): upstream derives the prover's root
 * seed from public data only, which reveals xi to any verifier.
 */
#ifdef DISCRETE_XI_PROOF_VOLEITH

#include "circuit.h"
#include "keccak_sponge_circuit.h"
#include "proof.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static voleith_circuit_t *g_circuit;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static void build_circuit(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    wire_id msg[272], out[256];
    if (!c)
        return;
    for (int i = 0; i < 272; i++)
        msg[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, VOLEITH_KECCAK_SHAKE256, msg, 272, out, 256);
    for (int i = 0; i < 256; i++) {
        wire_id d = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, out[i], d);
    }
    static const uint8_t suffix[2] = {0x06, 0x05};
    for (int i = 0; i < 16; i++) {
        wire_id k = voleith_circuit_add_const(c, (suffix[i / 8] >> (i % 8)) & 1);
        voleith_circuit_assert_equal(c, msg[256 + i], k);
    }
    if (!voleith_circuit_ok(c)) {
        voleith_circuit_free(c);
        return;
    }
    g_circuit = c;
}

static const voleith_circuit_t *circuit(void)
{
    pthread_once(&g_once, build_circuit);
    return g_circuit;
}

#define XI_PARAMS (&voleith_params_em_192f_v3)

int discrete_xi_voleith_verify(const uint8_t *rho, const uint8_t *ctx, size_t ctx_len,
                               const uint8_t *proof, size_t proof_len)
{
    const voleith_circuit_t *c = circuit();
    if (!c || !rho || !ctx || !proof || proof_len == 0)
        return -1;
    voleith_proof_t p;
    p.data = (uint8_t *)proof;
    p.len = proof_len;
    return voleith_verify_v2(&p, XI_PARAMS, c, rho, 32, ctx, ctx_len) == 0 ? 0 : -1;
}

int discrete_xi_voleith_prove(const uint8_t *xi, const uint8_t *rho, const uint8_t *ctx,
                              size_t ctx_len, uint8_t **out, size_t *out_len)
{
    const voleith_circuit_t *c = circuit();
    if (!c || !xi || !rho || !ctx || !out || !out_len)
        return -1;
    uint8_t msg[34];
    memcpy(msg, xi, 32);
    msg[32] = 0x06;
    msg[33] = 0x05;
    size_t wb = voleith_circuit_witness_byte_len(c);
    uint8_t *w = calloc(wb ? wb : 1, 1);
    if (!w)
        return -1;
    voleith_keccak_sponge_build_witness(VOLEITH_KECCAK_SHAKE256, msg, 272, 256, w);
    voleith_proof_t p = {0};
    int rc = voleith_prove_v2(&p, XI_PARAMS, c, w, wb, rho, 32, ctx, ctx_len);
    memset(w, 0, wb);
    memset(msg, 0, sizeof msg);
    free(w);
    if (rc != 0) {
        voleith_proof_free(&p);
        return -1;
    }
    *out = p.data; /* ownership passes to the caller */
    *out_len = p.len;
    return 0;
}

void discrete_xi_voleith_free(uint8_t *p)
{
    free(p);
}

#else
/* No backend: keep the translation unit non-empty for strict compilers. */
typedef int discrete_xi_voleith_unused;
#endif
