/* SPDX-License-Identifier: MIT */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include "xi_proof.h"
#include "xi_impl.h"
#include "xi_qs.h"
#include "keccak_ref.h"
#include "instances.h"
#include "randomness.h"
#include "compat.h"
#include "macros.h"
#include <stdlib.h>
#ifndef XI_BASE
#define XI_BASE FAEST_EM_192F
#endif
#include <string.h>

static unsigned fixed_size(const faest_paramset_t* p, unsigned ell) {
  const unsigned lb = p->lambda / 8;
  return (p->tau - 1) * ell / 8 + N_MASK * ((p->n_mult + 7) / 8) + 4 * lb + ell / 8 +
         (D_ZK - 1) * lb + lb + IV_SIZE + 4;
}

#if defined(XI_RUNTIME_FIELDS)
#include "xi_fields.h"
#else
static void xi_fields_init(void) { xi_qs_init(); }
#endif

const faest_paramset_t* xi_params(void) {
  static faest_paramset_t* P;
  if (!P) {
    xi_fields_init();
    const faest_paramset_t* base = faest_get_paramset(XI_BASE);
    faest_paramset_t tmp         = *base;
    const unsigned decom         = base->sig_size - fixed_size(base, base->ell);
    tmp.ell                      = XI_ELL;
    tmp.sig_size                 = (uint16_t)(fixed_size(base, XI_ELL) + decom);
    P = malloc(sizeof(*P));
    if (!P)
      return NULL;
    memcpy((void*)P, &tmp, sizeof(tmp));
  }
  return P;
}

int xi_proof_init(void) { return xi_params() ? 0 : XI_PROOF_ERROR; }

size_t xi_proof_size(void) {
  const faest_paramset_t* p = xi_params();
  return p ? p->sig_size : 0;
}

static void build_witness(uint8_t* w, const uint8_t xi[32]) {
  uint8_t b[200] = {0};
  memcpy(b, xi, 32);
  b[32] ^= 0x06;
  b[33] ^= 0x05;
  b[34] ^= 0x1F;
  b[135] ^= 0x80;
  uint64_t s[25], trace[25][25];
  xi_state_load(s, b);
  xi_keccakf(s, trace);
  memcpy(w, xi, 32);
  for (unsigned j = 0; j < 7; j++)
    xi_state_store(w + 32 + 200 * j, trace[3 * (j + 1)]);
  xi_state_store(w + 32 + 200 * 7, trace[22]);
  faest_explicit_bzero(b, sizeof(b));
  faest_explicit_bzero(s, sizeof(s));
  faest_explicit_bzero(trace, sizeof(trace));
}

int xi_proof_prove_rand(uint8_t* proof, const uint8_t xi[32], const uint8_t rho_key[32],
                        const uint8_t* ctx, size_t ctx_len, const uint8_t rand32[32]) {
  const faest_paramset_t* p = xi_params();
  if (!p)
    return XI_PROOF_ERROR;
  uint8_t m[34], out[32];
  memcpy(m, xi, 32);
  m[32] = 0x06;
  m[33] = 0x05;
  xi_shake256_short(out, 32, m, 34);
  faest_explicit_bzero(m, sizeof(m));
  /* rho_key is public, so whether xi matches it is public too */
  faest_declassify(out, 32);
  if (memcmp(out, rho_key, 32) != 0)
    return XI_PROOF_BAD_WITNESS;

  uint8_t* w = malloc(XI_ELL / 8);
  if (!w)
    return XI_PROOF_ERROR;
  build_witness(w, xi);
  int ret = xi_faest_sign(proof, ctx, ctx_len, xi, rho_key, w, rand32, 32, p);
  faest_explicit_bzero(w, XI_ELL / 8);
  free(w);
  if (ret == XI_ERR_WITNESS)
    return XI_PROOF_BAD_WITNESS;
  return ret ? XI_PROOF_ERROR : XI_PROOF_OK;
}

int xi_proof_prove(uint8_t* proof, const uint8_t xi[32], const uint8_t rho_key[32],
                   const uint8_t* ctx, size_t ctx_len) {
  uint8_t r[32];
  if (rand_bytes(r, sizeof(r)) != 0)
    return XI_PROOF_ERROR;
  int ret = xi_proof_prove_rand(proof, xi, rho_key, ctx, ctx_len, r);
  faest_explicit_bzero(r, sizeof(r));
  return ret;
}

int xi_proof_verify(const uint8_t* proof, size_t proof_len, const uint8_t rho_key[32],
                    const uint8_t* ctx, size_t ctx_len) {
  const faest_paramset_t* p = xi_params();
  if (!p)
    return XI_PROOF_ERROR;
  if (proof_len != p->sig_size)
    return XI_PROOF_REJECT;
  return xi_faest_verify(ctx, ctx_len, proof, rho_key, p) == 0 ? XI_PROOF_OK : XI_PROOF_REJECT;
}

#ifdef XI_TEST_HOOKS
/* Cheating prover for tests: build the honest witness, then flip witness bit `flip_bit`
 * (or none if < 0), optionally use a different xi for the trace, and prove anyway. */
extern int xi_test_ignore_bad;
int xi_test_prove_tampered(uint8_t* proof, const uint8_t xi_trace[32], const uint8_t rho_key[32],
                           const uint8_t* ctx, size_t ctx_len, long flip_bit) {
  const faest_paramset_t* p = xi_params();
  uint8_t* w = malloc(XI_ELL / 8);
  uint8_t r[32] = {7};
  build_witness(w, xi_trace);
  if (flip_bit >= 0)
    w[flip_bit / 8] ^= (uint8_t)(1u << (flip_bit % 8));
  xi_test_ignore_bad = 1;
  int ret = xi_faest_sign(proof, ctx, ctx_len, xi_trace, rho_key, w, r, 32, p);
  xi_test_ignore_bad = 0;
  free(w);
  return ret;
}
void xi_test_build_witness(uint8_t* w, const uint8_t xi[32]) { build_witness(w, xi); }
#endif
