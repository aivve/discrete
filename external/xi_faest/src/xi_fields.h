/* SPDX-License-Identifier: MIT
 *
 * Runtime choice of the field code. Everything that touches field elements is
 * compiled once per backend, with faest-ref's symbol prefixes, and reached
 * through one table. All backends compute the same bytes. */
#ifndef XI_FIELDS_H
#define XI_FIELDS_H

#include <stdint.h>
#include "instances.h"
#include "utils.h"

typedef struct {
  const char* name;
  void (*qs_init)(void);
  int (*qs_prove)(uint8_t* a0_tilde, uint8_t* a1toi_tilde, const uint8_t* w,
                  const byte_matrix_t* V, const uint8_t* u_bar, const uint8_t* v_bar,
                  const uint8_t* rho_key, const uint8_t* chall_2, const faest_paramset_t* params);
  int (*qs_verify)(uint8_t* a0_tilde, const uint8_t* d, const byte_matrix_t* Q,
                   const uint8_t* q_bar, const uint8_t* rho_key, const uint8_t* chall_2,
                   const uint8_t* delta, const uint8_t* a1toi_tilde,
                   const faest_paramset_t* params);
  void (*vole_hash)(uint8_t* h, const uint8_t* sd, const uint8_t* x, unsigned int ell,
                    uint32_t lambda);
  void (*vole_hash_verifier)(uint8_t* d, const uint8_t* sd, const uint8_t* x, const uint8_t* delta,
                             const uint8_t* u_tilde, unsigned int ell, uint32_t lambda);
  void (*leaf_hash_128)(uint8_t* h, const uint8_t* uhash, const uint8_t* x);
  void (*leaf_hash_192)(uint8_t* h, const uint8_t* uhash, const uint8_t* x);
  void (*leaf_hash_256)(uint8_t* h, const uint8_t* uhash, const uint8_t* x);
} xi_fields_t;

/* Pick the fastest backend this CPU can run. Called by xi_proof_init. */
void xi_fields_init(void);

#endif
