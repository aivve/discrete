/* SPDX-License-Identifier: MIT */
#ifndef XI_QS_H
#define XI_QS_H
#include <stdint.h>
#include "instances.h"
#include "utils.h"
#include "field_backend_namespace.h"

#if defined(FAEST_FIELD_BACKEND)
#define xi_qs_init FAEST_BACKEND_SYMBOL(xi_qs_init)
#define xi_qs_prove FAEST_BACKEND_SYMBOL(xi_qs_prove)
#define xi_qs_verify FAEST_BACKEND_SYMBOL(xi_qs_verify)
#endif

#define XI_ELL (256 + 8 * 1600)
#define XI_WIT_STATE_OFFSET(j) (256u + 1600u * (unsigned)(j))
#define XI_ERR_WITNESS (-100)

/* Builds the static index tables. Not thread-safe: call it before proving or verifying. */
void xi_qs_init(void);

int xi_qs_prove(uint8_t* a0_tilde, uint8_t* a1toi_tilde, const uint8_t* w, const byte_matrix_t* V,
                const uint8_t* u_bar, const uint8_t* v_bar, const uint8_t* rho_key,
                const uint8_t* chall_2, const faest_paramset_t* params);
int xi_qs_verify(uint8_t* a0_tilde, const uint8_t* d, const byte_matrix_t* Q, const uint8_t* q_bar,
                 const uint8_t* rho_key, const uint8_t* chall_2, const uint8_t* delta,
                 const uint8_t* a1toi_tilde, const faest_paramset_t* params);
#endif
