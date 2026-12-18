/* SPDX-License-Identifier: MIT */
#ifndef XI_IMPL_H
#define XI_IMPL_H
#include <stddef.h>
#include <stdint.h>
#include "instances.h"

#define XI_DOMAIN_TAG "DISCRETE/xi-proof/faest-em192f-k7/v0"
#define XI_XI_BYTES 32
#define XI_RHO_BYTES 32

int xi_faest_sign(uint8_t* sig, const uint8_t* ctx, size_t ctx_len, const uint8_t* xi,
                  const uint8_t* rho_key, const uint8_t* witness, const uint8_t* rho, size_t rholen,
                  const faest_paramset_t* params);
int xi_faest_verify(const uint8_t* ctx, size_t ctx_len, const uint8_t* sig, const uint8_t* rho_key,
                    const faest_paramset_t* params);
#endif
