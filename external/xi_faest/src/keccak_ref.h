/* Plain Keccak-f[1600] used to build the xi-proof witness. SPDX-License-Identifier: MIT */
#ifndef XI_KECCAK_REF_H
#define XI_KECCAK_REF_H
#include <stdint.h>
#include <stddef.h>

extern const uint64_t xi_keccak_rc[24];
extern const unsigned xi_keccak_rho[25]; /* rotation of lane x+5y */

/* one round r (theta, rho, pi, chi, iota) in place */
void xi_keccak_round(uint64_t s[25], unsigned r);
/* all 24 rounds; if trace != NULL, trace[i] receives the state after i rounds (i = 0..24) */
void xi_keccakf(uint64_t s[25], uint64_t trace[25][25]);
/* SHAKE256 of a message shorter than one 136-byte block, first outlen <= 136 bytes */
void xi_shake256_short(uint8_t* out, size_t outlen, const uint8_t* msg, size_t msglen);
void xi_state_load(uint64_t s[25], const uint8_t bytes[200]);
void xi_state_store(uint8_t bytes[200], const uint64_t s[25]);
#endif
