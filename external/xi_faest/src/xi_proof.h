/* Discrete xi-proof on the faest-ref core (FAEST-EM-192f VOLE, degree-7 QuickSilver).
 * SPDX-License-Identifier: MIT */
#ifndef XI_PROOF_H
#define XI_PROOF_H
#include <stddef.h>
#include <stdint.h>

#define XI_PROOF_OK 0
#define XI_PROOF_BAD_WITNESS 2 /* SHAKE256(xi||06||05)[0..32] != rho_key */
#define XI_PROOF_REJECT 1
#define XI_PROOF_ERROR (-1)

/* Sets up the static tables and picks the field code for this CPU. Not thread-safe: call it
 * once before using the functions below from several threads. They call it themselves, so a
 * single-threaded program may skip it. Returns 0, or XI_PROOF_ERROR when out of memory. */
int xi_proof_init(void);
/* Name of the field code in use. Call after xi_proof_init. */
const char* xi_proof_fields(void);
/* Tests and benchmarks: the i-th field code this CPU can run (NULL past the last one), and
 * switching to one by name (0 on success). Not thread-safe. */
const char* xi_proof_usable_fields(unsigned i);
int xi_proof_select_fields(const char* name);

size_t xi_proof_size(void);
struct faest_paramset_t;
const struct faest_paramset_t* xi_params(void);
/* proof must hold xi_proof_size() bytes */
int xi_proof_prove(uint8_t* proof, const uint8_t xi[32], const uint8_t rho_key[32],
                   const uint8_t* ctx, size_t ctx_len);
/* same with caller-chosen 32-byte randomness (tests only) */
int xi_proof_prove_rand(uint8_t* proof, const uint8_t xi[32], const uint8_t rho_key[32],
                        const uint8_t* ctx, size_t ctx_len, const uint8_t rand32[32]);
/* returns XI_PROOF_OK on accept, XI_PROOF_REJECT on reject */
int xi_proof_verify(const uint8_t* proof, size_t proof_len, const uint8_t rho_key[32],
                    const uint8_t* ctx, size_t ctx_len);
#endif
