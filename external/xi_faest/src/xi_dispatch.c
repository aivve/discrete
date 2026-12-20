/* SPDX-License-Identifier: MIT */
#include <config.h>

#include "xi_fields.h"
#include "xi_proof.h"
#include "xi_qs.h"
#include "vole_hash.h"
#include "leaf_hash.h"
#include "cpu.h"

#include <string.h>

#if defined(XI_HAVE_AVX2)
extern const xi_fields_t faest_avx2_xi_fields;
#endif
#if defined(XI_HAVE_SSE2)
extern const xi_fields_t faest_sse2_xi_fields;
#endif
#if defined(XI_HAVE_NEON)
extern const xi_fields_t faest_neon_xi_fields;
#endif
#if defined(XI_HAVE_U64)
extern const xi_fields_t faest_u64_xi_fields;
#endif

/* Fastest first. The last entry must run on every CPU of the target. */
static const xi_fields_t* usable(unsigned i) {
  const xi_fields_t* list[4];
  unsigned n = 0;
#if defined(XI_HAVE_AVX2)
  if (CPU_SUPPORTS_AVX2 && CPU_SUPPORTS_PCLMUL)
    list[n++] = &faest_avx2_xi_fields;
#endif
#if defined(XI_HAVE_SSE2)
  list[n++] = &faest_sse2_xi_fields;
#endif
#if defined(XI_HAVE_NEON)
  list[n++] = &faest_neon_xi_fields;
#endif
#if defined(XI_HAVE_U64)
  list[n++] = &faest_u64_xi_fields;
#endif
  return i < n ? list[i] : NULL;
}

static const xi_fields_t* selected;

void xi_fields_init(void) {
  selected = usable(0);
  selected->qs_init();
}

const char* xi_proof_fields(void) { return selected->name; }

const char* xi_proof_usable_fields(unsigned i) {
  const xi_fields_t* f = usable(i);
  return f ? f->name : NULL;
}

int xi_proof_select_fields(const char* name) {
  const xi_fields_t* f;
  for (unsigned i = 0; (f = usable(i)) != NULL; i++)
    if (!strcmp(f->name, name)) {
      f->qs_init();
      selected = f;
      return 0;
    }
  return -1;
}

void xi_qs_init(void) { selected->qs_init(); }

int xi_qs_prove(uint8_t* a0_tilde, uint8_t* a1toi_tilde, const uint8_t* w, const byte_matrix_t* V,
                const uint8_t* u_bar, const uint8_t* v_bar, const uint8_t* rho_key,
                const uint8_t* chall_2, const faest_paramset_t* params) {
  return selected->qs_prove(a0_tilde, a1toi_tilde, w, V, u_bar, v_bar, rho_key, chall_2, params);
}

int xi_qs_verify(uint8_t* a0_tilde, const uint8_t* d, const byte_matrix_t* Q, const uint8_t* q_bar,
                 const uint8_t* rho_key, const uint8_t* chall_2, const uint8_t* delta,
                 const uint8_t* a1toi_tilde, const faest_paramset_t* params) {
  return selected->qs_verify(a0_tilde, d, Q, q_bar, rho_key, chall_2, delta, a1toi_tilde, params);
}

void vole_hash(uint8_t* h, const uint8_t* sd, const uint8_t* x, unsigned int ell, uint32_t lambda) {
  selected->vole_hash(h, sd, x, ell, lambda);
}

void vole_hash_verifier(uint8_t* d, const uint8_t* sd, const uint8_t* x, const uint8_t* delta,
                        const uint8_t* u_tilde, unsigned int ell, uint32_t lambda) {
  selected->vole_hash_verifier(d, sd, x, delta, u_tilde, ell, lambda);
}

void leaf_hash_128(uint8_t* h, const uint8_t* uhash, const uint8_t* x) {
  selected->leaf_hash_128(h, uhash, x);
}
void leaf_hash_192(uint8_t* h, const uint8_t* uhash, const uint8_t* x) {
  selected->leaf_hash_192(h, uhash, x);
}
void leaf_hash_256(uint8_t* h, const uint8_t* uhash, const uint8_t* x) {
  selected->leaf_hash_256(h, uhash, x);
}
