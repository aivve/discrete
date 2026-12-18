/*
 *  QuickSilver constraints for the Discrete xi-proof relation on the faest-ref core.
 *
 *  Relation: rho_key = SHAKE256(xi || 06 || 05)[0..32], xi = 32 secret bytes.
 *
 *  Witness layout (ell = 256 + 8 * 1600 bits):
 *    [0, 256)                    xi
 *    256 + 1600*j, j = 0..6      Keccak state after 3(j+1) rounds (s3 .. s21)
 *    256 + 1600*7                Keccak state after 22 rounds (s22)
 *
 *  A wire of degree k is a polynomial P(X) of degree <= k whose X^k coefficient is the wire's
 *  value; the verifier holds P(Delta). Witness bits are v + w X, constants c X^k.
 *  Constraints (all degree <= 4, raised to degree 7 for the hasher):
 *    s_i -> s_{i+3}, i = 0,3,..,18:  L(R_{i+1}(R_i(s_i))) = chi^-1(s_{i+3} ^ RC_{i+2})   (deg 4)
 *    s21 -> s22:                     L(s21) = chi^-1(s22 ^ RC_21)                          (deg 3)
 *    output:                         R_23(R_22(s22))[lanes 0..3] = rho_key                 (deg 4)
 *  where L = pi o rho o theta. plus the usual bit constraint for every witness bit.
 *
 *  SPDX-License-Identifier: MIT
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include "xi_qs.h"
#include "macros.h"
#include "keccak_ref.h"

#include "fields.h"
#include "universal_hashing.h"
#include "utils.h"
#include "compat.h"

#include <stdlib.h>
#include <string.h>

#define NB 1600
#define MAXD 4

typedef bf192_t bf_t;

#ifdef XI_TEST_HOOKS
int xi_test_ignore_bad;
#endif

/* ---------- index helpers ---------- */

static unsigned rhopi_perm[NB]; /* out[rhopi_perm[i]] = in[i] */
static int tables_ready;

static void init_tables(void) {
  if (tables_ready)
    return;
  for (unsigned x = 0; x < 5; x++)
    for (unsigned y = 0; y < 5; y++) {
      const unsigned r  = xi_keccak_rho[x + 5 * y];
      const unsigned xo = y, yo = (2 * x + 3 * y) % 5;
      for (unsigned z = 0; z < 64; z++)
        rhopi_perm[64 * (x + 5 * y) + z] = 64 * (xo + 5 * yo) + ((z + r) & 63);
    }
  tables_ready = 1;
}

static inline uint8_t lbit(const uint64_t* lanes, unsigned i) {
  return (uint8_t)((lanes[i >> 6] >> (i & 63)) & 1);
}
static inline void lbit_xor(uint64_t* lanes, unsigned i, uint8_t b) {
  lanes[i >> 6] ^= (uint64_t)(b & 1) << (i & 63);
}
static inline unsigned idx(unsigned x, unsigned y, unsigned z) {
  return 64 * ((x % 5) + 5 * (y % 5)) + (z & 63);
}

/* L = pi o rho o theta on one plane of field elements */
static void linear_L_field(bf_t* out, const bf_t* in) {
  bf_t C[5][64], D[5][64];
  for (unsigned x = 0; x < 5; x++)
    for (unsigned z = 0; z < 64; z++) {
      bf_t acc = in[idx(x, 0, z)];
      for (unsigned y = 1; y < 5; y++)
        bf192_add_inplace(&acc, &in[idx(x, y, z)]);
      C[x][z] = acc;
    }
  for (unsigned x = 0; x < 5; x++)
    for (unsigned z = 0; z < 64; z++)
      bf192_add(&D[x][z], &C[(x + 4) % 5][z], &C[(x + 1) % 5][(z + 63) & 63]);
  for (unsigned i = 0; i < NB; i++) {
    bf_t t;
    bf192_add(&t, &in[i], &D[(i >> 6) % 5][i & 63]);
    out[rhopi_perm[i]] = t;
  }
}

static inline uint64_t rotl(uint64_t a, unsigned r) { return r ? (a << r) | (a >> (64 - r)) : a; }

static void linear_L_bits(uint64_t out[25], const uint64_t in[25]) {
  uint64_t C[5], D[5], t[25];
  for (int x = 0; x < 5; x++) C[x] = in[x] ^ in[x + 5] ^ in[x + 10] ^ in[x + 15] ^ in[x + 20];
  for (int x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1);
  for (int i = 0; i < 25; i++) t[i] = in[i] ^ D[i % 5];
  for (int x = 0; x < 5; x++)
    for (int y = 0; y < 5; y++)
      out[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(t[x + 5 * y], xi_keccak_rho[x + 5 * y]);
}

/* ---------- prover wires ---------- */

typedef struct {
  bf_t c[2 * MAXD]; /* coefficients 0..d-1 */
  uint8_t v;        /* coefficient d (the value) */
  unsigned d;
} pw_t;

static inline void pw_shift(pw_t* o, const pw_t* a, unsigned e) {
  pw_t r;
  r.d = a->d + e;
  r.v = a->v;
  for (unsigned k = 0; k < e; k++)
    r.c[k] = bf192_zero();
  for (unsigned k = 0; k < a->d; k++)
    r.c[k + e] = a->c[k];
  *o = r;
}

static inline void pw_add(pw_t* o, const pw_t* a, const pw_t* b) { /* same degree */
  for (unsigned k = 0; k < a->d; k++)
    bf192_add(&o->c[k], &a->c[k], &b->c[k]);
  o->v = a->v ^ b->v;
  o->d = a->d;
}

static inline void pw_mul(pw_t* o, const pw_t* a, const pw_t* b) {
  pw_t r;
  r.d = a->d + b->d;
  for (unsigned k = 0; k < r.d; k++)
    r.c[k] = bf192_zero();
  for (unsigned i = 0; i < a->d; i++)
    for (unsigned j = 0; j < b->d; j++) {
      bf_t t;
      bf192_mul(&t, &a->c[i], &b->c[j]);
      bf192_add_inplace(&r.c[i + j], &t);
    }
  for (unsigned j = 0; j < b->d; j++) { /* a's value times b_j */
    bf_t t;
    bf192_mul_bit(&t, &b->c[j], a->v);
    bf192_add_inplace(&r.c[a->d + j], &t);
  }
  for (unsigned i = 0; i < a->d; i++) {
    bf_t t;
    bf192_mul_bit(&t, &a->c[i], b->v);
    bf192_add_inplace(&r.c[i + b->d], &t);
  }
  r.v = a->v & b->v;
  *o = r;
}

/* prover state: d planes of NB coefficients plus value lanes */
typedef struct {
  bf_t* c;
  uint64_t v[25];
  unsigned d;
} pstate_t;

static int pstate_alloc(pstate_t* s) {
  s->c = faest_aligned_alloc(BF192_ALIGN, sizeof(bf_t) * NB * MAXD);
  s->d = 0;
  memset(s->v, 0, sizeof(s->v));
  return s->c ? 0 : -1;
}
static void pstate_free(pstate_t* s) {
  if (s->c) {
    faest_explicit_bzero(s->c, sizeof(bf_t) * NB * MAXD);
    faest_aligned_free(s->c);
  }
  faest_explicit_bzero(s->v, sizeof(s->v));
  s->c = NULL;
}
static inline void pstate_get(pw_t* w, const pstate_t* s, unsigned i) {
  w->d = s->d;
  for (unsigned k = 0; k < s->d; k++)
    w->c[k] = s->c[k * NB + i];
  w->v = lbit(s->v, i);
}
static inline void pstate_put(pstate_t* s, unsigned i, const pw_t* w) {
  for (unsigned k = 0; k < w->d; k++)
    s->c[k * NB + i] = w->c[k];
  s->v[i >> 6] &= ~((uint64_t)1 << (i & 63));
  lbit_xor(s->v, i, w->v);
}

/* load a committed state (degree 1) from the witness */
static void pstate_load_witness(pstate_t* s, const uint8_t* w, const byte_matrix_t* V,
                                unsigned offset) {
  s->d = 1;
  for (unsigned i = 0; i < NB; i++)
    bf192_load(&s->c[i], matrix_row(V, offset + i));
  uint8_t bytes[200];
  for (unsigned i = 0; i < 200; i++) {
    uint8_t b = 0;
    for (unsigned j = 0; j < 8; j++)
      b |= (uint8_t)(ptr_get_bit(w, offset + 8 * i + j) << j);
    bytes[i] = b;
  }
  xi_state_load(s->v, bytes);
  faest_explicit_bzero(bytes, sizeof(bytes));
}

/* s0 = xi || 06 || 05 || 1F ... 80, xi from witness bits 0..255 */
static void sponge_input_const(uint64_t lanes[25]) {
  uint8_t b[200] = {0};
  b[32] = 0x06;
  b[33] = 0x05;
  b[34] = 0x1F;
  b[135] = 0x80;
  xi_state_load(lanes, b);
}

static void pstate_load_s0(pstate_t* s, const uint8_t* w, const byte_matrix_t* V) {
  s->d = 1;
  sponge_input_const(s->v);
  for (unsigned i = 0; i < NB; i++) {
    if (i < 256) {
      bf192_load(&s->c[i], matrix_row(V, i));
      lbit_xor(s->v, i, ptr_get_bit(w, i));
    } else {
      s->c[i] = bf192_zero();
    }
  }
}

static void pstate_linear_L(pstate_t* o, const pstate_t* s) {
  o->d = s->d;
  for (unsigned k = 0; k < s->d; k++)
    linear_L_field(o->c + k * NB, s->c + k * NB);
  linear_L_bits(o->v, s->v);
}

/* o = iota_r(chi(L(s))), degree doubles; o != s */
static void pstate_round(pstate_t* o, pstate_t* tmp, const pstate_t* s, unsigned r) {
  pstate_linear_L(tmp, s);
  const unsigned d = tmp->d;
  o->d             = 2 * d;
  for (unsigned y = 0; y < 5; y++)
    for (unsigned z = 0; z < 64; z++) {
      pw_t row[5];
      for (unsigned x = 0; x < 5; x++)
        pstate_get(&row[x], tmp, idx(x, y, z));
      for (unsigned x = 0; x < 5; x++) {
        pw_t nb = row[(x + 1) % 5], t, a;
        nb.v ^= 1;
        pw_mul(&t, &nb, &row[(x + 2) % 5]);
        pw_shift(&a, &row[x], d);
        pw_add(&t, &t, &a);
        pstate_put(o, idx(x, y, z), &t);
      }
    }
  o->v[0] ^= xi_keccak_rc[r];
}

/* o = chi^-1(s) for a degree-1 state s, result degree 3 */
static void pstate_chi_inv(pstate_t* o, const pstate_t* s) {
  o->d = 3;
  for (unsigned y = 0; y < 5; y++)
    for (unsigned z = 0; z < 64; z++) {
      pw_t b[5];
      for (unsigned x = 0; x < 5; x++)
        pstate_get(&b[x], s, idx(x, y, z));
      for (unsigned x = 0; x < 5; x++) {
        /* a_x = b_x + (b_{x+1}+1)(b_{x+2} + (b_{x+3}+1) b_{x+4}) */
        pw_t n3 = b[(x + 3) % 5], n1 = b[(x + 1) % 5], t, u, a0;
        n3.v ^= 1;
        n1.v ^= 1;
        pw_mul(&t, &n3, &b[(x + 4) % 5]);
        pw_shift(&u, &b[(x + 2) % 5], 1);
        pw_add(&u, &u, &t);
        pw_mul(&t, &n1, &u);
        pw_shift(&a0, &b[x], 2);
        pw_add(&t, &t, &a0);
        pstate_put(o, idx(x, y, z), &t);
      }
    }
}

/* feed constraint A - B (both degree D, D <= 4) into the degree-7 hasher; returns the value bit */
static inline uint8_t emit_prover(zk_hash_192_7_ctx* h, const pw_t* A, const pw_t* B) {
  bf_t coeffs[7];
  for (unsigned k = 0; k < 7; k++)
    coeffs[k] = bf192_zero();
  const unsigned D = A->d;
  for (unsigned k = 0; k < D; k++)
    bf192_add(&coeffs[7 - D + k], &A->c[k], &B->c[k]);
  zk_hash_192_7_update(h, coeffs);
  return A->v ^ B->v;
}

static int xi_constraints_prover(zk_hash_192_7_ctx* h, const uint8_t* w, const byte_matrix_t* V,
                                 const uint8_t* rho_key) {
  pstate_t S, T, R1, R2;
  int ret = 0;
  if (pstate_alloc(&S) || pstate_alloc(&T) || pstate_alloc(&R1) || pstate_alloc(&R2)) {
    ret = -1;
    goto out;
  }
  uint8_t bad = 0;

  pstate_load_s0(&S, w, V);
  for (unsigned seg = 0; seg < 7; seg++) {
    const unsigned r = 3 * seg;
    pstate_round(&R1, &T, &S, r);
    pstate_round(&R2, &T, &R1, r + 1);
    pstate_linear_L(&R1, &R2); /* R1 = A, degree 4 */
    pstate_load_witness(&S, w, V, XI_WIT_STATE_OFFSET(seg));
    S.v[0] ^= xi_keccak_rc[r + 2];
    pstate_chi_inv(&R2, &S); /* R2 = chi^-1(s_{r+3} ^ RC), degree 3 */
    S.v[0] ^= xi_keccak_rc[r + 2];
    for (unsigned i = 0; i < NB; i++) {
      pw_t A, B;
      pstate_get(&A, &R1, i);
      pstate_get(&B, &R2, i);
      pw_shift(&B, &B, 1);
      bad |= emit_prover(h, &A, &B);
    }
  }
  /* s21 -> s22 */
  {
    pstate_linear_L(&R1, &S); /* degree 1 */
    pstate_load_witness(&T, w, V, XI_WIT_STATE_OFFSET(7));
    T.v[0] ^= xi_keccak_rc[21];
    pstate_chi_inv(&R2, &T);
    T.v[0] ^= xi_keccak_rc[21];
    for (unsigned i = 0; i < NB; i++) {
      pw_t A, B;
      pstate_get(&A, &R1, i);
      pstate_get(&B, &R2, i);
      pw_shift(&A, &A, 2);
      bad |= emit_prover(h, &A, &B);
    }
  }
  /* output */
  {
    memcpy(S.c, T.c, sizeof(bf_t) * NB);
    memcpy(S.v, T.v, sizeof(S.v));
    S.d = 1;
    pstate_round(&R1, &T, &S, 22);
    pstate_round(&R2, &T, &R1, 23);
    for (unsigned i = 0; i < 256; i++) {
      pw_t A, B;
      pstate_get(&A, &R2, i);
      B.d = 4;
      for (unsigned k = 0; k < 4; k++)
        B.c[k] = bf192_zero();
      B.v = ptr_get_bit(rho_key, i);
      bad |= emit_prover(h, &A, &B);
    }
  }
#ifdef XI_TEST_HOOKS
  if (xi_test_ignore_bad)
    bad = 0;
#endif
  /* bad is 0 for every xi that passed the public rho check in xi_proof_prove_rand,
   * so branching on it reveals nothing about xi */
  faest_declassify(&bad, sizeof(bad));
  if (bad)
    ret = XI_ERR_WITNESS;

out:
  pstate_free(&S);
  pstate_free(&T);
  pstate_free(&R1);
  pstate_free(&R2);
  return ret;
}

/* ---------- verifier ---------- */

typedef struct {
  bf_t pow[9]; /* Delta^0 .. Delta^8 */
} dpow_t;

static void vstate_load_witness(bf_t* K, const byte_matrix_t* Q, const uint8_t* d,
                                const bf_t* delta, unsigned offset, unsigned n) {
  for (unsigned i = 0; i < n; i++) {
    bf_t corr;
    bf192_mul_bit(&corr, delta, ptr_get_bit(d, offset + i));
    bf192_load(&K[i], matrix_row(Q, offset + i));
    bf192_add_inplace(&K[i], &corr);
  }
}

/* add constant lanes at degree k: K[i] += c_i * Delta^k */
static void vstate_add_const(bf_t* K, const uint64_t lanes[25], const bf_t* dk) {
  for (unsigned i = 0; i < NB; i++)
    if (lbit(lanes, i))
      bf192_add_inplace(&K[i], dk);
}

static void vstate_round(bf_t* o, bf_t* tmp, const bf_t* s, unsigned d, unsigned r,
                         const dpow_t* P) {
  linear_L_field(tmp, s);
  const bf_t* dd = &P->pow[d];
  for (unsigned y = 0; y < 5; y++)
    for (unsigned z = 0; z < 64; z++) {
      bf_t row[5];
      for (unsigned x = 0; x < 5; x++)
        row[x] = tmp[idx(x, y, z)];
      for (unsigned x = 0; x < 5; x++) {
        bf_t nb, t, a;
        bf192_add(&nb, &row[(x + 1) % 5], dd);
        bf192_mul(&t, &nb, &row[(x + 2) % 5]);
        bf192_mul(&a, &row[x], dd);
        bf192_add(&o[idx(x, y, z)], &t, &a);
      }
    }
  for (unsigned z = 0; z < 64; z++)
    if ((xi_keccak_rc[r] >> z) & 1)
      bf192_add_inplace(&o[z], &P->pow[2 * d]);
}

static void vstate_chi_inv(bf_t* o, const bf_t* s, const dpow_t* P) {
  const bf_t* D1 = &P->pow[1];
  const bf_t* D2 = &P->pow[2];
  for (unsigned y = 0; y < 5; y++)
    for (unsigned z = 0; z < 64; z++) {
      bf_t b[5];
      for (unsigned x = 0; x < 5; x++)
        b[x] = s[idx(x, y, z)];
      for (unsigned x = 0; x < 5; x++) {
        bf_t t, u, a;
        bf192_add(&t, &b[(x + 3) % 5], D1);
        bf192_mul_inplace(&t, &b[(x + 4) % 5]);
        bf192_mul(&u, &b[(x + 2) % 5], D1);
        bf192_add_inplace(&u, &t);
        bf192_add(&t, &b[(x + 1) % 5], D1);
        bf192_mul_inplace(&t, &u);
        bf192_mul(&a, &b[x], D2);
        bf192_add(&o[idx(x, y, z)], &t, &a);
      }
    }
}

static int xi_constraints_verifier(zk_hash_192_ctx* h, const byte_matrix_t* Q, const uint8_t* d,
                                   const uint8_t* rho_key, const dpow_t* P) {
  const size_t sz = sizeof(bf_t) * NB;
  bf_t* S         = faest_aligned_alloc(BF192_ALIGN, sz);
  bf_t* T         = faest_aligned_alloc(BF192_ALIGN, sz);
  bf_t* R1        = faest_aligned_alloc(BF192_ALIGN, sz);
  bf_t* R2        = faest_aligned_alloc(BF192_ALIGN, sz);
  int ret         = 0;
  if (!S || !T || !R1 || !R2) {
    ret = -1;
    goto out;
  }
  const bf_t* delta = &P->pow[1];

  /* s0 */
  for (unsigned i = 0; i < NB; i++)
    S[i] = bf192_zero();
  vstate_load_witness(S, Q, d, delta, 0, 256);
  {
    uint64_t c[25];
    sponge_input_const(c);
    vstate_add_const(S, c, &P->pow[1]);
  }

  for (unsigned seg = 0; seg < 7; seg++) {
    const unsigned r = 3 * seg;
    vstate_round(R1, T, S, 1, r, P);
    vstate_round(R2, T, R1, 2, r + 1, P);
    linear_L_field(R1, R2); /* A, degree 4 */
    vstate_load_witness(S, Q, d, delta, XI_WIT_STATE_OFFSET(seg), NB);
    memcpy(T, S, sz);
    for (unsigned z = 0; z < 64; z++)
      if ((xi_keccak_rc[r + 2] >> z) & 1)
        bf192_add_inplace(&T[z], &P->pow[1]);
    vstate_chi_inv(R2, T, P); /* degree 3 */
    for (unsigned i = 0; i < NB; i++) {
      bf_t c;
      bf192_mul(&c, &R2[i], &P->pow[1]);
      bf192_add_inplace(&c, &R1[i]);
      bf192_mul_inplace(&c, &P->pow[3]);
      zk_hash_192_update(h, &c);
    }
  }
  /* s21 -> s22 */
  linear_L_field(R1, S);
  vstate_load_witness(S, Q, d, delta, XI_WIT_STATE_OFFSET(7), NB);
  memcpy(T, S, sz);
  for (unsigned z = 0; z < 64; z++)
    if ((xi_keccak_rc[21] >> z) & 1)
      bf192_add_inplace(&T[z], &P->pow[1]);
  vstate_chi_inv(R2, T, P);
  for (unsigned i = 0; i < NB; i++) {
    bf_t c;
    bf192_mul(&c, &R1[i], &P->pow[2]);
    bf192_add_inplace(&c, &R2[i]);
    bf192_mul_inplace(&c, &P->pow[4]);
    zk_hash_192_update(h, &c);
  }
  /* output */
  vstate_round(R1, T, S, 1, 22, P);
  vstate_round(R2, T, R1, 2, 23, P);
  for (unsigned i = 0; i < 256; i++) {
    bf_t c = R2[i];
    if (ptr_get_bit(rho_key, i))
      bf192_add_inplace(&c, &P->pow[4]);
    bf192_mul_inplace(&c, &P->pow[3]);
    zk_hash_192_update(h, &c);
  }

out:
  if (S)
    faest_aligned_free(S);
  if (T)
    faest_aligned_free(T);
  if (R1)
    faest_aligned_free(R1);
  if (R2)
    faest_aligned_free(R2);
  return ret;
}

/* ---------- entry points (mirror aes_prover / aes_verifier in faest_aes.c.in) ---------- */

int xi_qs_prove(uint8_t* a0_tilde, uint8_t* a1toi_tilde, const uint8_t* w, const byte_matrix_t* V,
                const uint8_t* u_bar, const uint8_t* v_bar, const uint8_t* rho_key,
                const uint8_t* chall_2, const faest_paramset_t* params) {
  init_tables();
  const unsigned int ell          = params->ell;
  const unsigned int lambda_bytes = params->lambda / 8;
  if (params->lambda != 192 || ell != XI_ELL)
    return -1;

  zk_hash_192_7_ctx hasher7;
  zk_hash_192_7_init(&hasher7, chall_2);

  for (unsigned int i = 0; i < ell; i++) {
    bf_t w_tag, deg0, deg1;
    bf192_load(&w_tag, matrix_row(V, i));
    bf192_square(&deg0, &w_tag);
    deg1 = w_tag; /* v*(1^w) + v*w */
    zk_hash_192_7_raise_and_update(&hasher7, &deg0, &deg1);
  }

  int ret = xi_constraints_prover(&hasher7, w, V, rho_key);
  if (ret)
    return ret;

  bf_t x1_sum[D_ZK];
  bf192_sum_poly_bits(&x1_sum[0], v_bar);
  for (unsigned int j = 1; j < D_ZK - 1; j++) {
    bf192_sum_poly_bits(&x1_sum[j], u_bar + (j - 1) * lambda_bytes);
    bf_t tmp;
    bf192_sum_poly_bits(&tmp, v_bar + j * lambda_bytes);
    bf192_add_inplace(&x1_sum[j], &tmp);
  }
  bf192_sum_poly_bits(&x1_sum[D_ZK - 1], u_bar + (D_ZK - 2) * lambda_bytes);

  zk_hash_192_7_finalize(a0_tilde, a1toi_tilde, &hasher7, x1_sum);
  return 0;
}

int xi_qs_verify(uint8_t* a0_tilde, const uint8_t* d, const byte_matrix_t* Q, const uint8_t* q_bar,
                 const uint8_t* rho_key, const uint8_t* chall_2, const uint8_t* delta,
                 const uint8_t* a1toi_tilde, const faest_paramset_t* params) {
  init_tables();
  const unsigned int ell          = params->ell;
  const unsigned int lambda_bytes = params->lambda / 8;
  if (params->lambda != 192 || ell != XI_ELL)
    return -1;

  zk_hash_192_ctx b_ctx;
  zk_hash_192_init(&b_ctx, chall_2);

  dpow_t P;
  P.pow[0] = bf192_one();
  bf192_load(&P.pow[1], delta);
  for (unsigned k = 2; k < 9; k++)
    bf192_mul(&P.pow[k], &P.pow[k - 1], &P.pow[1]);

  for (unsigned int i = 0; i < ell; i++) {
    bf_t key, corr, u;
    bf192_mul_bit(&corr, &P.pow[1], ptr_get_bit(d, i));
    bf192_load(&key, matrix_row(Q, i));
    bf192_add_inplace(&key, &corr);
    bf192_add(&u, &key, &P.pow[1]);
    bf192_mul_inplace(&u, &key);
    bf192_mul_inplace(&u, &P.pow[5]);
    zk_hash_192_update(&b_ctx, &u);
  }

  int ret = xi_constraints_verifier(&b_ctx, Q, d, rho_key, &P);
  if (ret)
    return ret;

  uint8_t q_tilde[24];
  {
    bf_t q_star;
    bf192_sum_poly_bits(&q_star, q_bar);
    for (unsigned int j = 1; j < D_ZK - 1; j++) {
      bf_t tmp;
      bf192_sum_poly_bits(&tmp, q_bar + j * lambda_bytes);
      bf192_mul_inplace(&tmp, &P.pow[j]);
      bf192_add_inplace(&q_star, &tmp);
    }
    zk_hash_192_finalize(q_tilde, &b_ctx, &q_star);
  }

  bf_t acc, tmp;
  bf192_load(&acc, a1toi_tilde);
  bf192_mul_inplace(&acc, &P.pow[1]);
  bf192_load(&tmp, q_tilde);
  bf192_add_inplace(&acc, &tmp);
  for (unsigned int j = 1; j < D_ZK - 1; j++) {
    bf192_load(&tmp, a1toi_tilde + j * lambda_bytes);
    bf192_mul_inplace(&tmp, &P.pow[j + 1]);
    bf192_add_inplace(&acc, &tmp);
  }
  bf192_store(a0_tilde, &acc);
  return 0;
}
