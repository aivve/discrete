/* Root-seed recovery test (analogue of Dado's seedtest for libtalos_voleith) and
 * cheating-prover soundness checks. Built with -DXI_TEST_HOOKS. */
#include "xi_proof.h"
#include "xi_qs.h"
#include "keccak_ref.h"
#include "instances.h"
#include "vole.h"
#include "bavc.h"
#include "random_oracle.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint8_t xi_test_last_rootkey[];
void xi_test_hash_mu(uint8_t* mu, const uint8_t* rho_key, const uint8_t* ctx, size_t ctx_len);
void xi_test_hash_iv(uint8_t* iv, const uint8_t* iv_pre, const uint8_t* mu);
size_t xi_test_offset_d(const faest_paramset_t* p);
size_t xi_test_offset_iv_pre(const faest_paramset_t* p);
int xi_test_prove_tampered(uint8_t* proof, const uint8_t xi_trace[32], const uint8_t rho_key[32],
                           const uint8_t* ctx, size_t ctx_len, long flip_bit);

static const faest_paramset_t* P;
static size_t N;

static void rho_of(uint8_t* rho, const uint8_t* xi) {
  uint8_t m[34]; memcpy(m, xi, 32); m[32] = 6; m[33] = 5; xi_shake256_short(rho, 32, m, 34);
}

/* Rebuild the VOLE masks u from a candidate root key and the public iv, then xor with d. */
static int try_recover(const uint8_t* proof, const uint8_t* rho_key, const uint8_t* ctx, size_t cl,
                       const uint8_t* rootkey, uint8_t* xi_out) {
  const unsigned ell = P->ell, lb = P->lambda / 8;
  const unsigned ell_hat = ell + N_MASK * bavc_max_node_depth(0, P->tau1, P->k);
  uint8_t mu[48], iv[16];
  xi_test_hash_mu(mu, rho_key, ctx, cl);
  xi_test_hash_iv(iv, proof + xi_test_offset_iv_pre(P), mu);
  uint8_t* c = calloc(P->sig_size, 1);
  uint8_t* u = calloc(ell / 8, 1);
  byte_matrix_t V = alloc_matrix(P->lambda, (ell_hat + 7) / 8);
  uint8_t ub[N_MASK * 32], vb[N_MASK * 32];
  bavc_t bavc;
  int ret = vole_commit(rootkey, iv, ell_hat, P, &bavc, c, c + (P->tau - 1) * ell / 8, u, &V, ub, vb);
  bavc_clear(&bavc, P);
  free_matrix(&V);
  (void)lb;
  const uint8_t* d = proof + xi_test_offset_d(P);
  for (int i = 0; i < 32; i++) xi_out[i] = d[i] ^ u[i];
  free(c); free(u);
  if (ret) return -1;
  uint8_t r2[32]; rho_of(r2, xi_out);
  return memcmp(r2, rho_key, 32) == 0;
}

static size_t common_prefix(const uint8_t* a, const uint8_t* b, size_t n) {
  size_t i = 0; while (i < n && a[i] == b[i]) i++; return i;
}
static size_t equal_bytes(const uint8_t* a, const uint8_t* b, size_t n) {
  size_t k = 0; for (size_t i = 0; i < n; i++) k += a[i] == b[i];
  static const char* nm[] = {"c","c_mult","u_tilde","d","a1toi","decom","chall3","iv_pre","ctr"};
  static const size_t bd[] = {0,39168,39798,39894,41526,41670,46974,46998,47014,47018};
  printf("    equal bytes by section:");
  for (int s = 0; s < 9; s++) { size_t e = 0, z = 0; for (size_t i = bd[s]; i < bd[s+1]; i++) { e += a[i]==b[i]; z += a[i]==b[i] && a[i]==0; }
    printf(" %s %zu/%zu(zero %zu)", nm[s], e, bd[s+1]-bd[s], z); }
  printf("\n");
  return k;
}

int main(void) {
  P = (const faest_paramset_t*)xi_params(); N = P->sig_size;
  int fails = 0;
  uint8_t xi[32], xi2[32], rho[32], rho2[32];
  for (int i = 0; i < 32; i++) { xi[i] = i; xi2[i] = 0xA5 ^ i; }
  rho_of(rho, xi); rho_of(rho2, xi2);
  const uint8_t ctx[] = "ctx-A", ctxb[] = "ctx-B";
  uint8_t *p1 = malloc(N), *p2 = malloc(N), *p3 = malloc(N);
  uint8_t r0[32] = {0}, real_root[32], cand[32];

  /* 1. positive control: with the prover's real root key, the attack recovers xi */
  if (xi_proof_prove_rand(p1, xi, rho, ctx, 5, r0)) return 1;
  memcpy(real_root, xi_test_last_rootkey, 24);
  int ok = try_recover(p1, rho, ctx, 5, real_root, cand);
  printf("control: real root key recovers xi: %s\n", ok == 1 ? "yes (attack code works)" : "NO");
  if (ok != 1) fails++;

  /* 2. root keys an attacker can form from public data only */
  struct { const char* name; } cands[] = {{"H3(0^32||mu)"}, {"H3(rho_key||mu)"}, {"H3(0^32||mu||0^32)"}, {"H3(rho_key||mu||0^32)"}};
  uint8_t mu[48]; xi_test_hash_mu(mu, rho, ctx, 5);
  for (int k = 0; k < 4; k++) {
    uint8_t key[32] = {0}, root[24], ivp[16];
    if (k & 1) memcpy(key, rho, 32);
    H3_context_t h; H3_init(&h, 192); H3_update(&h, key, 32); H3_update(&h, mu, 48);
    if (k >= 2) H3_update(&h, r0, 32);
    H3_final(&h, root, 24, ivp);
    int got = try_recover(p1, rho, ctx, 5, root, cand);
    printf("public-only root key %-24s recovers xi: %s\n", cands[k].name, got == 1 ? "YES (LEAK)" : "no");
    if (got == 1) fails++;
  }
  /* (k=2 uses the true randomness 0^32, i.e. the attacker even knows rho_rand; only xi is missing) */

  /* 3. Dado's measurements: identical proofs and shared prefixes */
  xi_proof_prove(p2, xi, rho, ctx, 5);
  xi_proof_prove(p3, xi, rho, ctx, 5);
  printf("same xi, same ctx, fresh randomness: common prefix %zu B, equal bytes %zu of %zu\n",
         common_prefix(p2, p3, N), equal_bytes(p2, p3, N), N);
  if (!memcmp(p2, p3, N)) { printf("FAIL identical proofs\n"); fails++; }
  xi_proof_prove_rand(p2, xi, rho, ctx, 5, r0);
  xi_proof_prove_rand(p3, xi2, rho2, ctx, 5, r0);
  printf("different xi, same ctx, SAME randomness: common prefix %zu B, equal bytes %zu of %zu\n",
         common_prefix(p2, p3, N), equal_bytes(p2, p3, N), N);
  xi_proof_prove_rand(p2, xi, rho, ctx, 5, r0);
  xi_proof_prove_rand(p3, xi, rho, ctxb, 5, r0);
  printf("same xi, different ctx, SAME randomness: common prefix %zu B, equal bytes %zu of %zu\n",
         common_prefix(p2, p3, N), equal_bytes(p2, p3, N), N);
  xi_proof_prove_rand(p3, xi, rho, ctx, 5, r0);
  printf("same xi, same ctx, same randomness (determinism control): identical=%s\n",
         memcmp(p1, p3, N) ? "no" : "yes");

  /* 4. cheating prover: proofs from a witness that breaks the relation must be rejected */
  struct { const char* name; const uint8_t* trace_xi; long flip; } cheats[] = {
      {"flip one xi bit (seg 0 broken)", xi, 3},
      {"flip a bit of s3", xi, XI_WIT_STATE_OFFSET(0) + 700},
      {"flip a bit of s12", xi, XI_WIT_STATE_OFFSET(3) + 1599},
      {"flip a bit of s21", xi, XI_WIT_STATE_OFFSET(6) + 64},
      {"flip a bit of s22", xi, XI_WIT_STATE_OFFSET(7) + 5},
      {"valid trace of another xi, claimed rho", xi2, -1},
  };
  for (int k = 0; k < 6; k++) {
    int r = xi_test_prove_tampered(p2, cheats[k].trace_xi, rho, ctx, 5, cheats[k].flip);
    int v = r ? -9 : xi_proof_verify(p2, N, rho, ctx, 5);
    printf("cheat: %-40s prove rc=%d verify=%s\n", cheats[k].name, r, v == 0 ? "ACCEPT (BUG)" : "reject");
    if (v == 0) fails++;
  }
  /* control for the cheat path: untampered witness through the same path must verify */
  int r = xi_test_prove_tampered(p2, xi, rho, ctx, 5, -1);
  int v = xi_proof_verify(p2, N, rho, ctx, 5);
  printf("cheat-path control (no tamper): prove rc=%d verify=%s\n", r, v == 0 ? "accept" : "REJECT (BUG)");
  if (v != 0) fails++;

  printf(fails ? "FAILURES %d\n" : "ALL OK\n", fails);
  return fails != 0;
}
