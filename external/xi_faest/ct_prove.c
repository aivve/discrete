/* Constant-time check: xi and the prover randomness are marked secret (undefined) for
 * valgrind memcheck; any branch or memory index that depends on them is reported. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "xi_proof.h"
#include "keccak_ref.h"
int main(void) {
  uint8_t xi[32], rnd[32], rho[32], m[34];
  for (int i = 0; i < 32; i++) { xi[i] = (uint8_t)(i * 37 + 11); rnd[i] = (uint8_t)(i * 91 + 5); }
  memcpy(m, xi, 32); m[32] = 6; m[33] = 5;
  xi_shake256_short(rho, 32, m, 34);
  static const uint8_t ctx[] = "discrete-pq-xi-proof-v1 ct check";
  uint8_t* proof = malloc(xi_proof_size());
  VALGRIND_MAKE_MEM_UNDEFINED(xi, 32);
  VALGRIND_MAKE_MEM_UNDEFINED(rnd, 32);
  int ret = xi_proof_prove_rand(proof, xi, rho, ctx, sizeof(ctx) - 1, rnd);
  VALGRIND_MAKE_MEM_DEFINED(&ret, sizeof ret);
  VALGRIND_MAKE_MEM_DEFINED(proof, xi_proof_size());
  int v = xi_proof_verify(proof, xi_proof_size(), rho, ctx, sizeof(ctx) - 1);
  printf("prove=%d verify=%d\n", ret, v);
  return ret || v;
}
