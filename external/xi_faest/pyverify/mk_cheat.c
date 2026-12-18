/* writes cheating-prover proofs (prover's own witness check switched off) as hex, one per line */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xi_proof.h"
#include "keccak_ref.h"
int xi_test_prove_tampered(uint8_t*, const uint8_t*, const uint8_t*, const uint8_t*, size_t, long);
int main(void) {
  uint8_t xi[32], xi2[32], rho[32], m[34];
  for (int i = 0; i < 32; i++) { xi[i] = (uint8_t)i; xi2[i] = (uint8_t)(i + 100); }
  memcpy(m, xi, 32); m[32] = 6; m[33] = 5;
  xi_shake256_short(rho, 32, m, 34);
  static const uint8_t ctx[] = "discrete-pq-xi-proof-v1 cross-check";
  long flips[] = {5, 256 + 77, 256 + 1600 * 3 + 900, 256 + 1600 * 6 + 1599, 256 + 1600 * 7 + 3, -1};
  const char* names[] = {"xi bit", "s3 bit", "s12 bit", "s21 bit", "s22 bit", "trace of another xi"};
  uint8_t* p = malloc(xi_proof_size());
  for (int k = 0; k < 6; k++) {
    xi_test_prove_tampered(p, k == 5 ? xi2 : xi, rho, ctx, sizeof(ctx) - 1, flips[k]);
    printf("%s\t", names[k]);
    for (size_t i = 0; i < xi_proof_size(); i++) printf("%02x", p[i]);
    printf("\n");
  }
  return 0;
}
