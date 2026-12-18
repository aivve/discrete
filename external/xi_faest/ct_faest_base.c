/* Baseline: the same check on unmodified FAEST-EM-192F signing (secret key marked secret). */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "faest_em_192f.h"
int main(void) {
  uint8_t sk[FAEST_EM_192F_PRIVATE_KEY_SIZE], pk[FAEST_EM_192F_PUBLIC_KEY_SIZE], msg[32] = {1, 2, 3};
  static uint8_t sig[FAEST_EM_192F_SIGNATURE_SIZE];
  size_t siglen = sizeof sig;
  faest_em_192f_keygen(pk, sk);
  VALGRIND_MAKE_MEM_UNDEFINED(sk, sizeof sk);
  int r = faest_em_192f_sign(sk, msg, sizeof msg, sig, &siglen);
  VALGRIND_MAKE_MEM_DEFINED(&r, sizeof r);
  VALGRIND_MAKE_MEM_DEFINED(sig, sizeof sig);
  VALGRIND_MAKE_MEM_DEFINED(sk, sizeof sk);
  printf("sign=%d verify=%d\n", r, faest_em_192f_verify(pk, msg, sizeof msg, sig, siglen));
  return 0;
}
