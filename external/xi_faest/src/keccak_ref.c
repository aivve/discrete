/* SPDX-License-Identifier: MIT */
#include "keccak_ref.h"
#include <string.h>

const uint64_t xi_keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

/* index x + 5y */
const unsigned xi_keccak_rho[25] = {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
                                    25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};

static inline uint64_t rotl(uint64_t a, unsigned r) { return r ? (a << r) | (a >> (64 - r)) : a; }

void xi_keccak_round(uint64_t s[25], unsigned r) {
  uint64_t C[5], D[5], B[25];
  for (int x = 0; x < 5; x++) C[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
  for (int x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1);
  for (int i = 0; i < 25; i++) s[i] ^= D[i % 5];
  for (int x = 0; x < 5; x++)
    for (int y = 0; y < 5; y++) B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], xi_keccak_rho[x + 5 * y]);
  for (int y = 0; y < 5; y++)
    for (int x = 0; x < 5; x++)
      s[x + 5 * y] = B[x + 5 * y] ^ (~B[(x + 1) % 5 + 5 * y] & B[(x + 2) % 5 + 5 * y]);
  s[0] ^= xi_keccak_rc[r];
}

void xi_keccakf(uint64_t s[25], uint64_t trace[25][25]) {
  if (trace) memcpy(trace[0], s, 200);
  for (unsigned r = 0; r < 24; r++) {
    xi_keccak_round(s, r);
    if (trace) memcpy(trace[r + 1], s, 200);
  }
}

void xi_state_load(uint64_t s[25], const uint8_t b[200]) {
  for (int i = 0; i < 25; i++) {
    uint64_t v = 0;
    for (int j = 7; j >= 0; j--) v = (v << 8) | b[8 * i + j];
    s[i] = v;
  }
}

void xi_state_store(uint8_t b[200], const uint64_t s[25]) {
  for (int i = 0; i < 25; i++)
    for (int j = 0; j < 8; j++) b[8 * i + j] = (uint8_t)(s[i] >> (8 * j));
}

void xi_shake256_short(uint8_t* out, size_t outlen, const uint8_t* msg, size_t msglen) {
  uint8_t b[200] = {0};
  memcpy(b, msg, msglen); /* msglen < 136 */
  b[msglen] ^= 0x1F;
  b[135] ^= 0x80;
  uint64_t s[25];
  xi_state_load(s, b);
  xi_keccakf(s, NULL);
  xi_state_store(b, s);
  memcpy(out, b, outlen);
}
