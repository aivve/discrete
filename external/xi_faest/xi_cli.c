/* Adapter for tests/vectors/xi_proof/bench_xi_proof.py.
 * Usage: xi_cli prove | xi_cli verify   (one JSON object on stdin)
 * SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "xi_proof.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static char* read_all(size_t* n) {
  size_t cap = 1 << 16, len = 0;
  char* b = malloc(cap);
  for (;;) {
    if (len + 4096 > cap) b = realloc(b, cap *= 2);
    size_t r = fread(b + len, 1, cap - len - 1, stdin);
    if (!r) break;
    len += r;
  }
  b[len] = 0;
  *n = len;
  return b;
}

/* find "key": "value" inside [s, e); returns pointer to value start and its length */
static const char* jstr(const char* s, const char* e, const char* key, size_t* len) {
  char pat[64];
  snprintf(pat, sizeof pat, "\"%s\"", key);
  size_t pl = strlen(pat);
  for (const char* p = s; p + pl < e; p++) {
    if (memcmp(p, pat, pl)) continue;
    const char* q = p + pl;
    while (q < e && (*q == ' ' || *q == ':' || *q == '\t' || *q == '\n')) q++;
    if (q >= e || *q != '"') continue;
    q++;
    const char* r = q;
    while (r < e && *r != '"') r++;
    if (r >= e) return NULL;
    *len = (size_t)(r - q);
    return q;
  }
  return NULL;
}

static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* decode hex; returns byte count or -1 */
static long unhex(uint8_t** out, const char* h, size_t hl) {
  if (hl % 2) return -1;
  *out = malloc(hl / 2 + 1);
  for (size_t i = 0; i < hl / 2; i++) {
    int a = hexval(h[2 * i]), b = hexval(h[2 * i + 1]);
    if (a < 0 || b < 0) { free(*out); *out = NULL; return -1; }
    (*out)[i] = (uint8_t)(a << 4 | b);
  }
  return (long)(hl / 2);
}

static long field(uint8_t** out, const char* s, const char* e, const char* key) {
  size_t l;
  const char* v = jstr(s, e, key, &l);
  if (!v) { *out = NULL; return -1; }
  return unhex(out, v, l);
}

static long long ns_now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

/* returns 1 accept, 0 reject; *stage = "decode" or "full"; adds verify time */
static int verify_one(const char* s, const char* e, const char** stage, long long* ns) {
  uint8_t *rho = NULL, *ctx = NULL, *proof = NULL;
  long rl = field(&rho, s, e, "rho_key"), cl = field(&ctx, s, e, "context"),
       pl = field(&proof, s, e, "proof");
  int ok = 0;
  if (rl != 32 || cl < 0 || pl != (long)xi_proof_size()) {
    *stage = "decode";
  } else {
    *stage        = "full";
    long long t0  = ns_now();
    ok            = xi_proof_verify(proof, (size_t)pl, rho, ctx, (size_t)cl) == XI_PROOF_OK;
    *ns += ns_now() - t0;
  }
  free(rho); free(ctx); free(proof);
  return ok;
}

static int do_verify(const char* in, size_t n) {
  const char* e = in + n;
  size_t l;
  const char* op = jstr(in, e, "op", &l);
  if (!op) return 3;
  if (l == 4 && !memcmp(op, "noop", 4)) {
    printf("{\"result\":\"noop\"}\n");
    return 0;
  }
  if (l == 6 && !memcmp(op, "verify", 6)) {
    const char* stage;
    long long ns = 0;
    int ok = verify_one(in, e, &stage, &ns);
    printf("{\"result\":\"%s\",\"stage\":\"%s\",\"verify_ns\":%lld}\n", ok ? "accept" : "reject",
           stage, ns);
    return 0;
  }
  if (l == 12 && !memcmp(op, "verify_block", 12)) {
    const char* p = strstr(in, "\"items\"");
    if (!p) return 3;
    p = strchr(p, '[');
    if (!p) return 3;
    long long ns = 0;
    printf("{\"results\":[");
    int first = 1;
    for (;;) {
      const char* a = strchr(p, '{');
      const char* close = strchr(p, ']');
      if (!a || (close && close < a)) break;
      const char* b = strchr(a, '}');
      if (!b) return 3;
      const char* stage;
      int ok = verify_one(a, b, &stage, &ns);
      printf("%s\"%s\"", first ? "" : ",", ok ? "accept" : "reject");
      first = 0;
      p = b + 1;
    }
    printf("],\"verify_ns\":%lld}\n", ns);
    return 0;
  }
  return 3;
}

static int do_prove(const char* in, size_t n) {
  const char* e = in + n;
  size_t l;
  const char* op = jstr(in, e, "op", &l);
  if (!op) return 3;
  int wfi = (l == 19 && !memcmp(op, "well_formed_invalid", 19));
  if (!wfi && !(l == 5 && !memcmp(op, "prove", 5))) return 3;
  uint8_t *xi = NULL, *rho = NULL, *ctx = NULL;
  long xl = field(&xi, in, e, "xi"), rl = field(&rho, in, e, "rho_key"),
       cl = field(&ctx, in, e, "context");
  if (xl != 32 || rl != 32 || cl < 0) return 2; /* statement/witness malformed: no proof */
  size_t pn      = xi_proof_size();
  uint8_t* proof = malloc(pn);
  int r          = xi_proof_prove(proof, xi, rho, ctx, (size_t)cl);
  free(xi); free(rho);
  free(ctx);
  if (r == XI_PROOF_BAD_WITNESS) return 2;
  if (r) return 4;
  if (wfi) proof[100] ^= 0x01; /* corrupt one byte of the first VOLE correction */
  fwrite(proof, 1, pn, stdout);
  free(proof);
  return 0;
}

int main(int argc, char** argv) {
  if (argc < 2) return 3;
  size_t n;
  char* in = read_all(&n);
  int r    = !strcmp(argv[1], "prove") ? do_prove(in, n) : !strcmp(argv[1], "verify") ? do_verify(in, n) : 3;
  free(in);
  fflush(stdout);
  return r;
}
