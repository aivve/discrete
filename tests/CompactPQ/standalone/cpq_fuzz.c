/* Coverage-guided fuzz driver for the Compact PQ verifier (standalone).
 *
 * Target: xds_cpq_verify() with attacker-controlled proof bytes for a fixed
 * valid statement per case (the deterministic harness cases 1..9: cases
 * 1..4 are the mixed 4-note layout and the three shaped layouts, cases
 * 5..6 the 6-note tier, cases 7..9 the 10/18/34-note tiers). Built with
 * -fsanitize=address,undefined -fsanitize-coverage=trace-pc; the driver
 * implements the trace-pc callback and a simple evolutionary loop
 * (corpus inputs that discover new edges are kept and re-mutated).
 *
 * Input format: byte 0 selects the harness case (mod 9, +1); the remaining
 * bytes are the proof. Mutations therefore also exercise cross-shape and
 * cross-tier replay.
 *
 * A mutated input that verifies but is not byte-identical to a seed proof
 * is a forgery: the driver saves it as forgery.bin and exits with code 4.
 * Crashes (ASan/UBSan/assert aborts) leave the offending input in
 * <work>/current.bin for the supervisor to collect.
 *
 * Usage:
 *   cpq_fuzz run <seed-dir> <corpus-dir> <work-dir> <seconds>
 *   cpq_fuzz one <file>          verify one fuzz-format input, print verdict
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>

#define main cpq_harness_main
#include "cpq_harness.c"
#undef main

/* ---------------- sanitizer coverage (trace-pc) ----------------
 * This GCC 13.3 build accepts -fsanitize-coverage=trace-pc but not
 * trace-pc-guard, so edges are keyed by the return address of the
 * instrumentation call site (one distinct call site per edge). */
#define COV_MAP_SIZE (1u << 18)
static uint8_t cov_run[COV_MAP_SIZE];
static uint8_t cov_cum[COV_MAP_SIZE];

void __sanitizer_cov_trace_pc(void)
{
  uint64_t x = (uint64_t)(uintptr_t)__builtin_return_address(0);
  x ^= x >> 16;
  x *= 0x9E3779B97F4A7C15ULL;
  cov_run[(x >> 11) % COV_MAP_SIZE]++;
}

static unsigned cov_collect_new(void)
{
  unsigned n = 0;
  for (size_t i = 0; i < COV_MAP_SIZE; i++)
    if (cov_run[i] && !cov_cum[i]) { cov_cum[i] = 1; n++; }
  memset(cov_run, 0, sizeof(cov_run));
  return n;
}

static uint64_t cov_total(void)
{
  uint64_t n = 0;
  for (size_t i = 0; i < COV_MAP_SIZE; i++) n += cov_cum[i] != 0;
  return n;
}

/* ---------------- RNG (splitmix64) ---------------- */
static uint64_t rng_state;
static uint64_t rnd(void)
{
  uint64_t z = (rng_state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

/* ---------------- corpus ---------------- */
#define MAX_CORPUS 8192
#define CPQ_MAX_INPUT (1 + XDS_CPQ_MAX_PROOF)
typedef struct { uint8_t *data; size_t len; } centry;
static centry corpus[MAX_CORPUS];
static int ncorpus;
static centry seeds[256];
static int nseeds;

static uint8_t *read_file(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz <= 0 || sz > CPQ_MAX_INPUT) { fclose(f); return NULL; }
  uint8_t *buf = malloc((size_t)sz);
  if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
  fclose(f);
  *len = (size_t)sz;
  return buf;
}

static void corpus_add(uint8_t *data, size_t len)
{
  if (ncorpus >= MAX_CORPUS) { free(data); return; }
  corpus[ncorpus].data = data;
  corpus[ncorpus].len = len;
  ncorpus++;
}

static int load_dir(const char *dir, int as_seed)
{
  DIR *d = opendir(dir);
  if (!d) return 0;
  struct dirent *e;
  int n = 0;
  while ((e = readdir(d)) != NULL)
    {
      if (e->d_name[0] == '.') continue;
      char path[1024];
      snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
      struct stat sb;
      if (stat(path, &sb) != 0 || !S_ISREG(sb.st_mode)) continue;
      size_t len;
      uint8_t *buf = read_file(path, &len);
      if (!buf || len < 2) { free(buf); continue; }
      if (as_seed && nseeds < 256)
        {
          seeds[nseeds].data = malloc(len);
          memcpy(seeds[nseeds].data, buf, len);
          seeds[nseeds].len = len;
          nseeds++;
        }
      corpus_add(buf, len);
      n++;
    }
  closedir(d);
  return n;
}

static int is_seed_bytes(const uint8_t *buf, size_t len)
{
  for (int i = 0; i < nseeds; i++)
    if (seeds[i].len == len && memcmp(seeds[i].data, buf, len) == 0) return 1;
  return 0;
}

/* ---------------- mutation ---------------- */
static const uint8_t interesting[] = {0x00, 0x01, 0x7F, 0x80, 0xFF, 0x20, 0x30, 0x0D};

static size_t mutate(uint8_t *dst, const centry *a, const centry *b)
{
  size_t len = a->len;
  memcpy(dst, a->data, len);
  int nmut = 1 + (int)(rnd() % 8) + (rnd() % 64 == 0 ? 24 : 0);
  for (int i = 0; i < nmut; i++)
    {
      switch (rnd() % 9)
        {
        case 0: dst[rnd() % len] ^= (uint8_t)(1u << (rnd() % 8)); break;
        case 1: dst[rnd() % len] = (uint8_t)rnd(); break;
        case 2: dst[rnd() % len] = interesting[rnd() % sizeof(interesting)]; break;
        case 3: dst[rnd() % len]++; break;
        case 4: dst[rnd() % len]--; break;
        case 5: if (len > 16) len = 2 + rnd() % (len - 2); break; /* truncate */
        case 6: /* extend with random bytes */
          if (len < CPQ_MAX_INPUT - 256) { size_t add = 1 + rnd() % 128; while (add--) dst[len++] = (uint8_t)rnd(); }
          break;
        case 7: /* splice a chunk from b */
          if (b && b->len > 4)
            {
              size_t sa = rnd() % b->len, db = rnd() % len, cl = 1 + rnd() % 96;
              if (db + cl > len) cl = len - db;
              if (sa + cl > b->len) cl = b->len - sa;
              memcpy(dst + db, b->data + sa, cl);
            }
          break;
        case 8: /* duplicate a chunk within dst */
          {
            size_t sa = rnd() % len, db = rnd() % len, cl = 1 + rnd() % 96;
            if (sa + cl > len) cl = len - sa;
            if (db + cl > len) cl = len - db;
            memmove(dst + db, dst + sa, cl);
          }
          break;
        }
    }
  if (len < 2) len = 2;
  return len;
}

/* ---------------- execution ---------------- */
static void on_alarm(int sig)
{
  (void)sig;
  static const char msg[] = "cpq_fuzz: per-exec timeout (hang)\n";
  (void)!write(2, msg, sizeof(msg) - 1);
  _exit(3);
}

static int run_one(const uint8_t *buf, size_t len)
{
  int caseno = (buf[0] % 9) + 1;
  xds_cpq_statement st;
  xds_cpq_witness w;
  build_case(caseno, &st, &w);
  return xds_cpq_verify(&st, buf + 1, len - 1) == XDS_CPQ_OK;
}

static void write_file(const char *path, const uint8_t *buf, size_t len)
{
  FILE *f = fopen(path, "wb");
  if (!f) return;
  fwrite(buf, 1, len, f);
  fclose(f);
}

int main(int argc, char **argv)
{
  if (argc >= 3 && strcmp(argv[1], "one") == 0)
    {
      size_t len;
      uint8_t *buf = read_file(argv[2], &len);
      if (!buf) { printf("NOFILE\n"); return 2; }
      int ok = run_one(buf, len);
      printf("%s\n", ok ? "ACCEPT" : "REJECT");
      return ok ? 0 : 1;
    }

  if (argc >= 6 && strcmp(argv[1], "run") == 0)
    {
      const char *seed_dir = argv[2], *corpus_dir = argv[3], *work_dir = argv[4];
      long budget = strtol(argv[5], NULL, 10);
      rng_state = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^ 0xC0FFEE123456ULL;
      signal(SIGALRM, on_alarm);

      char path[1024];
      int nseed = load_dir(seed_dir, 1);
      int nextra = load_dir(corpus_dir, 0);
      printf("cpq_fuzz: %d seeds, %d corpus entries loaded\n", nseed, nextra);
      fflush(stdout);
      if (ncorpus == 0) { printf("cpq_fuzz: empty corpus\n"); return 2; }

      static uint8_t buf[CPQ_MAX_INPUT];
      uint64_t execs = 0, accepts = 0, newfinds = 0;
      time_t t0 = time(NULL), tstat = t0;
      while (time(NULL) - t0 < budget)
        {
          const centry *a = &corpus[rnd() % (uint64_t)ncorpus];
          const centry *b = &corpus[rnd() % (uint64_t)ncorpus];
          size_t len = mutate(buf, a, b);
          if (len == a->len && memcmp(buf, a->data, len) == 0) continue;

          snprintf(path, sizeof(path), "%s/current.bin", work_dir);
          write_file(path, buf, len);

          alarm(20);
          int ok = run_one(buf, len);
          alarm(0);
          execs++;

          if (ok)
            {
              accepts++;
              if (!is_seed_bytes(buf, len))
                {
                  snprintf(path, sizeof(path), "%s/forgery.bin", work_dir);
                  write_file(path, buf, len);
                  fprintf(stderr, "cpq_fuzz: FORGERY_ACCEPT exec=%llu len=%zu\n",
                          (unsigned long long)execs, len);
                  return 4;
                }
            }

          if (cov_collect_new() > 0)
            {
              newfinds++;
              uint8_t *copy = malloc(len);
              memcpy(copy, buf, len);
              corpus_add(copy, len);
              snprintf(path, sizeof(path), "%s/f%llu", corpus_dir,
                       (unsigned long long)execs);
              write_file(path, buf, len);
            }

          if (time(NULL) - tstat >= 10)
            {
              tstat = time(NULL);
              double el = difftime(tstat, t0);
              printf("t=%.0f execs=%llu rate=%.1f/s corpus=%d edges=%llu finds=%llu accepts=%llu\n",
                     el, (unsigned long long)execs, execs / (el > 0 ? el : 1),
                     ncorpus, (unsigned long long)cov_total(),
                     (unsigned long long)newfinds, (unsigned long long)accepts);
              fflush(stdout);
            }
        }
      printf("cpq_fuzz: DONE execs=%llu corpus=%d edges=%llu finds=%llu accepts=%llu\n",
             (unsigned long long)execs, ncorpus, (unsigned long long)cov_total(),
             (unsigned long long)newfinds, (unsigned long long)accepts);
      return 0;
    }

  fprintf(stderr, "usage: %s run <seed-dir> <corpus-dir> <work-dir> <seconds> | one <file>\n", argv[0]);
  return 2;
}
