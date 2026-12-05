"""Turn a copy of the vendored LaZer lin-proofs.c and mixed_proof.c into a
CHEATING prover for the N1 forgery PoC. The verifier is never touched: the
PoC judges every forged proof with the stock, unmodified build.

Hooks (all inert unless CPQ_CHEAT is set in the environment):
  1. __lnp_tbox_compute_z34: skip the z4 rejection step. With a false
     witness s4 = p^-1 (A w + t) mod q is pseudo-uniform, so the honest
     z4 = y4 + beta4 R' s4 is huge and rej_bimodal would loop forever.
  2. _lnp_tbox_prove, right after __lnp_tbox_compute_z34 returns: if
     CPQ_CHEAT_Z4 names a file, overwrite z4 with the 256 integers in it.
     In the pre-fix code nothing between here and V depends on z4, so V is
     the same as in the first pass. In a fixed build z4 is absorbed after
     this point and V changes.
  3. ___schwartz_zippel_accumulate_z4, right after V is expanded: if
     CPQ_CHEAT_DUMP names a file, write q, lambda, V and the current z4 to it.
  4. mixed_proof.c: let xds_cpq_prove continue when the witness does not
     balance (witness_bits fails or A w + t != 0 mod p).

usage: apply_cheat.py <lin-proofs.c in> <lin-proofs.c out> <mixed_proof.c in> <mixed_proof.c out>
"""
import sys

HELPERS = r'''
/* ---- N1 PoC cheat hooks (inert unless CPQ_CHEAT is set) ---- */
#include <stdio.h>
#include <stdlib.h>
static int __cheat_on (void) { return getenv ("CPQ_CHEAT") != NULL; }
static void
__cheat_load_z4 (polyvec_t z4)
{
  const char *fn = getenv ("CPQ_CHEAT_Z4");
  unsigned int i, j, d;
  long long v;
  FILE *f;
  if (!__cheat_on () || fn == NULL)
    return;
  f = fopen (fn, "r");
  if (f == NULL)
    { fprintf (stderr, "cheat: cannot open %s\n", fn); exit (3); }
  polyvec_fromcrt (z4);
  d = polyring_get_deg (polyvec_get_ring (z4));
  for (i = 0; i < polyvec_get_nelems (z4); i++)
    for (j = 0; j < d; j++)
      {
        if (fscanf (f, "%lld", &v) != 1)
          { fprintf (stderr, "cheat: short z4 file\n"); exit (3); }
        int_set_i64 (poly_get_coeff (polyvec_get_elem (z4, i), j), v);
      }
  fclose (f);
  fprintf (stderr, "cheat: z4 replaced from %s\n", fn);
}
static void
__cheat_dump (intmat_srcptr V, polyvec_t z4, int_srcptr q, unsigned int lambda)
{
  const char *fn = getenv ("CPQ_CHEAT_DUMP");
  unsigned int i, j, d;
  FILE *f;
  if (!__cheat_on () || fn == NULL)
    return;
  f = fopen (fn, "w");
  if (f == NULL)
    { fprintf (stderr, "cheat: cannot write %s\n", fn); exit (3); }
  fprintf (f, "%lld %u\n", (long long)int_get_i64 (q), lambda);
  for (i = 0; i < lambda; i++)
    {
      for (j = 0; j < 256; j++)
        fprintf (f, "%lld ", (long long)int_get_i64 (intmat_get_elem_src (V, i, j)));
      fprintf (f, "\n");
    }
  polyvec_fromcrt (z4);
  d = polyring_get_deg (polyvec_get_ring (z4));
  for (i = 0; i < polyvec_get_nelems (z4); i++)
    for (j = 0; j < d; j++)
      fprintf (f, "%lld ", (long long)int_get_i64 (poly_get_coeff (polyvec_get_elem (z4, i), j)));
  fprintf (f, "\n");
  fclose (f);
}
/* z3 variant: with CPQ_CHEAT_Z3 set, perturb one z3 coefficient after the
 * response is computed. If z3 is bound into the transcript, the combiner V
 * derived afterwards changes; if it is not (496c4c22), V is unchanged and a
 * z3 chosen after V is known can be made to satisfy the SZ rows, as for z4. */
static void
__cheat_bump_z3 (polyvec_t z3)
{
  int_ptr c;
  if (!__cheat_on () || getenv ("CPQ_CHEAT_Z3") == NULL)
    return;
  polyvec_fromcrt (z3);
  c = poly_get_coeff (polyvec_get_elem (z3, 0), 0);
  int_set_i64 (c, int_get_i64 (c) + 1);
  fprintf (stderr, "cheat: z3[0][0] bumped\n");
}
/* ---- end cheat hooks ---- */
'''


def sub_once(src, old, new, after=0):
    i = src.find(old, after)
    if i < 0:
        sys.exit("anchor not found: " + old)
    return src[:i] + new + src[i + len(old):], i


def patch_lin(src):
    src, _ = sub_once(src, '#include "memory.h"\n', '#include "memory.h"\n' + HELPERS)
    src, _ = sub_once(src, "if (nprime > 0 && params->rej4)",
                      "if (nprime > 0 && params->rej4 && !__cheat_on ())")
    src, _ = sub_once(src, "STOPWATCH_STOP (stopwatch_lnp_tbox_prove_z34);",
                      "STOPWATCH_STOP (stopwatch_lnp_tbox_prove_z34);\n  __cheat_bump_z3 (z3); /* PoC */\n  __cheat_load_z4 (z4); /* PoC */")
    fdef = src.find("\n___schwartz_zippel_accumulate_z4 (")
    if fdef < 0:
        sys.exit("accumulate_z4 definition not found")
    src, _ = sub_once(src, "intmat_urandom (V, q, log2q, gseed, dom);",
                      "intmat_urandom (V, q, log2q, gseed, dom);\n  __cheat_dump (V, z4, q, lambda); /* PoC */",
                      after=fdef)
    return src


def patch_mixed(src):
    src = "#include <stdlib.h>\n" + src
    src, _ = sub_once(src, "if(witness_bits(w,s,v,&l)) {",
                      'if(witness_bits(w,s,v,&l) || getenv("CPQ_CHEAT")) {')
    src, _ = sub_once(src, "if(polyvec_eq(aw,zero)) {",
                      'if(polyvec_eq(aw,zero) || getenv("CPQ_CHEAT")) {')
    # Bad-witness negatives: keep filling the witness past an over-norm mask,
    # so the norm proof (not a half-empty witness) is what has to fail.
    src, _ = sub_once(src, "if(!mask_valid(v->masks[n])) return 0;",
                      'if(!mask_valid(v->masks[n]) && !getenv("CPQ_CHEAT")) return 0;')
    return src


if __name__ == "__main__":
    a, b, c, d = sys.argv[1:5]
    open(b, "w", newline="\n").write(patch_lin(open(a).read()))
    open(d, "w", newline="\n").write(patch_mixed(open(c).read()))
