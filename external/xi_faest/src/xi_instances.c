/* SPDX-License-Identifier: MIT
 *
 * faest_get_paramset for the one parameter set the xi-proof uses. It replaces
 * faest-ref's instances.c, which needs 1.5 MB of tables for all twelve sets. The
 * values are the same: both come from faest-ref's meson.build and table generator. */
#include <config.h>

#include "instances.h"
#include "parameters.h"
#include "tables_em_192f.h"

#define P(name) FAEST_EM_192F_##name
#define TAU1 ((P(LAMBDA) - P(W_GRIND)) % P(TAU))
#define TAU0 (P(TAU) - TAU1)
#define K (((P(LAMBDA) - P(W_GRIND)) / P(TAU)) + 1)

const faest_paramset_t* faest_get_paramset(faest_paramid_t paramid) {
  static const faest_paramset_t params = {
      P(LAMBDA),
      P(TAU),
      P(W_GRIND),
      P(T_OPEN),
      P(ELL),
      K,
      TAU0,
      TAU1,
      TAU1 * (1 << K) + TAU0 * (1 << (K - 1)),
      P(Nst),
      P(Ske),
      P(R),
      P(Lke),
      P(Lenc),
      P(SIG_SIZE),
      P(OWF_INPUT_SIZE),
      P(OWF_OUTPUT_SIZE),
      P(N_MULT),
      &P(F)[0][0],
      &P(G)[0][0],
      &P(W_TREE)[0][0],
      &P(W_GATE)[0][0],
      &P(W_CRT)[0][0],
      &P(TREE_MODULI)[0],
      &P(M_TREE)[0],
      P(F_WORDS),
      P(G_WORDS),
      P(W_TREE_WORDS),
      P(W_GATE_WORDS),
      P(W_CRT_WORDS),
  };
  return paramid == FAEST_EM_192F ? &params : NULL;
}
