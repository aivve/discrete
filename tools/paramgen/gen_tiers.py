# Generates the multi-output tier parameter sets for CompactPQ hidden
# payments (design spike + implementation slices in
# docs/COMPACT-PQ-HARDENING.md, "Multi-output ..." sections, 2026-11-24).
# This generalizes tools/paramgen/gen_tier6.py (slice 1) to all four
# tiers; run with no arguments it regenerates every tier header, and the
# tier-6 output is byte-identical to the gen_tier6.py product (checked
# before the larger tiers were trusted).
#
# Outputs per tier N in {6, 10, 18, 34}:
#   src/CompactPQ/tier<N>_param.h        (generate() body + tail)
#   tools/paramgen/tails/tier<N>.tail    (the hand-written lin_params tail)
#
# The parameter pattern is the validated SETS extrapolation of
# spike_large_shapes.py (which regenerates all four shipped sets exactly),
# with the two slice-1 corrections:
#   nbin = notes + 14   (CARRY-CORRECTED: tier relations widen the
#                        balance-row carry to K = 6 -- alphabet [-64, 63],
#                        7 carry polys + 7 shifted -- so the binary witness
#                        count is notes amount polys + 14 carry polys)
#   m1   = nbin + 12*notes   (the invariant the shipped sets exhibit: the
#                        lin prover's s1 is the whole caller witness and
#                        the tail's Ps/Es index into it; the spike's bare
#                        "13*notes + 6" law is this at the native
#                        nbin = notes + 6 and is wrong at tier nbin)
#   n = [12]*notes, B = [49]*notes, nprime = 3*notes + 2,
#   alpha = ceil(sqrt(2401*notes + 64*nbin))   (witness-layout l2 law),
#   Bprime affine in notes (slope from the shipped shape1/shape2 values).
#
# pinv in each tail is redc(12289^-1 mod q) for THAT set's generated q --
# the canonical derivation, matching shape3/mixed exactly.
#
# Security figures are the generator's INTERNAL delta model (KAPPA = 192,
# target delta_0f(620), the F2 settings) -- not an independent confirmation.
# The published-estimator runs for these sets are still owed.
#
# Run from tools/paramgen/:  python3 gen_tiers.py [notes ...]
import functools
import math
import os
import re
import sys

sys.path.insert(0, ".")
import lnp_tbox  # noqa: E402
from lnp_tbox import SETS, generate  # noqa: E402
from estimator_delta import delta_0f  # noqa: E402

# The MLWE dimension search probes the same tuples repeatedly; cache it
# (semantics unchanged, same trick as spike_large_shapes.py).
lnp_tbox._delta_mlwe = functools.lru_cache(maxsize=None)(lnp_tbox._delta_mlwe)

KAPPA = 192
TARGET = delta_0f(620)
TIERS = (6, 10, 18, 34)

B1 = SETS["shape1"]["Bprime"]
SLOPE = SETS["shape2"]["Bprime"] - B1


def alpha_of(notes, nbin):
    return math.ceil(math.sqrt(2401 * notes + 64 * nbin))


def build_params(notes):
    nbin = notes + 14  # carry-corrected (K = 6), see header comment
    return dict(
        name=f"_tier{notes}_param", log2q=43, d=64,
        m1=nbin + 12 * notes, alpha=alpha_of(notes, nbin), l=0,
        nbin=nbin, n=[12] * notes, B=[49] * notes,
        nprime=3 * notes + 2, Bprime=B1 + (notes - 1) * SLOPE,
    )


def build_tail(notes, q):
    prefix = f"tier{notes}_param"
    nbin = notes + 14
    pinv_raw = pow(12289, -1, q)
    if pinv_raw > (q - 1) // 2:
        pinv_val, pinv_neg = q - pinv_raw, 1
    else:
        pinv_val, pinv_neg = pinv_raw, 0
    m1 = nbin + 12 * notes
    ps = ", ".join(str(i) for i in range(nbin))
    es_rows = []
    for i in range(notes):
        row = ", ".join(str(nbin + 12 * i + k) for k in range(12))
        es_rows.append(
            f"static const unsigned int {prefix}_Es{i}[12] = {{{row}}};")
    es_list = ", ".join(f"{prefix}_Es{i}" for i in range(notes))
    es_nrows = ", ".join("12" for _ in range(notes))
    s1 = ", ".join(str(i) for i in range(m1))
    lines = [
        "",
        f"static const unsigned int {prefix}_Ps[{nbin}] = {{{ps}}};",
        *es_rows,
        f"static const unsigned int *{prefix}_Es[{notes}] = {{ {es_list}, }};",
        f"static const unsigned int {prefix}_Es_nrows[{notes}] = {{{es_nrows}}};",
        "",
        f"static const limb_t {prefix}_p_limbs[] = {{12289UL}};",
        f"static const int_t {prefix}_p = {{{{(limb_t *){prefix}_p_limbs, 1, 0}}}};",
        f"static const limb_t {prefix}_pinv_limbs[] = {{{pinv_val}UL}};",
        f"static const int_t {prefix}_pinv = {{{{(limb_t *){prefix}_pinv_limbs, 1, {pinv_neg}}}}};",
        f"static const unsigned int {prefix}_s1_indices[{m1}] = {{{s1}}};",
        f"static const lin_params_t {prefix} = {{{{ _tier{notes}_param, 64, {prefix}_p, "
        f"{prefix}_pinv, 1, {prefix}_s1_indices, {m1}, NULL, 0,  {prefix}_Ps, "
        f"{nbin}, {prefix}_Es, {prefix}_Es_nrows, NULL, NULL }}}};",
        "",
    ]
    return "\n".join(lines)


def gen_tier(notes):
    params = build_params(notes)
    body = generate(params, KAPPA=KAPPA, TARGET_DELTA=TARGET)
    m = re.search(r"// modulus q = (\d+)", body)
    assert m, "generated header has no modulus line"
    q = int(m.group(1))
    tail = build_tail(notes, q)
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "tails", f"tier{notes}.tail"), "w") as f:
        f.write(tail)
    out = os.path.join(here, "..", "..", "src", "CompactPQ",
                       f"tier{notes}_param.h")
    with open(out, "w") as f:
        f.write(body + tail)
    print(f"--- tier{notes} (notes={notes}, nbin={notes + 14}, "
          f"m1={notes + 14 + 12 * notes}, alpha={alpha_of(notes, notes + 14)})")
    for line in body.splitlines():
        if re.search(r"modulus q|MSIS dimension|root hermite|MLWE dimension|"
                     r"s1: m1|s2: m2|binary: yes|Proof size|~ .* KiB", line):
            print(line)


def main():
    tiers = [int(a) for a in sys.argv[1:]] or list(TIERS)
    for notes in tiers:
        gen_tier(notes)


if __name__ == "__main__":
    main()
