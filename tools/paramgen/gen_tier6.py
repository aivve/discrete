# Generates the 6-note tier parameter set for CompactPQ multi-output
# hidden payments (2-in/4-out; design spike in docs/COMPACT-PQ-HARDENING.md,
# "Multi-output design spike", 2026-11-24).
#
# Outputs:
#   src/CompactPQ/tier6_param.h        (generate() body + tail, assembled
#                                       exactly like the shipped shape headers)
#   tools/paramgen/tails/tier6.tail    (the hand-written lin_params tail)
#
# The parameter pattern is the validated SETS extrapolation of
# spike_large_shapes.py (which regenerates all four shipped sets exactly):
#   n = [12]*notes, B = [49]*notes, nprime = 3*notes + 2,
#   alpha = ceil(sqrt(2401*notes + 64*nbin))   (witness-layout l2 law),
#   Bprime affine in notes (slope from the shipped shape1/shape2 values).
# m1 follows the invariant the shipped sets exhibit: m1 equals the full
# witness length nbin + 12*notes (the lin prover's s1 is the whole caller
# witness; Es/Ps index into it). At the native nbin = notes + 6 that is
# the familiar 13*notes + 6; at the tier's carry-corrected nbin it is
# 13*notes + 14 = 92. (The spike's headline table used m1 = 84 from the
# uncorrected law; its own caveat -- "witness-bound growth may cost
# another kmsis step" -- is exactly this correction.)
# The one deliberate deviation from the spike's headline table: nbin is the
# CARRY-CORRECTED notes + 14, not notes + 6. The tier relation widens the
# balance-row carry to K = 6 (alphabet [-64, 63], 7 carry polys + 7 shifted),
# so the binary witness count is notes amount polys + 14 carry polys. The
# spike showed the corrected nbin moves none of the headline generator
# outputs at printed precision (checked at 34 notes); alpha itself moves
# with nbin: ceil(sqrt(2401*6 + 64*20)) = 126 here, vs 124 at nbin = 12.
#
# pinv in the tail is redc(12289^-1 mod q) for THIS set's generated q --
# the canonical derivation, matching shape3/mixed exactly.
#
# Security figures are the generator's INTERNAL delta model (KAPPA = 192,
# target delta_0f(620), the F2 settings) -- not an independent confirmation.
# The published-estimator run for this set is still owed.
#
# Run from tools/paramgen/:  python3 gen_tier6.py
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
NOTES = 6
NBIN = NOTES + 14  # carry-corrected (K = 6), see header comment
NAME = "_tier6_param"
PREFIX = "tier6_param"

B1 = SETS["shape1"]["Bprime"]
SLOPE = SETS["shape2"]["Bprime"] - B1


def alpha_of(notes, nbin):
    return math.ceil(math.sqrt(2401 * notes + 64 * nbin))


def build_params():
    return dict(
        name=NAME, log2q=43, d=64,
        m1=NBIN + 12 * NOTES, alpha=alpha_of(NOTES, NBIN), l=0,
        nbin=NBIN, n=[12] * NOTES, B=[49] * NOTES,
        nprime=3 * NOTES + 2, Bprime=B1 + (NOTES - 1) * SLOPE,
    )


def build_tail(q):
    pinv_raw = pow(12289, -1, q)
    if pinv_raw > (q - 1) // 2:
        pinv_val, pinv_neg = q - pinv_raw, 1
    else:
        pinv_val, pinv_neg = pinv_raw, 0
    m1 = NBIN + 12 * NOTES
    ps = ", ".join(str(i) for i in range(NBIN))
    es_rows = []
    for i in range(NOTES):
        row = ", ".join(str(NBIN + 12 * i + k) for k in range(12))
        es_rows.append(
            f"static const unsigned int {PREFIX}_Es{i}[12] = {{{row}}};")
    es_list = ", ".join(f"{PREFIX}_Es{i}" for i in range(NOTES))
    es_nrows = ", ".join("12" for _ in range(NOTES))
    s1 = ", ".join(str(i) for i in range(m1))
    lines = [
        "",
        f"static const unsigned int {PREFIX}_Ps[{NBIN}] = {{{ps}}};",
        *es_rows,
        f"static const unsigned int *{PREFIX}_Es[{NOTES}] = {{ {es_list}, }};",
        f"static const unsigned int {PREFIX}_Es_nrows[{NOTES}] = {{{es_nrows}}};",
        "",
        f"static const limb_t {PREFIX}_p_limbs[] = {{12289UL}};",
        f"static const int_t {PREFIX}_p = {{{{(limb_t *){PREFIX}_p_limbs, 1, 0}}}};",
        f"static const limb_t {PREFIX}_pinv_limbs[] = {{{pinv_val}UL}};",
        f"static const int_t {PREFIX}_pinv = {{{{(limb_t *){PREFIX}_pinv_limbs, 1, {pinv_neg}}}}};",
        f"static const unsigned int {PREFIX}_s1_indices[{m1}] = {{{s1}}};",
        f"static const lin_params_t {PREFIX} = {{{{ {NAME}, 64, {PREFIX}_p, "
        f"{PREFIX}_pinv, 1, {PREFIX}_s1_indices, {m1}, NULL, 0,  {PREFIX}_Ps, "
        f"{NBIN}, {PREFIX}_Es, {PREFIX}_Es_nrows, NULL, NULL }}}};",
        "",
    ]
    return "\n".join(lines)


def main():
    params = build_params()
    body = generate(params, KAPPA=KAPPA, TARGET_DELTA=TARGET)
    m = re.search(r"// modulus q = (\d+)", body)
    assert m, "generated header has no modulus line"
    q = int(m.group(1))
    tail = build_tail(q)
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "tails", "tier6.tail"), "w") as f:
        f.write(tail)
    out = os.path.join(here, "..", "..", "src", "CompactPQ", "tier6_param.h")
    with open(out, "w") as f:
        f.write(body + tail)
    for line in body.splitlines():
        if re.search(r"modulus q|MSIS dimension|root hermite|MLWE dimension|"
                     r"s1: m1|s2: m2|binary: yes|Proof size|~ .* KiB", line):
            print(line)


if __name__ == "__main__":
    main()
