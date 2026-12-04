# Regenerates the native shape1 / shape2 parameter headers after the
# pinv fix (see docs/COMPACT-PQ-HARDENING.md, "Shape1 production-mask
# fix"): the Stage-1 regeneration produced new tbox bodies (new primes
# q) but the hand-written lin_params tails were carried over from the
# September package, whose pinv values are 12289^-1 modulo the
# SEPTEMBER primes. With a stale pinv the tbox lift scales every s4
# coefficient by C = redc(pinv_stale * 12289 mod q) -- -282575 for
# shape1, -17807 for shape2 -- while the generated approx-inf bound
# (Bprime -> stdev4 -> Bz4) models C = 1. Honest shape1 proofs under
# production masks then exceed Bz4 and are rejected.
#
# This script follows the gen_tier6.py pattern exactly:
#   * body  = lnp_tbox.generate() at KAPPA = 192, TARGET = delta_0f(620)
#             (the F2 settings), asserted byte-for-byte against the
#             in-tree body -- the fix must not move the body at all;
#   * tail  = built programmatically, with pinv = redc(12289^-1 mod q)
#             for THIS set's generated q (the canonical derivation,
#             matching shape3/mixed and the tier generators).
#
# Writes src/CompactPQ/<set>_param.h and tools/paramgen/tails/<set>.tail.
# Run from tools/paramgen/:  python3 gen_natives.py [shape1|shape2|all]
#
# Slice note (2026-11-24): only the shape1 header was shipped from this
# script in the fix slice -- the slice's acceptance criteria freeze the
# other native sets byte-for-byte. The shape2 regeneration was produced
# and measured here (body byte-identical; pinv corrected; harness case 3
# proof size 25647 -> 25659, the +12 B is the z4/hint length response)
# and deliberately NOT shipped; shape2's stale pinv (C = -17807, ~4.9x
# margin on the binding check under production masks) is recorded in
# the hardening doc as a known defect to correct before activation.
# Running this script with "shape2" applies that correction.
#
# Follow-up slice (2026-11-24, later the same day): the shape2
# correction WAS shipped -- pinv 113807371685 -> 867154910658, header
# diff tail-only, body byte-identical; build.sh case-3 pin moved to
# 25659 and mixed_vectors.h regenerated (only the five 2-note
# entries moved). See docs/COMPACT-PQ-HARDENING.md.
import functools
import os
import re
import sys

sys.path.insert(0, ".")
import lnp_tbox  # noqa: E402
from lift_check import check_body  # noqa: E402
from lnp_tbox import SETS, generate  # noqa: E402
from estimator_delta import delta_0f  # noqa: E402

lnp_tbox._delta_mlwe = functools.lru_cache(maxsize=None)(lnp_tbox._delta_mlwe)

KAPPA = 192
TARGET = delta_0f(620)


def build_tail(prefix, name, q, m1, nbin, notes):
    pinv_raw = pow(12289, -1, q)
    if pinv_raw > (q - 1) // 2:
        pinv_val, pinv_neg = q - pinv_raw, 1
    else:
        pinv_val, pinv_neg = pinv_raw, 0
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
        f"static const lin_params_t {prefix} = {{{{ {name}, 64, {prefix}_p, "
        f"{prefix}_pinv, 1, {prefix}_s1_indices, {m1}, NULL, 0,  {prefix}_Ps, "
        f"{nbin}, {prefix}_Es, {prefix}_Es_nrows, NULL, NULL }}}};",
        "",
    ]
    return "\n".join(lines)


def regen(which):
    params = dict(SETS[which])
    name = params["name"]            # e.g. _shape1_param
    prefix = which + "_param"        # e.g. shape1_param
    here = os.path.dirname(os.path.abspath(__file__))
    header_path = os.path.join(here, "..", "..", "src", "CompactPQ",
                               prefix + ".h")
    with open(header_path) as f:
        current = f.read()
    marker = f"\nstatic const unsigned int {prefix}_Ps["
    idx = current.index(marker)
    current_body, current_tail = current[:idx], current[idx:]

    body = generate(params, KAPPA=KAPPA, TARGET_DELTA=TARGET)
    if body != current_body:
        print(f"{which}: GENERATED BODY != IN-TREE BODY -- aborting, "
              f"no files written", file=sys.stderr)
        for i, (a, b) in enumerate(zip(body.splitlines(),
                                       current_body.splitlines())):
            if a != b:
                print(f"first diff at line {i}:\n  gen: {a}\n  cur: {b}",
                      file=sys.stderr)
                break
        sys.exit(1)
    check_body(which, body)  # modular-lift condition (lift_check.py)
    m = re.search(r"// modulus q = (\d+)", body)
    q = int(m.group(1))
    tail = build_tail(prefix, name, q, params["m1"], params["nbin"],
                      len(params["n"]))
    if tail == current_tail:
        print(f"{which}: tail already correct (pinv matches q={q}); "
              f"header unchanged")
        return
    with open(os.path.join(here, "tails", which + ".tail"), "w") as f:
        f.write(tail)
    with open(header_path, "w") as f:
        f.write(body + tail)
    # report the pinv change
    old = re.search(r"_pinv_limbs\[\] = \{(\d+)UL\}", current_tail)
    new = re.search(r"_pinv_limbs\[\] = \{(\d+)UL\}", tail)
    print(f"{which}: body reproduced byte-for-byte; q={q}; "
          f"pinv {old.group(1)} -> {new.group(1)} "
          f"(redc(12289^-1 mod q))")


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    for s in (["shape1", "shape2"] if which == "all" else [which]):
        regen(s)
