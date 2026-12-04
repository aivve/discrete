# The modular-lift condition for the compact relation (independent review
# F1, 2026-11-27).
#
# The relation A*w + t = 0 holds mod p = 12289. LaZer proves it mod q via
# the approximate-infinity (z4) proof that s4 = pinv*(A*w + t) mod q is
# short. That implies the mod-p relation only if the congruence
# A*w + t = p*s4 (mod q) lifts to an equality over the integers, i.e. if,
# for every extractable s4 and every witness that passes the other proofs,
#
#     p * ||s4||_inf + max|A*w + t| < q.
#
# The extracted ||s4||_inf is bounded two ways. The coordinate argument the
# review used gives 2*Bz4 + 1 (two accepting responses differ by at most
# 2*Bz4). The generator's own approximate-infinity statement gives the l2
# bound psi * Bprime. The check takes the larger.
#
# max|A*w + t| is bounded per coefficient by M = (p-1)*(64 + 49*sqrt(768) + 1):
# matrix and statement entries are integer representatives below p in
# magnitude, the amount polynomial is binary (l1 <= 64), and the 12 mask
# polynomials have l2 <= 49 over 768 coefficients (l1 <= 49*sqrt(768)).
# The balance and terminal rows are far smaller (|.| < 2^9).
#
# The same M bounds the honest s4: it is nonzero only on the 3 commitment
# rows per note (balance and terminal rows hold exactly over the integers),
# each coefficient at most M/p, so ||s4||_2 <= (M/p) * sqrt(192 * notes).
# That is the rigorous Bprime the tier generator now uses instead of an
# extrapolation.
import math
import re

P = 12289
M_AWT = (P - 1) * (64 + 49 * math.sqrt(768) + 1)


def honest_bprime(notes):
    return math.ceil(M_AWT / P * math.sqrt(192 * notes))


def lift_ratio(q, bz4, psi, bprime):
    """Left side over q; the condition holds iff the result is < 1."""
    s4 = max(2 * bz4 + 1, psi * bprime)
    return (P * s4 + M_AWT) / q


def check_body(name, body):
    q = int(re.search(r"// modulus q = (\d+)", body).group(1))
    bz4 = int(re.search(r"_Bz4_limbs\[\] = \{(\d+)UL", body).group(1))
    m = re.search(r"approximate infinity: yes \(psi: ([\d.e+]+), dimension: \d+, bound: ([\d.e+]+)\)", body)
    psi, bprime = float(m.group(1)), float(m.group(2))
    r = lift_ratio(q, bz4, psi, bprime)
    if not r < 1:
        raise SystemExit(f"{name}: lift condition FAILS: p*max(2*Bz4+1, psi*Bprime) + max|Aw+t| = {r:.3f} * q")
    return r


if __name__ == "__main__":
    import glob
    import os
    import sys
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
    paths = sys.argv[1:] or sorted(glob.glob(os.path.join(root, "src", "CompactPQ", "*_param*.h")))
    for path in paths:
        name = os.path.basename(path)
        print(f"{name}: lift ratio {check_body(name, open(path).read()):.3f} (< 1 required)")
