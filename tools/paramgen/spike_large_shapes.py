# Design-spike experiment (2026-11-24): paramgen scaling for multi-output
# CompactPQ shapes. NOT part of the shipped generator; nothing here is a
# parameter set anyone should deploy. It extrapolates the SETS pattern of
# lnp_tbox.py to larger note counts and reports what the authors' own
# generator logic (KAPPA=192, target delta_0f(620), the F2 settings) yields:
#   m1 = 13*notes + 6                       (19/32/45/58 at notes 1..4)
#   nbin = notes + 6, nprime = 3*notes + 2, n = [12]*notes, B = [49]*notes
#   alpha = ceil(sqrt(2401*notes + 64*nbin))
#       -- s1 l2 bound from the witness layout: per note a mask vector with
#          joint l2^2 <= 49^2 = 2401, plus nbin binary polys with l2^2 <= 64
#          each. Reproduces the shipped alphas 54/73/89/102 exactly.
#   Bprime affine in notes: Bprime(n) = Bprime(1) + (n-1)*slope, slope from
#       the shipped sets (increments agree to ~21 significant digits:
#       20382.341280820245748...). Reproduces shape3/mixed to ~1e-18
#       relative -- the shipped strings are themselves recovered values.
# All security figures are the generator's INTERNAL delta model -- the same
# model that produced the shipped sets' stated levels. They are not an
# independent confirmation (the published Lattice Estimator run is owed).
import functools
import math
import re
import sys

sys.path.insert(0, ".")
from mpmath import mpf  # noqa: E402
import lnp_tbox  # noqa: E402
from lnp_tbox import SETS, generate  # noqa: E402
from estimator_delta import delta_0f  # noqa: E402

# The MLWE dimension search inside generate() probes the same (nu, k, d, q)
# tuples for every set sharing a log2q; cache them across the whole spike
# (one get_delta_mlwe call is ~10 s of mpmath). Semantics unchanged.
lnp_tbox._delta_mlwe = functools.lru_cache(maxsize=None)(lnp_tbox._delta_mlwe)

KAPPA = 192
TARGET = delta_0f(620)

B1 = SETS["shape1"]["Bprime"]
SLOPE = SETS["shape2"]["Bprime"] - B1


def alpha_of(notes, nbin):
    return math.ceil(math.sqrt(2401 * notes + 64 * nbin))


def params_for(notes, log2q, nbin=None):
    if nbin is None:
        nbin = notes + 6
    return dict(
        name=f"_spike{notes}_param", log2q=log2q, d=64,
        m1=13 * notes + 6, alpha=alpha_of(notes, nbin), l=0,
        nbin=nbin, n=[12] * notes, B=[49] * notes,
        nprime=3 * notes + 2, Bprime=B1 + (notes - 1) * SLOPE,
    )


FIELDS = {
    "q": r"// modulus q = (\d+)",
    "m1": r"// s1: m1 = (\d+)",
    "m2": r"// s2: m2 = (\d+)",
    "kmsis": r"// MSIS dimension: (\d+)",
    "d_msis": r"// MSIS root hermite factor: ([\d.]+)",
    "kmlwe": r"// MLWE dimension: (\d+)",
    "d_mlwe": r"// MLWE root hermite factor: ([\d.]+)",
    "proof_kib": r"// ~ ([\d.]+) KiB",
}


def parse(header):
    out = {}
    for k, pat in FIELDS.items():
        m = re.search(pat, header)
        out[k] = m.group(1) if m else None
    return out


def run(params):
    """Return parsed header fields, or the SystemExit code from err()."""
    try:
        header = generate(params, KAPPA=KAPPA, TARGET_DELTA=TARGET)
    except SystemExit as e:
        return {"error": f"generate() exited: {e.code}"}
    return parse(header)


def main():
    # ---- validation of the extrapolations against the shipped sets
    for n, key in ((1, "shape1"), (2, "shape2"), (3, "shape3"), (4, "mixed")):
        s = SETS[key]
        assert alpha_of(n, n + 6) == s["alpha"], (n, alpha_of(n, n + 6), s["alpha"])
        bp = B1 + (n - 1) * SLOPE
        # shipped Bprime strings are recovered values; the affine law holds
        # to ~1e-18 relative (last-digit rounding in the recovery)
        assert abs(bp - s["Bprime"]) / s["Bprime"] < 1e-12, (n, bp, s["Bprime"])
        p = params_for(n, s["log2q"])
        for k in ("m1", "nbin", "nprime", "n", "B"):
            assert p[k] == s[k], (n, k, p[k], s[k])
    print("extrapolation checks: alpha/Bprime/m1/nbin/nprime reproduce all "
          "four shipped sets exactly", flush=True)

    # ---- validation run: regenerate the shipped sets at the F2 targets
    anchors = {  # from the regenerated headers in src/CompactPQ/
        "shape1": dict(m2="78", kmsis="24", d_msis="1.0028803", kmlwe="41",
                       d_mlwe="1.0028917", proof_kib="23.554688"),
        "shape2": dict(m2="78", kmsis="24", d_msis="1.0029067", kmlwe="41",
                       d_mlwe="1.0028917", proof_kib="25.929688"),
        "shape3": dict(m2="81", kmsis="26", d_msis="1.0028683", kmlwe="42",
                       d_mlwe="1.0028883", proof_kib="28.964844"),
        "mixed": dict(m2="81", kmsis="26", d_msis="1.0028886", kmlwe="42",
                      d_mlwe="1.0028883", proof_kib="31.261719"),
    }
    for key, anchor in anchors.items():
        got = run(SETS[key])
        ok = all(got.get(k) == v for k, v in anchor.items())
        print(f"validate {key}: {'MATCH' if ok else 'MISMATCH'} {got}", flush=True)
        sys.stdout.flush()

    # ---- large counts: smallest log2q in 43..46 that generates cleanly
    for notes in (6, 10, 18, 34):
        for log2q in (43, 44, 45, 46):
            got = run(params_for(notes, log2q))
            if "error" not in got:
                print(f"notes={notes} log2q={log2q}: {got}", flush=True)
                break
            print(f"notes={notes} log2q={log2q}: {got['error']}", flush=True)
            sys.stdout.flush()
        sys.stdout.flush()

    # ---- 34 notes with the carry-corrected nbin (notes + 14, see doc)
    for log2q in (43, 44, 45, 46):
        got = run(params_for(34, log2q, nbin=34 + 14))
        if "error" not in got:
            print(f"notes=34 nbin=48 log2q={log2q}: {got}", flush=True)
            break
        print(f"notes=34 nbin=48 log2q={log2q}: {got['error']}", flush=True)
        sys.stdout.flush()


if __name__ == "__main__":
    main()
