# Published Lattice Estimator run for every compact-PQ parameter set.
#
# Run with SageMath and malb/lattice-estimator on PYTHONPATH:
#   sage -python tools/paramgen/estimator/compact_pq_estimator.py [rough|full] [only-name]
#
# Instances are read from the shipped headers' own comment blocks
# (src/CompactPQ/*_param*.h), so the run cannot drift from what ships:
#   "knowledge-sound ... under MSIS(k, M, 2^b)"  -> SIS(n = k*d rows, m = M*d cols, q, ||.||_2 <= 2^b)
#   "simulatable under MLWE(s, e, [-1,1])"      -> LWE(n = s*d, m = e*d, q, Xs = Xe = U{-1,0,1})
#     (s + e = m2: the whole ABDLOP randomness s2 is uniform in [-1,1]; the
#      estimator is also run with unlimited samples, the generator's own model.)
# Plus the outer amount commitment (3 x 13 over Z_12289[X]/(X^64+1)):
#   binding: SIS(192 rows, 832 cols, 12289, ||.||_2 <= sqrt(64 + (2B)^2)) for mask bound B
#   hiding:  knapsack-LWE of the 12 mask polys -> LWE(n = 576, m = 192, U{-2..2})
import os, re, sys, json, glob

from sage.all import oo, sqrt, log, RR
from estimator import SIS, LWE, ND, RC

D = 64
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
mode = sys.argv[1] if len(sys.argv) > 1 else "rough"
only = sys.argv[2] if len(sys.argv) > 2 else None


def header_instances():
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "src", "CompactPQ", "*_param*.h"))):
        text = open(path).read()
        name = os.path.basename(path).split("_param")[0]
        q = int(re.search(r"modulus q = (\d+)", text).group(1))
        k, M, b = re.search(r"under MSIS\((\d+),(\d+),2\^\(([\d.]+)\)\)", text).groups()
        s, e = re.search(r"simulatable under MLWE\((\d+),(\d+),\[-1,1\]\)", text).groups()
        rhf_sis = float(re.search(r"MSIS root hermite factor: ([\d.]+)", text).group(1))
        rhf_lwe = float(re.search(r"MLWE root hermite factor: ([\d.]+)", text).group(1))
        out.append(dict(name=name, q=q, kmsis=int(k), M=int(M), log2B=float(b),
                        s=int(s), e=int(e), rhf_sis=rhf_sis, rhf_lwe=rhf_lwe))
    return out


def best(res, skip=()):
    """(rop log2, attack, beta) of the cheapest attack in an estimator result dict."""
    rows = []
    for attack, cost in res.items():
        if attack in skip:
            continue
        try:
            rop = float(log(cost["rop"], 2))
        except Exception:
            continue
        rows.append((rop, attack, int(cost.get("beta", 0) or 0)))
    rows.sort()
    return rows[0] if rows else (float("nan"), "none", 0)


def run_sis(params):
    if mode == "full":
        return SIS.estimate(params, red_cost_model=RC.MATZOV)
    return SIS.estimate.rough(params)


def run_lwe(params):
    if mode == "full":
        # bdd_mitm_hybrid / arora-gb / bkw are hopeless at these dimensions and
        # can run for hours; usvp, bdd, dual and dual_hybrid decide the level.
        return LWE.estimate(params, red_cost_model=RC.MATZOV,
                            deny_list=("arora-gb", "bkw", "bdd_mitm_hybrid"))
    return LWE.estimate.rough(params)


results = []


def record(group, label, kind, res, extra=None, skip=()):
    rop, attack, beta = best(res, skip)
    row = dict(group=group, label=label, kind=kind, mode=mode, attack=attack,
               log2_rop=round(rop, 1), beta=beta,
               core_svp_classical=round(0.292 * beta, 1) if beta else None,
               core_svp_quantum=round(0.265 * beta, 1) if beta else None)
    if extra:
        row.update(extra)
    for attack in skip:
        if attack in res:
            row[attack + "_log2_rop"] = round(float(log(res[attack]["rop"], 2)), 1)
    results.append(row)
    print(json.dumps(row), flush=True)


for inst in header_instances():
    if only and inst["name"] != only:
        continue
    q = inst["q"]
    sis = SIS.Parameters(n=inst["kmsis"] * D, q=q, length_bound=RR(2) ** inst["log2B"],
                         m=inst["M"] * D, norm=2, tag=inst["name"] + "-msis")
    record("proof", inst["name"], "MSIS knowledge soundness", run_sis(sis),
           dict(instance=f"MSIS({inst['kmsis']},{inst['M']},2^{inst['log2B']})", header_rhf=inst["rhf_sis"]))
    for samples, tag in ((inst["e"] * D, "deployed samples"), (oo, "unlimited samples")):
        lwe = LWE.Parameters(n=inst["s"] * D, q=q, Xs=ND.Uniform(-1, 1), Xe=ND.Uniform(-1, 1),
                             m=samples, tag=inst["name"] + "-mlwe")
        # With unlimited samples a ternary error is linearisable (Arora-GB); the
        # deployed instance has only e*d samples, so that row reports Arora-GB
        # separately as a model artefact and ranks the lattice attacks.
        record("proof", inst["name"], f"MLWE zero-knowledge ({tag})", run_lwe(lwe),
               dict(instance=f"MLWE({inst['s']},{inst['e']},[-1,1])", header_rhf=inst["rhf_lwe"]),
               skip=("arora-gb",) if samples is oo else ())

if not only or only == "commitment":
    for B in (49, 45, 43):
        bound = sqrt(RR(64 + (2 * B) ** 2))
        sis = SIS.Parameters(n=192, q=12289, length_bound=bound, m=832, norm=2, tag=f"commit-B{B}")
        record("commitment", f"binding B={B}", "MSIS amount-commitment binding", run_sis(sis),
               dict(instance=f"SIS(192,832,12289,l2<={float(bound):.2f})"))
    lwe = LWE.Parameters(n=576, q=12289, Xs=ND.Uniform(-2, 2), Xe=ND.Uniform(-2, 2), m=192, tag="commit-hiding")
    record("commitment", "hiding", "knapsack-LWE amount-commitment hiding", run_lwe(lwe),
           dict(instance="LWE(576,192,12289,U{-2..2})"))

out = os.path.join(os.path.dirname(__file__), f"results_{mode}.json")
if not only:
    with open(out, "w") as f:
        json.dump(results, f, indent=1)
    print("wrote", out)
