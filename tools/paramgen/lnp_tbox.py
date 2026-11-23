# Faithful Python port of Lazer's scripts/lnp-tbox-codegen.sage +
# scripts/codegen.sage (parameter search and C header emission for the
# LNP22 ABDLOP "tbox" proof system), with two deliberate changes:
#   * KAPPA and the root-Hermite target are parameters (the original
#     hard-codes KAPPA = 128 and DELTA128 = 1.0044).
#   * get_delta_mlwe comes from estimator_delta.py (a port of the vendored
#     LWE estimator's delta_0 paths), validated against the shipped
#     Compact PQ parameter sets.
# Sage-isms replaced: is_prime/divisors -> sympy, Mod(a,p) inverse -> pow,
# load(params) -> a plain dict.
import sys
import mpmath as mp
from mpmath import mpf, nstr
from sympy import isprime, divisors as sympy_divisors

from estimator_delta import get_delta_mlwe as _delta_mlwe, delta_0f

mp.mp.prec = 512
prec = 8

# constants (codegen.sage / lnp-tbox-codegen.sage)
L = 2
T = mpf("1.64")
NADDS = 128
NBITS = 50  # codegen.sage nbit


def err(x):
    print(f"error: {x}", file=sys.stderr)
    sys.exit(1)


def is_prime(n):
    return isprime(int(n))


def divisors(n):
    return sympy_divisors(int(n))


def ceil(x):
    return int(mp.ceil(x))


def floor(x):
    return int(mp.floor(x))


def redc(z, p):
    z = int(int(z) % int(p))
    if z > (p - 1) / 2:
        z = z - p
    if z < -(p - 1) / 2:
        z = z + p
    return z


def int2limbs(z, nlimbs=-1):
    z = int(z)
    if z == 0:
        lst = [0]
        neg = 0
        if nlimbs != -1:
            while len(lst) < nlimbs:
                lst += [0]
        arr = "{" + ", ".join(f"{x}UL" for x in lst) + "}"
        return arr, len(lst), neg
    if z < 0:
        z = -z
        neg = 1
    else:
        neg = 0
    lst = []
    while z != 0:
        q, r = divmod(z, 2 ** 64)
        lst = lst + [r]
        z = q
    if nlimbs != -1:
        assert nlimbs > 0 and nlimbs >= len(lst)
        while len(lst) < nlimbs:
            lst += [0]
    arr = "{" + ", ".join(f"{x}UL" for x in lst) + "}"
    return arr, len(lst), neg


def int_t(name, val, nlimbs=-1):
    limbs, nlimbs_out, neg = int2limbs(val, nlimbs)
    out = f"static const limb_t {name}_limbs[] = {limbs};\n"
    out += f"static const int_t {name} = {{{{(limb_t *){name}_limbs, {nlimbs_out}, {neg}}}}};"
    return out


def intlist2intarray(lst):
    return str([int(x) for x in lst]).replace('[', '{').replace(']', '}')


def strlist2ptrarray(lst):
    return str(lst).replace('[', '{').replace(']', '}').replace("'", "")


def moduli_list(nbit, d, prodmin):
    l = []
    l2 = []
    l3 = []
    prod = 1
    cand = floor((2 ** nbit - 2) / (2 * d)) * (2 * d) + 1
    while prod < prodmin:
        assert cand > 2
        if is_prime(cand):
            prime = cand
            l = l + [prime]
            l3 = l3 + [redc(pow(prod, -1, prime), prime)]
            prod *= prime
            l2 = l2 + [floor(mp.log(prod - 1, 2))]
        cand -= 2 * d
    return l, l2, l3


def min_P(d, q, nadds):
    return (q - 1) ** 2 * d * nadds + 1


def round_stdev(stdev):
    log2stdev = mp.log(stdev / mpf("1.55"), 2)
    lo = mpf("1.55") * 2 ** mp.floor(log2stdev)
    hi = mpf("1.55") * 2 ** mp.ceil(log2stdev)
    if stdev - lo <= hi - stdev:
        return lo
    else:
        return hi


def std_gamma2M(gamma, KAPPA):
    x = mp.sqrt(mpf(2 * (KAPPA + 1)) / mp.log(mp.e, 2))
    return mp.exp(x * 1 / gamma + 1 / (2 * gamma ** 2))


def bim_gamma2M(gamma):
    return mp.exp(mpf(1) / mpf(2 * gamma ** 2))


def get_delta_msis(beta, n, d, q):
    log2q = mp.log(q, 2)
    log2beta = mp.log(beta, 2)
    return mpf(2) ** (log2beta ** 2 / mpf(4 * n * d * log2q))


def generate(params, KAPPA=128, TARGET_DELTA=mpf("1.0044")):
    name = params["name"]
    log2q = params["log2q"]
    d = params["d"]
    m1 = params["m1"]
    alpha = mpf(params["alpha"])
    l = params.get("l", 0)
    nbin = params.get("nbin", 0)
    n = params.get("n", [])
    B = [mpf(x) for x in params.get("B", [])]
    nprime = params.get("nprime", 0)
    Bprime_in = params.get("Bprime", 0)

    rejs1, rejs2, rejs3, rejs4 = 1, 2, 2, 2
    gamma1, gamma2, gamma3, gamma4 = mpf(14), mpf(1), mpf(5), mpf(5)

    if "log2q1" in params:
        if params["log2q1"] >= log2q:
            err("log(q1) > log(q)")
        n_div = 2
        log2q1_ = params["log2q1"]
    else:
        n_div = 1
        log2q1_ = log2q

    Z = len(B)
    nex = sum(n) + nbin + Z
    alpha3 = mp.sqrt(sum([x ** 2 for x in B]) + (nbin + Z) * d)

    approx_proof = 0
    alpha4 = mpf(1)
    Bprime = mpf(0)
    if nprime > 0 and Bprime_in > 0:
        approx_proof = 1
        Bprime = mpf(Bprime_in)
        alpha4 = Bprime
    elif nprime != 0 or Bprime_in != 0:
        err("Invalid approximate proof params")

    lmbda = 2 * ceil(KAPPA / (2 * log2q1_))

    D = 0
    gamma = mpf(0)

    if d == 64 and L == 2 and log2q1_ >= 4:
        omega = 8
        eta = 140
        Csize = 2 ** 129
    elif d == 128 and L == 2 and log2q1_ >= 4:
        omega = 2
        eta = 59
        Csize = 2 ** 147
    else:
        err("challenge space undefined")
    omega_bits = ceil(mp.log(2 * omega + 1, 2))

    stdev1 = gamma1 * mpf(eta) * mp.sqrt(alpha ** 2 + Z * d)
    stdev3 = gamma3 * mp.sqrt(337) * alpha3
    stdev4 = gamma4 * mp.sqrt(337) * alpha4

    stdev1 = round_stdev(stdev1)
    gamma1 = stdev1 / (mpf(eta) * mp.sqrt(alpha ** 2 + Z * d))
    stdev3 = round_stdev(stdev3)
    gamma3 = stdev3 / (mp.sqrt(337) * alpha3)
    stdev4 = round_stdev(stdev4)
    gamma4 = stdev4 / (mp.sqrt(337) * alpha4)

    nu = 1
    # ---- MLWE dimension: smallest hard kmlwe (codegen binary search)
    easy_mlwe_dim = 0
    hard_mlwe_dim = 64
    while True:
        delta_mlwe = _delta_mlwe(nu, hard_mlwe_dim, d, 2 ** log2q)
        if delta_mlwe <= TARGET_DELTA:
            break
        easy_mlwe_dim = hard_mlwe_dim
        hard_mlwe_dim *= 2
        if hard_mlwe_dim > 4096:
            err("MLWE search infeasible")
    while True:
        kmlwe = (easy_mlwe_dim + hard_mlwe_dim) / 2
        delta_mlwe = _delta_mlwe(nu, kmlwe, d, 2 ** log2q)
        if delta_mlwe <= TARGET_DELTA:
            hard_mlwe_dim = kmlwe
        else:
            easy_mlwe_dim = kmlwe
        if hard_mlwe_dim == easy_mlwe_dim + 1:
            kmlwe = hard_mlwe_dim
            break
    kmlwe = int(kmlwe)

    # ---- bounds (closures over mutable state, as in the sage script)
    state = {"stdev2": mpf(0), "m2": 0, "D": D, "kmsis": 0, "gamma": gamma}

    def Bound_():
        return (state["stdev2"] * mp.sqrt(2 * state["m2"] * d)
                + mpf(eta) * 2 ** (state["D"] - 1) * mp.sqrt(state["kmsis"] * d)
                + (state["gamma"] * mp.sqrt(state["kmsis"] * d)) / mpf(2))

    def Bound1():
        return mpf(2) * stdev1 * mp.sqrt(2 * (m1 + Z) * d)

    def Bound2():
        return mpf(2) * Bound_()

    def Bound():
        return 4 * mpf(eta) * mp.sqrt(Bound1() ** 2 + Bound2() ** 2)

    # ---- MSIS dimension
    kmsis = 0
    while True:
        kmsis += 1
        if kmsis > 512:
            err("MSIS search infeasible at this log2q (Bound() >= 2^log2q)")
        m2 = kmlwe + kmsis + l + lmbda // 2 + 256 // d + 1 + approx_proof * (256 // d) + 1
        state["m2"] = m2
        state["kmsis"] = kmsis
        stdev2 = gamma2 * mpf(eta) * mpf(nu) * mp.sqrt(m2 * d)
        stdev2 = round_stdev(stdev2)
        gamma2 = stdev2 / (mpf(eta) * mpf(nu) * mp.sqrt(m2 * d))
        state["stdev2"] = stdev2
        if get_delta_msis(Bound(), kmsis, d, 2 ** log2q) < TARGET_DELTA and Bound() < 2 ** log2q:
            break

    # ---- compression gamma: largest power-of-two range value still hard
    gamma = mpf(2) ** log2q
    while True:
        gamma /= 2
        state["gamma"] = gamma
        if get_delta_msis(Bound(), kmsis, d, 2 ** log2q) < TARGET_DELTA and Bound() < 2 ** log2q:
            break

    # ---- exact q and gamma as a divisor of q-1
    done = False
    q1 = ceil((2 ** log2q1_) / (4 * L)) * 4 * L + 2 * L + 1
    q1 -= 4 * L
    q = None
    q2 = None
    while not done:
        q1 += 4 * L
        while not is_prime(q1):
            q1 += 4 * L
        if n_div == 1:
            q = q1
        else:
            q2 = ceil((2 ** log2q) / (4 * L * q1)) * 4 * L + 2 * L + 1
            while not is_prime(q2):
                q2 += 4 * L
            q = q1 * q2
        for i in divisors(q - 1):
            if gamma * 4 / 5 < i and i <= gamma and i % 2 == 0:
                gamma = mpf(i)
                state["gamma"] = gamma
                done = True
    m = (q - 1) // int(gamma)

    # ---- largest D still hard
    D = log2q
    while True:
        D -= 1
        state["D"] = D
        if (get_delta_msis(Bound(), kmsis, d, q) < TARGET_DELTA
                and Bound() < 2 ** log2q
                and 2 ** (D - 1) * omega * d < gamma):
            break

    delta_mlwe = _delta_mlwe(nu, kmlwe, d, q)

    M1 = std_gamma2M(gamma1, KAPPA)
    M2 = bim_gamma2M(gamma2)
    M3 = bim_gamma2M(gamma3)
    M4 = bim_gamma2M(gamma4)
    rate = M1 * M2 * M3 * ((1 - approx_proof) + approx_proof * M4)

    nonshort_bits = kmsis * d * (ceil(mp.log(q, 2)) - D) + \
        (l + 256 // d + 1 + approx_proof * (256 // d) + lmbda + 1) * d * ceil(mp.log(q, 2))
    challenge_bits = ceil(mp.log(2 * omega + 1, 2)) * d
    short_bits1 = (m1 + Z) * d * (ceil(mp.log(stdev1, 2) + mpf("2.5"))) + \
        (m2 - kmsis) * d * (ceil(mp.log(state["stdev2"], 2) + mpf("2.5")))
    short_bits2 = 256 * (ceil(mp.log(stdev3, 2) + mpf("2.5"))) + \
        approx_proof * 256 * (ceil(mp.log(stdev4, 2) + mpf("2.5")))
    hint_bits = mpf("2.25") * kmsis * d
    proof_bits = nonshort_bits + challenge_bits + short_bits1 + short_bits2 + hint_bits

    out = []
    pv = out.append
    pv("// auto-generated by lnp-tbox.sage.")
    pv("// ")
    if not ((m1 + Z) * d >= 5 * KAPPA and m2 * d >= 5 * KAPPA):
        err("protocol not complete")
    ecorr = 1 - 1 / (M1 * M2 * M3 * M4) + 2 ** (-127)
    pv(f"// protocol is statistically complete with correctness error >= 1 - 2^({floor(mp.log(1 - ecorr, 2))})")
    if not (kmlwe == m2 - kmsis - l - lmbda // 2 - 256 // d - approx_proof * (256 // d) - 2):
        err("protocol not simulatable")
    pv(f"// protocol is simulatable under MLWE({kmlwe},{kmsis + l + lmbda // 2 + 256 // d + approx_proof * (256 // d) + 2},[-{nu},{nu}])")
    t = mp.sqrt(1 - mp.log(2 ** (-KAPPA)) / mpf(128))
    Barp = mpf(2) * mp.sqrt(256 / 26) * t * stdev3
    psi = mpf(2) * gamma4 * mp.sqrt(377 * 2 * KAPPA)
    if not q >= 41 * nex * d * Barp:
        err("protocol not knowledge-sound: cannot use lemma 3.2.5")
    if not q > Barp ** 2 + Barp * mp.sqrt(nbin * d):
        err("protocol not knowledge-sound: binary coefficients")
    if not q > Barp ** 2 + Barp * mp.sqrt(d):
        err("protocol not knowledge-sound: theta binary")
    for i in range(len(B)):
        if not q > 3 * B[i] ** 2 + Barp ** 2:
            err("protocol not knowledge-sound: l2 bound")
    eknow = mpf(1) / mpf(2 * Csize) + mpf(q1) ** (mpf(-d) / mpf(L)) + mpf(q1) ** (mpf(-lmbda)) \
        + mpf(2) ** (-128) + mpf(2) ** (-256)
    pv(f"// protocol is knowledge-sound with knowledge error <= 2^({nstr(mp.ceil(mp.log(eknow, 2)), prec)}) under MSIS({kmsis},{m1 + m2},2^({nstr(mp.log(Bound(), 2), prec)}))")
    pv("// ")
    pv("// Ring")
    pv(f"// degree d = {d}")
    pv(f"// modulus q = {q}, log(q) ~ {nstr(mp.log(q, 2), prec)}")
    if n_div == 1:
        pv("// factors q = q1")
    pv("// ")
    pv("// Compression")
    pv(f"// D = {D}")
    pv(f"// gamma = {int(gamma)}, log(gamma) ~ {nstr(mp.log(gamma, 2), prec)}")
    pv("// ")
    pv("// Dimensions of secrets")
    pv(f"// s1: m1 = {m1}")
    pv(f"// m: l = {l}")
    pv(f"// s2: m2 = {m2}")
    pv("// ")
    pv("// Size of secrets")
    pv(f"// l2(s1) <= alpha = {nstr(alpha, prec)}")
    pv("// m unbounded")
    pv(f"// s2 uniform in [-nu,nu] = [{-nu},{nu}]")
    pv("// ")
    pv("// Norm proofs")
    pv(f"// binary: yes (dimension: {nbin})" if nbin > 0 else "// binary: no")
    if Z > 0:
        pv(f"// exact euclidean: yes (dimensions: {n}, bounds: [{', '.join(nstr(x, prec) for x in B)}])")
    else:
        pv("// exact euclidean: no")
    if approx_proof == 1:
        pv(f"// approximate infinity: yes (psi: {nstr(psi, prec)}, dimension: {nprime}, bound: {nstr(Bprime, prec)})")
    else:
        pv("// approximate infinity: no")
    pv("// ")
    pv("// Challenge space")
    pv(f"// c uniform in [-omega,omega] = [{-omega},{omega}], o(c)=c, sqrt(l1(o(c)*c)) <= eta = {eta}")
    pv("// ")
    pv("// Standard deviations")
    pv(f"// stdev1 = {nstr(stdev1, prec)}, log(stdev1/1.55) = {mp.log(stdev1 / mpf('1.55'), 2)}")
    pv(f"// stdev2 = {nstr(state['stdev2'], prec)}, log(stdev2/1.55) = {mp.log(state['stdev2'] / mpf('1.55'), 2)}")
    pv(f"// stdev3 = {nstr(stdev3, prec)}, log(stdev3/1.55) = {mp.log(stdev3 / mpf('1.55'), 2)}")
    if approx_proof == 1:
        pv(f"// stdev4 = {nstr(stdev4, prec)}, log(stdev4/1.55) = {mp.log(stdev4 / mpf('1.55'), 2)}")
    pv("// ")
    pv("// Repetition rate")
    pv(f"// M1 = {nstr(M1, prec)}")
    pv(f"// M2 = {nstr(M2, prec)}")
    pv(f"// M3 = {nstr(M3, prec)}")
    if approx_proof == 1:
        pv(f"// M4 = {nstr(M4, prec)}")
    pv(f"// total = {nstr(rate, prec)}")
    pv("// ")
    pv("// Security")
    pv(f"// MSIS dimension: {kmsis}")
    pv(f"// MSIS root hermite factor: {nstr(get_delta_msis(Bound(), kmsis, d, q), prec)}")
    pv(f"// MLWE dimension: {kmlwe}")
    pv(f"// MLWE root hermite factor: {nstr(mpf(delta_mlwe), prec)}")
    pv("// ")
    pv("// Proof size")
    pv(f"// ~ {nstr(proof_bits / (2 ** 13), prec)} KiB")
    pv("// ")

    log2stdev1 = int(mp.log(stdev1 / mpf("1.55"), 2))
    log2stdev2 = int(mp.log(state["stdev2"] / mpf("1.55"), 2))
    log2stdev3 = int(mp.log(stdev3 / mpf("1.55"), 2))
    log2stdev4 = int(mp.log(stdev4 / mpf("1.55"), 2))

    q_nlimbs = int2limbs(q, -1)[1]
    minP = min_P(d, q, NADDS)
    moduli, bitlens, inverses = moduli_list(NBITS, d, minP)
    pv(f"// {NBITS} bit moduli for degree {d}: {moduli}")
    pv(f"// bit length of products: {bitlens}")
    pv(f"// inverses: {inverses}")
    P = 1
    for x in moduli:
        P *= x
    assert P >= minP
    nmoduli = len(moduli)
    Pmodq = redc(P % q, q)
    Ppmodq = [redc((P // moduli[i]) % q, q) for i in range(nmoduli)]
    Ppmodq_str = [f"{name}_Ppmodq_{i}" for i in range(nmoduli)]

    Bz3sqr = floor((T * stdev3 * mp.sqrt(256)) ** 2)
    Bz4 = floor(mp.sqrt(2 * KAPPA) * stdev4)
    stdev2 = state["stdev2"]

    body = ""
    body += f"""
#include "lazer.h"
{int_t(f"{name}_q", q)}
{int_t(f"{name}_qminus1", q - 1)}
{int_t(f"{name}_m", (q - 1) // int(gamma), q_nlimbs)}
{int_t(f"{name}_mby2", int((q - 1) // int(gamma) / 2), q_nlimbs)}
{int_t(f"{name}_gamma", int(gamma), q_nlimbs)}
{int_t(f"{name}_gammaby2", int(gamma) // 2, q_nlimbs)}
{int_t(f"{name}_pow2D", 2 ** D, q_nlimbs)}
{int_t(f"{name}_pow2Dby2", 2 ** D // 2, q_nlimbs)}
{int_t(f"{name}_Bsq", floor(Bound_() ** 2), 2 * q_nlimbs)}
{int_t(f"{name}_scM1", int(mp.nint(mpf(2 ** 128) * M1)))}
{int_t(f"{name}_scM2", int(mp.nint(mpf(2 ** 128) * M2)))}
{int_t(f"{name}_scM3", int(mp.nint(mpf(2 ** 128) * M3)))}
{int_t(f"{name}_scM4", int(mp.nint(mpf(2 ** 128) * M4)))}
{int_t(f"{name}_stdev1sq", int(mp.nint(stdev1 ** 2)), 2 * q_nlimbs)}
{int_t(f"{name}_stdev2sq", int(mp.nint(stdev2 ** 2)), 2 * q_nlimbs)}
{int_t(f"{name}_stdev3sq", int(mp.nint(stdev3 ** 2)), 2 * q_nlimbs)}
{int_t(f"{name}_stdev4sq", int(mp.nint(stdev4 ** 2)), 2 * q_nlimbs)}
{int_t(f"{name}_inv2", redc(pow(2, -1, q), q))}
{int_t(f"{name}_inv4", redc(pow(4, -1, q), q))}
static const unsigned int {name}_n[{Z}] = {intlist2intarray(n)};
{int_t(f"{name}_Bz3sqr", Bz3sqr, 2 * q_nlimbs)}
{int_t(f"{name}_Bz4", Bz4, q_nlimbs)}
{int_t(f"{name}_Pmodq", Pmodq, q_nlimbs)}
"""
    l2Bsq_str = []
    for i in range(len(B)):
        l2Bsq_str += [f"{name}_l2Bsq{i}"]
        body += int_t(f"{name}_l2Bsq{i}", int(mp.nint(B[i] ** 2)), q_nlimbs) + "\n"
    l2Bsq = strlist2ptrarray(l2Bsq_str)
    for i in range(nmoduli):
        body += int_t(f"{name}_Ppmodq_{i}", Ppmodq[i], q_nlimbs) + "\n"
    Ppmodq_array = strlist2ptrarray(Ppmodq_str)
    body += f"""static const int_srcptr {name}_l2Bsq[] = {l2Bsq};
static const int_srcptr {name}_Ppmodq[] = {Ppmodq_array};
static const polyring_t {name}_ring = {{{{{name}_q, {d}, {ceil(mp.log(q - 1, 2))}, {int(mp.log(d, 2))}, moduli_d{d}, {nmoduli}, {name}_Pmodq, {name}_Ppmodq, {name}_inv2}}}};
static const dcompress_params_t {name}_dcomp = {{{{ {name}_q, {name}_qminus1, {name}_m, {name}_mby2, {name}_gamma, {name}_gammaby2, {name}_pow2D, {name}_pow2Dby2, {D}, {(q - 1) // int(gamma) % 2}, {ceil(mp.log((q - 1) // int(gamma), 2))} }}}};
static const abdlop_params_t {name}_tbox = {{{{ {name}_ring, {name}_dcomp, {m1 + Z}, {m2}, {l}, {256 // d * 2 + 1 + lmbda // 2 + 1}, {kmsis}, {name}_Bsq, {nu}, {omega}, {omega_bits}, {eta}, {rejs1}, {log2stdev1}, {name}_scM1, {name}_stdev1sq, {rejs2}, {log2stdev2}, {name}_scM2, {name}_stdev2sq}}}};
static const abdlop_params_t {name}_quad_eval_ = {{{{ {name}_ring, {name}_dcomp, {m1 + Z}, {m2}, {l + 256 // d * 2 + 1}, {lmbda // 2 + 1}, {kmsis}, {name}_Bsq, {nu}, {omega}, {omega_bits}, {eta}, {rejs1}, {log2stdev1}, {name}_scM1, {name}_stdev1sq, {rejs2}, {log2stdev2}, {name}_scM2, {name}_stdev2sq}}}};
static const abdlop_params_t {name}_quad_many_ = {{{{ {name}_ring, {name}_dcomp, {m1 + Z}, {m2}, {l + 256 // d * 2 + 1 + lmbda // 2}, {1}, {kmsis}, {name}_Bsq, {nu}, {omega}, {omega_bits}, {eta}, {rejs1}, {log2stdev1}, {name}_scM1, {name}_stdev1sq, {rejs2}, {log2stdev2}, {name}_scM2, {name}_stdev2sq}}}};
static const lnp_quad_eval_params_t {name}_quad_eval = {{{{ {name}_quad_eval_, {name}_quad_many_, {lmbda}}}}};
static const lnp_tbox_params_t {name} = {{{{ {name}_tbox, {name}_quad_eval, {nbin}, {name}_n, {nprime}, {Z}, {nex}, {rejs3}, {log2stdev3}, {name}_scM3, {name}_stdev3sq, {rejs4}, {log2stdev4}, {name}_scM4, {name}_stdev4sq, {name}_Bz3sqr, {name}_Bz4, &{name}_l2Bsq[0], {name}_inv4, {int(ceil(proof_bits / 8))}UL }}}};
"""
    return "\n".join(out) + "\n" + body


SETS = {
    # Bprime values recovered to full precision from the shipped scM4 limbs
    # (the headers print Bprime rounded to 8 significant digits, which is
    # not enough to reproduce scM4 exactly).
    "shape1": dict(name="_shape1_param", log2q=42, d=64, m1=19, alpha=54, l=0,
                   nbin=7, n=[12], B=[49], nprime=5, Bprime=mpf("29790.075677435104565")),
    "shape2": dict(name="_shape2_param", log2q=42, d=64, m1=32, alpha=73, l=0,
                   nbin=8, n=[12, 12], B=[49, 49], nprime=8, Bprime=mpf("50172.416958255350313")),
    "shape3": dict(name="_shape3_param", log2q=43, d=64, m1=45, alpha=89, l=0,
                   nbin=9, n=[12, 12, 12], B=[49, 49, 49], nprime=11, Bprime=mpf("70554.758239075596062")),
    "mixed": dict(name="_mixed_param", log2q=43, d=64, m1=58, alpha=102, l=0,
                  nbin=10, n=[12, 12, 12, 12], B=[49, 49, 49, 49], nprime=14, Bprime=mpf("90937.09951989584181")),
}

if __name__ == "__main__":
    which = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "orig"
    if mode == "orig":
        kappa, target = 128, mpf("1.0044")
    else:
        kappa = int(sys.argv[3]) if len(sys.argv) > 3 else 192
        beta_target = int(sys.argv[4]) if len(sys.argv) > 4 else 620
        target = delta_0f(beta_target)
    sys.stdout.write(generate(SETS[which], KAPPA=kappa, TARGET_DELTA=target))
