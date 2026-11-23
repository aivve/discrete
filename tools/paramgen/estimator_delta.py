# Port of the delta_0-relevant parts of the LWE estimator vendored with LaZer
# (third_party/estimator.py, Albrecht et al.), sufficient to reproduce
# get_delta_mlwe() from Lazer's codegen.sage:
#   max over {usvp, dec, dual} x {BKZ.enum, BKZ.sieve} of delta_0.
#
# Simplifications (validated against the four shipped Compact PQ parameter
# sets, whose kmlwe values are known):
#  - primal_usvp: the estimator minimises cost over beta and then walks down
#    to the smallest feasible beta; delta_0 depends only on that smallest
#    feasible beta, so we search it directly.
#  - dual: estimate_lwe routes small secrets to dual_scale, which starts at
#    the plain dual delta_0 (closed form, success_probability = 0.99) and
#    only *raises* delta_0 in 5e-5 steps while the rop improves. We run that
#    loop with the same cost models.
#  - dec: _primal_decode's balance loop between BKZ cost and enumeration
#    cost, at success_probability = 0.99 (rinse_and_repeat's probability
#    trade-off changes rop, and delta_0 only through this loop's start).
import mpmath as mp

mp.mp.prec = 200


def delta_0f(k):
    """BKZ._delta_0f: root-Hermite factor from block size."""
    small = [(2, 1.02190), (5, 1.01862), (10, 1.01616), (15, 1.01485),
             (20, 1.01420), (25, 1.01342), (28, 1.01331), (40, 1.01295)]
    if k <= 2:
        return mp.mpf("1.0219")
    if k < 40:
        for i in range(1, len(small)):
            if small[i][0] > k:
                return mp.mpf(small[i - 1][1])
        return mp.mpf(small[-1][1])
    if k == 40:
        return mp.mpf(small[-1][1])
    return (k / (2 * mp.pi * mp.e) * (mp.pi * k) ** (1 / k)) ** (1 / (2 * (k - 1)))


def betaf(delta):
    """Invert delta_0f on the continuous branch (beta >= 40), else table."""
    if delta >= delta_0f(40):
        # table region: return smallest beta whose delta_0f <= delta
        for b in range(2, 41):
            if delta_0f(b) <= delta:
                return b
        return 40
    lo, hi = mp.mpf(40), mp.mpf(100000)
    for _ in range(200):
        mid = (lo + hi) / 2
        if delta_0f(mid) > delta:
            lo = mid
        else:
            hi = mid
    return int(mp.ceil((lo + hi) / 2))


def _lll(d, B=None):
    return d ** 3 * B ** 2 if B else d ** 3


def _svp_repeat(beta, d):
    return 8 * d


def bkz_cost(model, beta, d, B=None):
    """BKZ.enum (ABFKSW20) / BKZ.sieve (BDGL16) rop as a float (log-domain safe)."""
    if beta < 2:
        beta = 2
    if model == "enum":
        if 1.5 * beta >= d or beta <= 92:
            e = 0.1839 * beta * mp.log(beta, 2) - 0.995 * beta + 16.25 + mp.log(100, 2)
        else:
            e = 0.125 * beta * mp.log(beta, 2) - 0.547 * beta + 10.4 + mp.log(100, 2)
        return _lll(d, B) + _svp_repeat(beta, d) * mp.power(2, e)
    else:  # sieve
        if beta <= 90:
            e = 0.387 * beta + 16.4 + mp.log(_svp_repeat(beta, d), 2)
        else:
            e = 0.292 * beta + 16.4 + mp.log(_svp_repeat(beta, d), 2)
        return _lll(d, B) + mp.power(2, e)


def lattice_reduction_cost(model, delta_0, d, B=None):
    beta = betaf(delta_0)
    return bkz_cost(model, beta, d, B), beta


def lattice_reduction_opt_m(n, q, delta):
    return int(round(mp.sqrt(n * mp.log(q, 2) / mp.log(delta, 2))))


def stddevf(x):
    return x / mp.sqrt(2 * mp.pi)


def sigmaf(stddev):
    return mp.sqrt(2 * mp.pi) * stddev


# ---------------------------------------------------------------- primal usvp
def _usvp_min_beta(n, alpha, q):
    stddev = stddevf(alpha * q)
    kannan = stddev
    scale = mp.mpf(1)

    def feasible(beta):
        delta_0 = delta_0f(beta)
        m = 2 * int(mp.ceil(mp.sqrt(n * mp.log(q) / mp.log(delta_0))))
        # solve_for_d(n, m+1, aa, bb, cc)
        C = mp.log(stddev ** 2 * (beta - 1) + kannan ** 2) / 2
        aa = -mp.log(delta_0)
        bb = mp.log(delta_0) * 2 * beta + mp.log(q) - C
        cc = mp.log(kannan) + n * mp.log(scale) - (n + 1) * mp.log(q)
        # smallest d in [n, m+1] with aa d^2 + bb d + cc >= 0
        if aa * n * n + bb * n + cc >= 0:
            d = n
        else:
            disc = bb * bb - 4 * aa * cc
            if disc < 0:
                d = m + 1
            else:
                d1 = (-bb + mp.sqrt(disc)) / (2 * aa)
                d2 = (-bb - mp.sqrt(disc)) / (2 * aa)
                if aa > 0:
                    d = min(m + 1, int(mp.ceil(d2)))
                elif n <= d1:
                    d = min(m + 1, int(mp.ceil(d1)))
                else:
                    d = m + 1
        lhs = mp.sqrt(stddev ** 2 * (beta - 1) + kannan ** 2)
        rhs = delta_0 ** (2 * beta - d) * (kannan * scale ** n * q ** (d - n - 1)) ** (mp.mpf(1) / d)
        return lhs <= rhs

    for beta in range(32, 4 * n):
        if feasible(beta):
            return beta
    return 4 * n


def delta_usvp(n, alpha, q):
    return delta_0f(_usvp_min_beta(n, alpha, q))


# ---------------------------------------------------------------- dual attack
def _dual_delta(n, alpha, q, prob=mp.mpf("0.99")):
    f = mp.sqrt(mp.log(1 / prob) / mp.pi)
    log_delta_0 = mp.log(f / alpha, 2) ** 2 / (4 * n * mp.log(q, 2))
    return min(mp.power(2, log_delta_0), mp.mpf("1.0219"))


def _amplify(target, advantage, majority=True):
    if advantage >= target:
        return mp.mpf(1)
    if advantage <= 0:
        return mp.inf
    # majority-vote amplification (estimator's amplify, majority branch)
    return mp.ceil(mp.log(1 - target) / mp.log(1 - advantage ** 2))


def _amplify_sigma(target, sigmas, q):
    s = mp.sqrt(sum(s ** 2 for s in sigmas))
    advantage = mp.exp(-mp.pi * (s / q) ** 2)
    return max(_amplify(target, advantage, majority=True), mp.mpf(1))


def delta_dual(n, alpha, q, model):
    """dual_scale: start at plain dual delta_0, raise by 5e-5 while rop drops."""
    stddev = stddevf(alpha * q)
    c = mp.mpf(1)          # is_small(True): secret var == error var
    stddev_s = stddev
    delta_0 = _dual_delta(n, alpha, q)
    best_rop = None
    best_delta = delta_0
    while True:
        m_opt = lattice_reduction_opt_m(n, q / c, delta_0)
        d = m_opt  # m_max = oo
        m = d - n
        if m < 1:
            break
        v = 2 * delta_0 ** d * (q / c) ** (mp.mpf(n) / d)
        v_ = v / mp.sqrt(d)
        v_r = sigmaf(stddev * mp.sqrt(m) * v_)
        v_l = sigmaf(c * stddev_s * mp.sqrt(n) * v_)
        red, _beta = lattice_reduction_cost(model, delta_0, d, B=mp.log(q, 2))
        repeat = _amplify_sigma(mp.mpf("0.99"), (v_r, v_l), q)
        rop = red * repeat + _lll(d, mp.log(q, 2))
        if best_rop is not None and rop > best_rop:
            break
        best_rop = rop
        best_delta = delta_0
        delta_0 = delta_0 + mp.mpf("0.00005")
        if delta_0 > mp.mpf("1.0219"):
            break
    return best_delta


# ---------------------------------------------------------------- primal decode
def _gsa(n, q, delta, m):
    log_delta = mp.log(delta)
    log_q = mp.log(q)
    qnm = log_q * (n / m)
    tmm1 = 2 * m / (m - 1)
    b = [qnm + log_delta * m - log_delta * (tmm1 * i) for i in range(m)]
    b = [log_q - b[-1 - i] for i in range(m)]
    return [mp.exp(x) for x in b]


def _enumeration_babai_op(n, alpha, q, delta_0, m, target=mp.mpf("0.99")):
    B = _gsa(n, q, delta_0, m)
    d = [mp.mpf(1)] * m
    bd = [d[i] * B[i] for i in range(m)]
    scaling = mp.sqrt(mp.pi) / (2 * alpha * q)
    probs = [mp.erf(bd[i] * scaling) for i in range(m)]
    succ = mp.fprod(probs)
    if succ == 0 or mp.isnan(succ):
        return mp.inf
    order = sorted(range(m), key=lambda i: bd[i])
    vals = [bd[i] for i in order]
    import bisect
    bd_sorted = [[bd[i], i] for i in range(m)]
    bd_sorted.sort()
    guard = 0
    while succ < target:
        guard += 1
        if guard > 100000:
            return mp.inf
        v, i = bd_sorted.pop(0)
        d[i] += 1
        v += B[i]
        prev = succ
        succ /= probs[i]
        probs[i] = mp.erf(v * scaling)
        succ *= probs[i]
        bisect.insort_left(bd_sorted, [v, i])
        if succ == 0 or prev >= succ:
            return mp.inf
    babai = mp.fprod(d)
    return babai * mp.power(2, mp.mpf("15.1"))


def delta_dec(n, alpha, q, model):
    delta_0m1 = _dual_delta(n, alpha, q) - 1
    step = mp.mpf("1.05")
    direction = -1
    depth = 6
    best_delta = None
    while True:
        delta_0 = 1 + delta_0m1
        if delta_0 >= mp.mpf("1.0219") and best_delta is not None:
            break
        m_opt = lattice_reduction_opt_m(n, q, delta_0)
        m_ = m_opt
        red, _beta = lattice_reduction_cost(model, delta_0, m_, B=mp.log(q, 2))
        babai_op = _enumeration_babai_op(n, alpha, q, delta_0, m_)
        best_delta = delta_0
        if red < babai_op:
            prev = direction
            direction = -1
            if direction != prev:
                step = 1 + (step - 1) / 2
            delta_0m1 /= step
        elif red > babai_op:
            prev = direction
            direction = 1
            if direction != prev:
                step = 1 + (step - 1) / 2
            delta_0m1 *= step
        else:
            break
        if direction != prev:
            depth -= 1
        if depth == 0:
            break
    return best_delta


# ---------------------------------------------------------------- combined
def get_delta_mlwe(nu, k, d, q):
    """codegen.sage get_delta_mlwe: max delta_0 over attacks and cost models."""
    n = int(round(k * d))
    stdev = mp.sqrt(((2 * nu + 1) ** 2 - 1) / 12)
    alpha = sigmaf(stdev) / q
    vals = [delta_usvp(n, alpha, q)]
    for model in ("enum", "sieve"):
        vals.append(delta_dual(n, alpha, q, model))
        vals.append(delta_dec(n, alpha, q, model))
    return max(vals)
