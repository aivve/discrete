"""N1 PoC solver. Reads the cheating prover's first-pass dump (q, lambda,
the z4-ARP combiner V, and the honest-but-huge z4 = y4 + beta4 R' s4 of a
false witness) and finds a SHORT z4' with

        V . z4' == V . z4   (mod q)

using exact LLL (Cohen 2.6.3, Fractions) on the first k coordinates, the
other 256 - k set to zero. The verifier's only use of z4 is the constant
<V_k, z4> in the lambda combined ARP equations, plus the bound
||z4||_inf <= Bz4, so z4' makes the forged proof pass.

usage: solve_z4.py <dump> <z4-out> <Bz4> [k=14]
"""
import sys
import time
from fractions import Fraction


def read_dump(fn):
    tok = open(fn).read().split()
    q, lam = int(tok[0]), int(tok[1])
    p = 2
    V = []
    for _ in range(lam):
        V.append([int(x) % q for x in tok[p:p + 256]])
        p += 256
    z4 = [int(x) for x in tok[p:p + 256]]
    assert len(z4) == 256
    return q, lam, V, z4


def inv_mat_mod(A, q):
    n = len(A)
    M = [row[:] + [int(i == j) for j in range(n)] for i, row in enumerate(A)]
    for c in range(n):
        p = next(r for r in range(c, n) if M[r][c] % q)
        M[c], M[p] = M[p], M[c]
        iv = pow(M[c][c], -1, q)
        M[c] = [x * iv % q for x in M[c]]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c]
                M[r] = [(a - f * b) % q for a, b in zip(M[r], M[c])]
    return [row[n:] for row in M]


def lll(b, delta=Fraction(99, 100)):
    n = len(b)
    b = [list(r) for r in b]

    def dot(u, v):
        return sum(x * y for x, y in zip(u, v))

    mu = [[Fraction(0)] * n for _ in range(n)]
    B, bstar = [], []
    for i in range(n):
        v = [Fraction(x) for x in b[i]]
        for j in range(i):
            mu[i][j] = dot(b[i], bstar[j]) / B[j]
            v = [a - mu[i][j] * c for a, c in zip(v, bstar[j])]
        bstar.append(v)
        B.append(dot(v, v))

    def red(k, l):
        if abs(mu[k][l]) > Fraction(1, 2):
            r = round(mu[k][l])
            b[k] = [x - r * y for x, y in zip(b[k], b[l])]
            for j in range(l):
                mu[k][j] -= r * mu[l][j]
            mu[k][l] -= r

    k = 1
    while k < n:
        red(k, k - 1)
        if B[k] < (delta - mu[k][k - 1] ** 2) * B[k - 1]:
            m = mu[k][k - 1]
            Bn = B[k] + m * m * B[k - 1]
            mu[k][k - 1] = m * B[k - 1] / Bn
            B[k] = B[k - 1] * B[k] / Bn
            B[k - 1] = Bn
            b[k], b[k - 1] = b[k - 1], b[k]
            for j in range(k - 1):
                mu[k][j], mu[k - 1][j] = mu[k - 1][j], mu[k][j]
            for i in range(k + 1, n):
                t = mu[i][k]
                mu[i][k] = mu[i][k - 1] - m * t
                mu[i][k - 1] = t + mu[k][k - 1] * mu[i][k]
            k = max(k - 1, 1)
        else:
            for l in range(k - 2, -1, -1):
                red(k, l)
            k += 1
    return b


def main():
    dump, out, Bz4 = sys.argv[1], sys.argv[2], int(sys.argv[3])
    k = int(sys.argv[4]) if len(sys.argv) > 4 else 14
    q, lam, V, z4 = read_dump(dump)
    tgt = [sum(V[i][j] * z4[j] for j in range(256)) % q for i in range(lam)]
    print(f"solve: q={q} lambda={lam} ||z4_true||_inf={max(abs(x) for x in z4)} (Bz4={Bz4})")
    V0 = [[V[i][j] for j in range(lam)] for i in range(lam)]
    V1 = [[V[i][j] for j in range(lam, k)] for i in range(lam)]
    W = inv_mat_mod(V0, q)
    WV1 = [[sum(W[i][l] * V1[l][j] for l in range(lam)) % q for j in range(k - lam)] for i in range(lam)]
    p0 = [sum(W[i][l] * tgt[l] for l in range(lam)) % q for i in range(lam)]
    Memb = 2 ** 18
    basis = [[q if j == i else 0 for j in range(k)] + [0] for i in range(lam)]
    for j in range(k - lam):
        basis.append([(-WV1[i][j]) % q for i in range(lam)] + [int(jj == j) for jj in range(k - lam)] + [0])
    basis.append(p0 + [0] * (k - lam) + [Memb])
    t0 = time.time()
    red = lll(basis)
    best = None
    for r in red:
        if abs(r[-1]) == Memb:
            x = r[:k] if r[-1] == Memb else [-c for c in r[:k]]
            if best is None or max(map(abs, x)) < max(map(abs, best)):
                best = x
    if best is None:
        sys.exit("solve: no embedded solution found; raise k")
    z = best + [0] * (256 - k)
    for i in range(lam):
        assert sum(V[i][j] * z[j] for j in range(256)) % q == tgt[i], "congruence check failed"
    linf = max(map(abs, z))
    print(f"solve: k={k} LLL {time.time() - t0:.1f}s; ||z4'||_inf={linf} = {linf / Bz4:.2e} x Bz4; "
          f"V.z4' == V.z4 (mod q) for all {lam} rows")
    if linf > Bz4:
        sys.exit("solve: solution above Bz4")
    open(out, "w").write(" ".join(map(str, z)) + "\n")


if __name__ == "__main__":
    main()
