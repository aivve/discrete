#!/usr/bin/env python3
"""Independent verifier for the Discrete xi-proof (FAEST-EM-192f core, degree-7 QuickSilver).

Written in Python from the written relation and transcript spec, not from src/xi_qs.c or
src/xi_impl.c. It shares no code with the C verifier except for one input: the output of
faest-ref's unchanged vole_reconstruct (hcom, Delta and the VOLE rows), which the C binary
built with XI_DUMP_HOOK writes to a file. Everything after that is recomputed here:
mu, iv, chall_1, the VOLE consistency hash, chall_2, every constraint of the Keccak relation,
the ZK hash, a0, chall_3 and the grinding check.

SPDX-License-Identifier: MIT
"""
import hashlib
import struct
import sys

LAM = 192
LB = 24
TAU = 25
W_GRIND = 8
N_MULT = 504
N_MASK = 10
D_ZK = 7
IV_SIZE = 16
ELL = 256 + 8 * 1600  # xi || s3,s6,...,s21 || s22
DOMAIN_TAG = b"DISCRETE/xi-proof/faest-em192f-k7/v0"
MASK192 = (1 << 192) - 1

# ---------------------------------------------------------------- GF(2^192)
# x^192 + x^7 + x^2 + x + 1, little-endian bytes, bit i of byte j = coefficient of x^(8j+i)


def fe(b):
    return int.from_bytes(b, "little")


def fe_bytes(a):
    return a.to_bytes(LB, "little")


def clmul(a, b):
    if a == 0 or b == 0:
        return 0
    tab = [0] * 16
    for k in range(1, 16):
        tab[k] = tab[k & (k - 1)] ^ (a << ((k & -k).bit_length() - 1))
    r = 0
    sh = 0
    while b:
        r ^= tab[b & 15] << sh
        b >>= 4
        sh += 4
    return r


def red(r):
    while r >> 192:
        h = r >> 192
        r = (r & MASK192) ^ h ^ (h << 1) ^ (h << 2) ^ (h << 7)
    return r


def mul(a, b):
    return red(clmul(a, b))


# ---------------------------------------------------------------- hashes (SHAKE256 for lambda=192)


def shake(parts, sep, n):
    h = hashlib.shake_256()
    for p in parts:
        h.update(p)
    h.update(bytes([sep]))
    return h.digest(n)


# ---------------------------------------------------------------- Keccak-f[1600] (FIPS 202)

RC = []
_r = 1
for _ in range(24):
    c = 0
    for j in range(7):
        if _r & 1:
            c ^= 1 << ((1 << j) - 1)
        _r = ((_r << 1) ^ (0x71 if _r & 0x80 else 0)) & 0xFF
    RC.append(c)
ROT = [[0] * 5 for _ in range(5)]
_x, _y = 1, 0
for t in range(24):
    ROT[_x][_y] = ((t + 1) * (t + 2) // 2) % 64
    _x, _y = _y, (2 * _x + 3 * _y) % 5


def bit_index(x, y, z):
    """bit position of A[x,y,z] in the 1600-bit state, standard byte order"""
    return 64 * (x + 5 * y) + z


def keccak_selftest():
    """our own Keccak-f (on bits) must reproduce hashlib's SHAKE256 on the relation"""
    xi = bytes(range(32))
    st = [0] * 1600
    blk = bytearray(200)
    blk[:32] = xi
    blk[32] ^= 0x06
    blk[33] ^= 0x05
    blk[34] ^= 0x1F
    blk[135] ^= 0x80
    for i in range(1600):
        st[i] = (blk[i // 8] >> (i % 8)) & 1
    for r in range(24):
        st = round_bits(st, r)
    out = bytes(sum(st[8 * k + j] << j for j in range(8)) for k in range(32))
    assert out == hashlib.shake_256(xi + b"\x06\x05").digest(32), "keccak self-test"


def theta_rho_pi(s, add):
    """L = pi o rho o theta on any values with XOR given by add"""
    C = [[None] * 64 for _ in range(5)]
    for x in range(5):
        for z in range(64):
            v = s[bit_index(x, 0, z)]
            for y in range(1, 5):
                v = add(v, s[bit_index(x, y, z)])
            C[x][z] = v
    out = [None] * 1600
    for x in range(5):
        for y in range(5):
            for z in range(64):
                D = add(C[(x - 1) % 5][z], C[(x + 1) % 5][(z - 1) % 64])
                v = add(s[bit_index(x, y, z)], D)
                # rho then pi: B[y, 2x+3y] = rot(A[x,y], r)
                out[bit_index(y, (2 * x + 3 * y) % 5, (z + ROT[x][y]) % 64)] = v
    return out


def round_bits(s, r):
    b = theta_rho_pi(s, lambda a, c: a ^ c)
    o = [0] * 1600
    for y in range(5):
        for z in range(64):
            row = [b[bit_index(x, y, z)] for x in range(5)]
            for x in range(5):
                o[bit_index(x, y, z)] = row[x] ^ ((row[(x + 1) % 5] ^ 1) & row[(x + 2) % 5])
    for z in range(64):
        if (RC[r] >> z) & 1:
            o[z] ^= 1
    return o


# ---------------------------------------------------------------- verifier-side wires
# A degree-k wire is held as its key K = sum_j c_j Delta^j (value in the Delta^k coefficient).
# Witness bit: K = q + d*Delta (degree 1). Constant c at degree k: c * Delta^k.


class V:
    def __init__(self, delta):
        self.P = [1]
        for _ in range(9):
            self.P.append(mul(self.P[-1], delta))

    def round(self, s, d, r):
        """one Keccak round on degree-d keys, result degree 2d (chi: a*X^d + (b+X^d)*c)"""
        P = self.P
        b = theta_rho_pi(s, lambda a, c: a ^ c)
        o = [0] * 1600
        for y in range(5):
            for z in range(64):
                row = [b[bit_index(x, y, z)] for x in range(5)]
                for x in range(5):
                    o[bit_index(x, y, z)] = mul(row[x], P[d]) ^ mul(row[(x + 1) % 5] ^ P[d], row[(x + 2) % 5])
        for z in range(64):
            if (RC[r] >> z) & 1:
                o[z] ^= P[2 * d]
        return o

    def chi_inv(self, s):
        """chi^-1 on degree-1 keys, degree 3:
        a_x = b_x X^2 + (b_{x+1} + X) (b_{x+2} X + (b_{x+3} + X) b_{x+4})"""
        P = self.P
        o = [0] * 1600
        for y in range(5):
            for z in range(64):
                b = [s[bit_index(x, y, z)] for x in range(5)]
                for x in range(5):
                    t = mul(b[(x + 3) % 5] ^ P[1], b[(x + 4) % 5])
                    u = mul(b[(x + 2) % 5], P[1]) ^ t
                    o[bit_index(x, y, z)] = mul(b[(x + 1) % 5] ^ P[1], u) ^ mul(b[x], P[2])
        return o


def anf_check_chi_inv():
    """chi^-1 formula above really inverts chi on all 32 rows (Boolean check)"""
    for v in range(32):
        a = [(v >> i) & 1 for i in range(5)]
        b = [a[x] ^ ((a[(x + 1) % 5] ^ 1) & a[(x + 2) % 5]) for x in range(5)]
        for x in range(5):
            u = b[(x + 2) % 5] ^ ((b[(x + 3) % 5] ^ 1) & b[(x + 4) % 5])
            assert a[x] == b[x] ^ ((b[(x + 1) % 5] ^ 1) & u)


# ---------------------------------------------------------------- proof layout


def layout():
    n_mult_bytes = (N_MULT + 7) // 8
    sizes = [
        ("c", (TAU - 1) * ELL // 8),
        ("c_mult", N_MASK * n_mult_bytes),
        ("u_tilde", 4 * LB),
        ("d", ELL // 8),
        ("a1toi", (D_ZK - 1) * LB),
        ("decom", None),
        ("chall3", LB),
        ("iv_pre", IV_SIZE),
        ("ctr", 4),
    ]
    return sizes


PROOF_SIZE = 47018


def split(proof):
    sizes = layout()
    fixed = sum(n for _, n in sizes if n is not None)
    decom = PROOF_SIZE - fixed
    out, off = {}, 0
    for name, n in sizes:
        n = decom if n is None else n
        out[name] = proof[off : off + n]
        off += n
    assert off == PROOF_SIZE
    return out


def get_bit(b, i):
    return (b[i // 8] >> (i % 8)) & 1


# ---------------------------------------------------------------- verify


def verify(proof, rho_key, ctx, dump):
    if len(proof) != PROOF_SIZE:
        return False, "length"
    p = split(proof)
    # grinding: the top w_grind bits of chall_3 must be zero
    for i in range(LAM - W_GRIND, LAM):
        if get_bit(p["chall3"], i):
            return False, "grinding"
    if dump is None:
        return False, "vole_reconstruct rejected"
    hcom, delta_b, rows_b = dump[: 2 * LB], dump[2 * LB : 3 * LB], dump[3 * LB :]
    assert len(rows_b) == (ELL + N_MASK) * LB
    rows = [fe(rows_b[i * LB : (i + 1) * LB]) for i in range(ELL + N_MASK)]
    delta = fe(delta_b)

    mu = shake([DOMAIN_TAG, rho_key, struct.pack("<Q", len(ctx)), ctx], 8 + 0, 2 * LB)
    _iv = shake([p["iv_pre"], mu], 4, IV_SIZE)  # used inside vole_reconstruct (C side)

    chall1 = shake([mu, hcom, p["c"], p["c_mult"], p["iv_pre"]], 8 + 1, 8 * LB + 8)

    # VOLE consistency hash over ell' = ell + D_ZK - 1 rows plus 4 mask rows, keyed by chall_1
    r = [fe(chall1[i * LB : (i + 1) * LB]) for i in range(4)]
    s = [fe(chall1[(4 + i) * LB : (5 + i) * LB]) for i in range(4)]
    s.append(int.from_bytes(chall1[8 * LB : 8 * LB + 8], "little"))
    ellp = ELL + D_ZK - 1
    y = [rows[0]] * 5
    for i in range(1, ellp):
        x = rows[i]
        y = [mul(y[j], s[j]) ^ x for j in range(5)]
    ut = [fe(p["u_tilde"][i * LB : (i + 1) * LB]) for i in range(4)]
    vt = b"".join(
        fe_bytes(mul(r[j], y[0]) ^ y[j + 1] ^ rows[ellp + j] ^ mul(ut[j], delta)) for j in range(4)
    )
    chall2 = shake([chall1, p["u_tilde"], vt, p["d"]], 8 + 2, 3 * LB + 8)

    # keys of the witness bits
    dbits = p["d"]
    K = [rows[i] ^ (delta if get_bit(dbits, i) else 0) for i in range(ELL)]

    v = V(delta)
    P = v.P
    constraints = []
    # 1. every witness wire is a bit: K (K + Delta) raised to degree 7
    for i in range(ELL):
        constraints.append(mul(mul(K[i], K[i] ^ P[1]), P[5]))
    # 2. Keccak: s0 = xi || SHAKE padding (constants at degree 1)
    pad = bytearray(200)
    pad[32] ^= 0x06
    pad[33] ^= 0x05
    pad[34] ^= 0x1F
    pad[135] ^= 0x80
    S = [0] * 1600
    for i in range(256):
        S[i] = K[i]
    for i in range(1600):
        if (pad[i // 8] >> (i % 8)) & 1:
            S[i] ^= P[1]
    off = 256
    for seg in range(7):
        rr = 3 * seg
        A = theta_rho_pi(v.round(v.round(S, 1, rr), 2, rr + 1), lambda a, c: a ^ c)  # degree 4
        S = K[off : off + 1600]
        off += 1600
        T = list(S)
        for z in range(64):
            if (RC[rr + 2] >> z) & 1:
                T[z] ^= P[1]
        B = v.chi_inv(T)  # degree 3
        for i in range(1600):
            constraints.append(mul(A[i] ^ mul(B[i], P[1]), P[3]))
    # s21 -> s22 : L(s21) X^2 = chi^-1(s22 + RC21)
    A = theta_rho_pi(S, lambda a, c: a ^ c)
    S = K[off : off + 1600]
    off += 1600
    assert off == ELL
    T = list(S)
    for z in range(64):
        if (RC[21] >> z) & 1:
            T[z] ^= P[1]
    B = v.chi_inv(T)
    for i in range(1600):
        constraints.append(mul(mul(A[i], P[2]) ^ B[i], P[4]))
    # output: rounds 22, 23 on s22, first 256 bits equal rho_key (constant at degree 4)
    O = v.round(v.round(S, 1, 22), 2, 23)
    for i in range(256):
        constraints.append(mul(O[i] ^ (P[4] if get_bit(rho_key, i) else 0), P[3]))

    # ZK hash keyed by chall_2
    zr0, zr1, zs = (fe(chall2[i * LB : (i + 1) * LB]) for i in range(3))
    zt = int.from_bytes(chall2[3 * LB : 3 * LB + 8], "little")
    h0 = h1 = 0
    for c in constraints:
        h0 = mul(h0, zs) ^ c
        h1 = mul(h1, zt) ^ c
    qbar = rows[ELL : ELL + N_MASK]
    q_star = qbar[0]
    for j in range(1, D_ZK - 1):
        q_star ^= mul(qbar[j], P[j])
    q_tilde = mul(zr0, h0) ^ mul(zr1, h1) ^ q_star

    a = [fe(p["a1toi"][i * LB : (i + 1) * LB]) for i in range(D_ZK - 1)]
    a0 = q_tilde ^ mul(a[0], P[1])
    for j in range(1, D_ZK - 1):
        a0 ^= mul(a[j], P[j + 1])

    chall3 = shake([chall2, fe_bytes(a0), p["a1toi"], p["ctr"]], 8 + 3, LB)
    if chall3 != p["chall3"]:
        return False, "chall_3 mismatch"
    return True, "ok (%d constraints)" % len(constraints)


if __name__ == "__main__":
    keccak_selftest()
    anf_check_chi_inv()
    proof = bytes.fromhex(open(sys.argv[1]).read().strip())
    rho = bytes.fromhex(sys.argv[2])
    ctx = bytes.fromhex(sys.argv[3])
    try:
        dump = open(sys.argv[4], "rb").read()
    except OSError:
        dump = None
    ok, why = verify(proof, rho, ctx, dump)
    print(("ACCEPT " if ok else "REJECT ") + why)
    sys.exit(0 if ok else 1)
