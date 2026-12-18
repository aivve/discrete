#!/usr/bin/env python3
"""Bristol circuit for the xi-proof relation (spec v0.6, 8.2):
   out = SHAKE256(xi || 0x06 || 0x05)[0..32], xi = 256 secret input bits.
One Keccak-f[1600] permutation with SHAKE256 padding, constants folded, dead gates
removed. Input bit k = bit (k % 8) of xi byte k // 8; output bit k likewise of rho_key.
Usage: gen_keccak_bristol.py OUT.txt   (prints AND/XOR/INV counts)"""
import hashlib, sys

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]  # ROT[x][y]

class B:
    """Builder. A value is ('c', bit) or ('w', wire, neg)."""
    def __init__(self, n_in):
        self.gates = []          # (op, out, in1, in2)
        self.nw = n_in
    def new(self):
        w = self.nw; self.nw += 1; return w
    def xor(self, a, b):
        if a[0] == 'c' and b[0] == 'c': return ('c', a[1] ^ b[1])
        if a[0] == 'c': a, b = b, a
        if b[0] == 'c': return ('w', a[1], a[2] ^ b[1])
        if a[1] == b[1]: return ('c', a[2] ^ b[2])
        o = self.new(); self.gates.append(('XOR', o, a[1], b[1]))
        return ('w', o, a[2] ^ b[2])
    def neg(self, a):
        return ('c', 1 - a[1]) if a[0] == 'c' else ('w', a[1], 1 - a[2])
    def mat(self, a):
        """plain wire (no negation flag)"""
        if a[0] == 'c': raise ValueError('constant')
        if not a[2]: return a[1]
        o = self.new(); self.gates.append(('INV', o, a[1], None)); return o
    def and_(self, a, b):
        if a[0] == 'c': a, b = b, a
        if b[0] == 'c': return a if b[1] else ('c', 0)
        if a[0] == 'c': return ('c', a[1] & b[1])
        o = self.new(); self.gates.append(('AND', o, self.mat(a), self.mat(b)))
        return ('w', o, 0)

def build():
    b = B(256)
    pre = bytearray(200); pre[32] ^= 0x06; pre[33] ^= 0x05; pre[34] ^= 0x1F; pre[135] ^= 0x80
    A = [[None] * 64 for _ in range(25)]
    for pos in range(1600):
        lane, z = divmod(pos, 64)
        byte, bit = divmod(pos, 8)
        if pos < 256:
            v = ('w', pos, 0)
            if (pre[byte] >> bit) & 1: v = b.neg(v)
        else:
            v = ('c', (pre[byte] >> bit) & 1)
        A[lane][z] = v
    for rnd in range(24):
        C = [[None] * 64 for _ in range(5)]
        for x in range(5):
            for z in range(64):
                v = A[x][z]
                for y in range(1, 5): v = b.xor(v, A[x + 5 * y][z])
                C[x][z] = v
        for x in range(5):
            for z in range(64):
                d = b.xor(C[(x - 1) % 5][z], C[(x + 1) % 5][(z - 1) % 64])
                for y in range(5): A[x + 5 * y][z] = b.xor(A[x + 5 * y][z], d)
        Bv = [[None] * 64 for _ in range(25)]
        for x in range(5):
            for y in range(5):
                r = ROT[x][y]
                for z in range(64):
                    Bv[y + 5 * ((2 * x + 3 * y) % 5)][(z + r) % 64] = A[x + 5 * y][z]
        for x in range(5):
            for y in range(5):
                for z in range(64):
                    t = b.and_(b.neg(Bv[(x + 1) % 5 + 5 * y][z]), Bv[(x + 2) % 5 + 5 * y][z])
                    A[x + 5 * y][z] = b.xor(Bv[x + 5 * y][z], t)
        for z in range(64):
            if (RC[rnd] >> z) & 1: A[0][z] = b.neg(A[0][z])
    outs = [A[pos // 64][pos % 64] for pos in range(256)]
    return b, outs

def emit(b, outs, path):
    # output wires: materialize, then copy into the last 256 wires
    out_src = []
    for v in outs:
        if v[0] == 'c': raise ValueError('constant output bit')
        out_src.append(v)
    # liveness
    need = set()
    for v in out_src: need.add(v[1])
    live = []
    for g in reversed(b.gates):
        if g[1] in need:
            live.append(g); need.add(g[2])
            if g[3] is not None: need.add(g[3])
    live.reverse()
    # renumber: inputs keep 0..255
    ren = {i: i for i in range(256)}
    nxt = 256
    for g in live:
        ren[g[1]] = nxt; nxt += 1
    n_internal = nxt
    lines = []
    for op, o, a, c in live:
        if op == 'INV': lines.append(f"1 1 {ren[a]} {ren[o]} INV")
        else: lines.append(f"2 1 {ren[a]} {ren[c]} {ren[o]} {op}")
    for k, v in enumerate(out_src):
        o = n_internal + k
        lines.append(f"1 1 {ren[v[1]]} {o} {'INV' if v[2] else 'EQW'}")
    nw = n_internal + 256
    with open(path, 'w') as f:
        f.write(f"{len(lines)} {nw}\n1 256\n1 256\n\n" + "\n".join(lines) + "\n")
    cnt = {op: sum(1 for l in lines if l.endswith(op)) for op in ('AND', 'XOR', 'INV', 'EQW')}
    return lines, nw, cnt

def evaluate(path, xi):
    tok = open(path).read().split()
    ng, nw = int(tok[0]), int(tok[1]); i = 6
    W = [0] * nw
    for k in range(256): W[k] = (xi[k // 8] >> (k % 8)) & 1
    for _ in range(ng):
        nin, nout = int(tok[i]), int(tok[i + 1]); i += 2
        ins = [int(t) for t in tok[i:i + nin]]; i += nin
        o = int(tok[i]); i += 1; op = tok[i]; i += 1
        if op == 'AND': W[o] = W[ins[0]] & W[ins[1]]
        elif op == 'XOR': W[o] = W[ins[0]] ^ W[ins[1]]
        elif op == 'INV': W[o] = 1 ^ W[ins[0]]
        elif op == 'EQW': W[o] = W[ins[0]]
    bits = W[nw - 256:]
    return bytes(sum(bits[8 * j + t] << t for t in range(8)) for j in range(32))

if __name__ == '__main__':
    path = sys.argv[1]
    b, outs = build()
    _, nw, cnt = emit(b, outs, path)
    for xi in (bytes(range(32)), hashlib.sha3_256(b'x').digest(), b'\xff' * 32, bytes(32)):
        assert evaluate(path, xi) == hashlib.shake_256(xi + b'\x06\x05').digest(32), xi.hex()
    print(cnt, 'wires', nw)
