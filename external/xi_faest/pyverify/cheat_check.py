#!/usr/bin/env python3
"""Cheating-prover proofs and a mutated Python verifier: both must be rejected."""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
__file__ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cross_check.py")
exec(open(__file__).read().split("def main")[0])
xi = bytes(range(32)); rho = hashlib.shake_256(xi + b"\x06\x05").digest(32)
ctx = b"discrete-pq-xi-proof-v1 cross-check"
ok_all = True
for line in open(sys.argv[1]):
    name, hx = line.rstrip("\n").split("\t")
    pf = bytes.fromhex(hx)
    c_ok, dump = c_verify(pf, rho, ctx)
    p_ok, why = X.verify(pf, rho, ctx, dump)
    good = not c_ok and not p_ok
    ok_all &= good
    print(f"{'OK ' if good else 'BAD'} cheat: {name:22s} C={'acc' if c_ok else 'rej'} Py={'acc' if p_ok else 'rej'} ({why})")
# mutation: an honest proof must fail if the Python verifier's relation is changed
pf = prove(xi, rho, ctx)
c_ok, dump = c_verify(pf, rho, ctx)
base = X.verify(pf, rho, ctx, dump)[0]
print(f"{'OK ' if base and c_ok else 'BAD'} honest proof accepted by both")
ok_all &= base and c_ok
orig_rc = list(X.RC); X.RC[21] ^= 1 << 7
m1 = X.verify(pf, rho, ctx, dump)[0]; X.RC[:] = orig_rc
orig_rot = X.ROT[2][3]; X.ROT[2][3] = (orig_rot + 1) % 64
m2 = X.verify(pf, rho, ctx, dump)[0]; X.ROT[2][3] = orig_rot
for nm, m in (("round constant 21 changed", m1), ("rotation offset changed", m2)):
    print(f"{'OK ' if not m else 'BAD'} mutated verifier ({nm}) rejects honest proof")
    ok_all &= not m
print("ALL OK" if ok_all else "FAILURES")
sys.exit(0 if ok_all else 1)
