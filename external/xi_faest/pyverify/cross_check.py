#!/usr/bin/env python3
"""Cross-check: C verifier (xi_dump) vs independent Python verifier on honest and tampered proofs."""
import hashlib, json, os, random, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(__file__))
import xi_verify as X

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CLI, DUMP = os.path.join(ROOT, "xi_cli"), os.path.join(ROOT, "xi_dump")


def prove(xi, rho, ctx):
    j = json.dumps({"op": "prove", "xi": xi.hex(), "rho_key": rho.hex(), "context": ctx.hex()})
    out = subprocess.run([CLI, "prove"], input=j.encode(), capture_output=True, check=True).stdout
    assert len(out) == X.PROOF_SIZE, len(out)
    return out


def c_verify(proof, rho, ctx):
    fd, path = tempfile.mkstemp()
    os.close(fd)
    os.unlink(path)
    j = json.dumps({"op": "verify", "proof": proof.hex(), "rho_key": rho.hex(), "context": ctx.hex()})
    out = subprocess.run([DUMP, "verify"], input=j.encode(), capture_output=True,
                         env=dict(os.environ, XI_DUMP_PATH=path)).stdout.decode()
    dump = open(path, "rb").read() if os.path.exists(path) else None
    if dump is not None:
        os.unlink(path)
    return '"accept"' in out, dump


def main():
    X.keccak_selftest()
    X.anf_check_chi_inv()
    rng = random.Random(2026)
    cases = []
    for n in range(3):
        xi = bytes(rng.randrange(256) for _ in range(32))
        rho = hashlib.shake_256(xi + b"\x06\x05").digest(32)
        ctx = b"discrete-pq-xi-proof-v1" + bytes([n]) * (5 + 17 * n)
        pf = prove(xi, rho, ctx)
        cases.append((f"honest #{n}", pf, rho, ctx, True))
    xi0 = bytes(range(32))
    rho0 = hashlib.shake_256(xi0 + b"\x06\x05").digest(32)
    ctx0 = b"discrete-pq-xi-proof-v1 cross-check"
    pf0 = prove(xi0, rho0, ctx0)
    cases.append(("honest fixed xi", pf0, rho0, ctx0, True))
    cases.append(("wrong rho", pf0, bytes([rho0[0] ^ 1]) + rho0[1:], ctx0, False))
    cases.append(("wrong ctx", pf0, rho0, ctx0 + b"!", False))
    # one byte flip in every section of the proof
    off = 0
    secs = X.split(pf0)
    for name, _ in X.layout():
        n = len(secs[name])
        for pos in sorted({off, off + n // 2, off + n - 1}):
            t = bytearray(pf0)
            t[pos] ^= 0x10
            cases.append((f"flip {name}@{pos}", bytes(t), rho0, ctx0, False))
        off += n
    agree = 0
    t_py = 0.0
    for name, pf, rho, ctx, expect in cases:
        c_ok, dump = c_verify(pf, rho, ctx)
        t0 = time.time()
        p_ok, why = X.verify(pf, rho, ctx, dump)
        t_py += time.time() - t0
        same = (c_ok == p_ok == expect)
        agree += same
        print(f"{'OK ' if same else 'BAD'} {name:28s} C={'acc' if c_ok else 'rej'} "
              f"Py={'acc' if p_ok else 'rej'} ({why})")
    print(f"{agree}/{len(cases)} cases agree; Python verify total {t_py:.1f}s")
    sys.exit(0 if agree == len(cases) else 1)


main()
