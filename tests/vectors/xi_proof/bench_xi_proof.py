#!/usr/bin/env python3
"""One-core benchmark harness for xi-proof candidates (spec v0.6, 8.3 rule 4).

Runs a candidate's prover and verifier as separate processes, pinned to one CPU core,
on the shared fixture, and records proof bytes, verifier wall time and peak RSS per case.

Candidate interface (any language):

  PROVER   reads one JSON object on stdin:
             {"xi": hex, "rho_key": hex, "context": hex}
           writes the raw proof bytes to stdout and exits 0,
           or exits non-zero when the witness does not satisfy the relation.

  VERIFIER reads one JSON object on stdin:
             {"rho_key": hex, "context": hex, "proof": hex}
           prints one JSON line: {"result": "accept"|"reject", "stage": "<name>"}
           and exits 0. "stage" names where a reject happened, e.g. "decode" or
           "precheck" for early rejects and "full" for a complete verification.

Usage:
  python3 -I bench_xi_proof.py --prover CMD --verifier CMD [--core 0] [--repeat 5] [--out results.json]
  python3 -I bench_xi_proof.py --selftest       # harness check with an insecure toy candidate

Linux only (taskset, os.wait4).
"""
import argparse
import hashlib
import json
import os
import platform
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    with open(os.path.join(HERE, name)) as f:
        return json.load(f)


def measured(cmd, core, payload):
    """Run once with exact per-process peak RSS via os.wait4."""
    argv = ["taskset", "-c", str(core)] + shlex.split(cmd)
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    data = json.dumps(payload).encode()
    t0 = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        os.dup2(in_r, 0); os.dup2(out_w, 1)
        devnull = os.open(os.devnull, os.O_WRONLY); os.dup2(devnull, 2)
        for fd in (in_r, in_w, out_r, out_w):
            os.close(fd)
        try:
            os.execvp(argv[0], argv)
        finally:
            os._exit(127)
    os.close(in_r); os.close(out_w)
    os.write(in_w, data); os.close(in_w)
    chunks = []
    while True:
        b = os.read(out_r, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(out_r)
    _, status, ru = os.wait4(pid, 0)
    wall = time.perf_counter() - t0
    rc = os.waitstatus_to_exitcode(status)
    return rc, b"".join(chunks), wall, ru.ru_maxrss  # ru_maxrss in KiB on Linux


def calibrate(core):
    """Machine yardstick: wall time of 200k single-block SHAKE256 calls on one core."""
    code = ("import hashlib,time;x=bytes(34);t=time.perf_counter()\n"
            "for i in range(200000): hashlib.shake_256(x).digest(32)\n"
            "print(time.perf_counter()-t)")
    out = subprocess.run(["taskset", "-c", str(core), sys.executable, "-I", "-c", code],
                         capture_output=True, text=True, check=True).stdout
    return float(out)


def proof_mutations(proof):
    n = len(proof)
    muts = [("proof/empty", b""), ("proof/truncate-1", proof[:-1]), ("proof/append-1", proof + b"\x00")]
    for name, i in (("first", 0), ("middle", n // 2), ("last", n - 1)):
        if n:
            b = bytearray(proof); b[i] ^= 0x01
            muts.append((f"proof/flip-{name}", bytes(b)))
    return muts


def median(xs):
    s = sorted(xs); return s[len(s) // 2]


def verify_case(args, case_id, rho, ctx, proof, expect):
    walls, rss, results, stages = [], [], set(), set()
    for _ in range(args.repeat):
        rc, out, wall, maxrss = measured(args.verifier, args.core,
                                         {"rho_key": rho, "context": ctx, "proof": proof.hex()})
        try:
            v = json.loads(out.decode().strip().splitlines()[-1])
        except Exception:
            v = {"result": "error", "stage": f"rc={rc}"}
        walls.append(wall); rss.append(maxrss)
        results.add(v.get("result")); stages.add(v.get("stage"))
    result = results.pop() if len(results) == 1 else "inconsistent"
    return {"id": case_id, "expect": expect, "result": result, "pass": result == expect,
            "stage": sorted(s for s in stages if s), "proof_bytes": len(proof),
            "verify_wall_ms_median": round(median(walls) * 1000, 3),
            "verify_wall_ms_max": round(max(walls) * 1000, 3),
            "peak_rss_kib_max": max(rss)}


def bench(args):
    rel, tr = load("xi_proof_relation.json"), load("xi_proof_transcript.json")
    base_ctx = tr["base"]["context"]
    report = {"host": {"machine": platform.machine(), "processor": platform.processor(),
                       "uname": " ".join(platform.uname()), "core": args.core,
                       "shake256_200k_calls_s": round(calibrate(args.core), 4)},
              "note": "Wall times include process start-up; subtract the 'noop' row for verifier cost.",
              "cases": []}
    cases = report["cases"]

    # start-up baseline: verifier on garbage input
    cases.append(verify_case(args, "noop/garbage", "00" * 32, base_ctx, b"\xff", "reject"))

    # valid relations, base context
    proofs = {}
    for v in rel["valid"]:
        rc, proof, wall, maxrss = measured(args.prover, args.core,
                                           {"xi": v["xi"], "rho_key": v["rho_key"], "context": base_ctx})
        cases.append({"id": f"prove/{v['id']}", "prover_rc": rc, "prove_wall_ms": round(wall * 1000, 3),
                      "prove_peak_rss_kib": maxrss, "proof_bytes": len(proof)})
        if rc == 0:
            proofs[v["id"]] = proof
            cases.append(verify_case(args, f"verify/{v['id']}", v["rho_key"], base_ctx, proof, "accept"))

    # invalid witnesses: prover must refuse; if it emits a proof, it must not verify
    for v in rel["invalid"]:
        rc, proof, _, _ = measured(args.prover, args.core,
                                   {"xi": v["xi"], "rho_key": v["rho_key"], "context": base_ctx})
        if rc != 0:
            cases.append({"id": f"prove/{v['id']}", "expect": "no-proof", "result": "no-proof", "pass": True})
        else:
            cases.append(verify_case(args, f"verify/{v['id']}", v["rho_key"], base_ctx, proof, "reject"))

    # transcript binding: proof for base, verified under each single-field mutation
    p = proofs.get(tr["witness_id"])
    if p is not None:
        for m in tr["mutations"]:
            cases.append(verify_case(args, m["id"], tr["rho_key"], m["context"], p, "reject"))
        # proof mutations: early rejects (encoding) and full-verification rejects
        for mid, mp in proof_mutations(p):
            cases.append(verify_case(args, mid, tr["rho_key"], base_ctx, mp, "reject"))

    report["all_pass"] = all(c.get("pass", True) for c in cases)
    text = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0 if report["all_pass"] else 1


# --- insecure toy candidate, ONLY to test the harness: the "proof" is xi itself ---
TOY_PROVER = r'''
import sys, json, hashlib
q = json.load(sys.stdin); xi = bytes.fromhex(q["xi"])
if len(xi) != 32 or hashlib.shake_256(xi + b"\x06\x05").digest(32).hex() != q["rho_key"]: sys.exit(1)
tag = hashlib.sha3_256(bytes.fromhex(q["context"]) + xi).digest()
sys.stdout.buffer.write(xi + tag)
'''
TOY_VERIFIER = r'''
import sys, json, hashlib
q = json.load(sys.stdin); p = bytes.fromhex(q["proof"])
if len(p) != 64: print(json.dumps({"result": "reject", "stage": "decode"})); sys.exit(0)
xi, tag = p[:32], p[32:]
ok = (hashlib.shake_256(xi + b"\x06\x05").digest(32).hex() == q["rho_key"]
      and hashlib.sha3_256(bytes.fromhex(q["context"]) + xi).digest() == tag)
print(json.dumps({"result": "accept" if ok else "reject", "stage": "full"}))
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prover"); ap.add_argument("--verifier")
    ap.add_argument("--core", type=int, default=0)
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        import tempfile
        d = tempfile.mkdtemp()
        for name, src in (("toy_prover.py", TOY_PROVER), ("toy_verifier.py", TOY_VERIFIER)):
            with open(os.path.join(d, name), "w") as f:
                f.write(src)
        args.prover = f"{sys.executable} -I {os.path.join(d, 'toy_prover.py')}"
        args.verifier = f"{sys.executable} -I {os.path.join(d, 'toy_verifier.py')}"
        args.repeat = min(args.repeat, 2)
    if not (args.prover and args.verifier):
        ap.error("--prover and --verifier are required (or --selftest)")
    sys.exit(bench(args))


if __name__ == "__main__":
    main()
