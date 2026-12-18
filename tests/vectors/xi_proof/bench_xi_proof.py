#!/usr/bin/env python3
"""One-core benchmark harness for xi-proof candidates (spec v0.6, 8.3 rule 4).

Runs a candidate's prover and verifier as separate processes, pinned to one CPU core,
on the shared fixture, and records proof bytes, CLI wall time, in-process verifier time
and peak RSS. The run contract is in README.md; every violation is a run failure.

Usage:
  python3 -I bench_xi_proof.py --prover CMD --verifier CMD [--core 0] [--repeat 5]
                               [--timeout 120] [--block-proofs 16] [--out results.json]
  python3 -I bench_xi_proof.py --selftest

Exit status: 0 only if every required row is present and passes.
Linux only (taskset, os.wait4).
"""
import argparse
import hashlib
import json
import os
import platform
import shlex
import signal
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = ("xi_proof_relation.json", "xi_proof_transcript.json")
PROVER_REFUSED = 2  # documented clean refusal: the witness does not satisfy the statement
DOMAIN = b"discrete-pq-xi-proof-v1"
SUITE_XI_PROOF = 0x0102


def load(name):
    with open(os.path.join(HERE, name)) as f:
        return json.load(f)


def fixture_digests():
    out = {}
    for name in FIXTURES:
        with open(os.path.join(HERE, name), "rb") as f:
            out[name] = hashlib.sha3_256(f.read()).hexdigest()
    return out


def context(chain_id, spend_pub_hash, key_ref, digest):
    """Bound context of spec 8.2 (same layout as gen_xi_proof_vectors.py)."""
    return (DOMAIN + struct.pack("<H", SUITE_XI_PROOF) + chain_id + spend_pub_hash
            + struct.pack("<I", key_ref) + digest)


def run(cmd, core, payload, timeout):
    """Run cmd on one core with JSON on stdin.
    Returns dict(rc, out, wall_s, maxrss_kib, timeout); rc is None on timeout."""
    argv = ["taskset", "-c", str(core)] + shlex.split(cmd)
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    data = json.dumps(payload).encode()
    t0 = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        try:
            os.setpgid(0, 0)
            os.dup2(in_r, 0)
            os.dup2(out_w, 1)
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, 2)
            for fd in (in_r, in_w, out_r, out_w):
                os.close(fd)
            os.execvp(argv[0], argv)
        finally:
            os._exit(127)
    os.close(in_r)
    os.close(out_w)
    try:
        os.write(in_w, data)
    except BrokenPipeError:
        pass
    os.close(in_w)
    os.set_blocking(out_r, False)
    chunks, timed_out = [], False
    while True:
        try:
            while True:
                b = os.read(out_r, 65536)
                if not b:
                    break
                chunks.append(b)
        except BlockingIOError:
            pass
        wpid, status, ru = os.wait4(pid, os.WNOHANG)
        if wpid == pid:
            break
        if time.perf_counter() - t0 > timeout:
            timed_out = True
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status, ru = os.wait4(pid, 0)
            break
        time.sleep(0.0005)
    wall = time.perf_counter() - t0
    os.set_blocking(out_r, True)
    while True:
        b = os.read(out_r, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(out_r)
    return {"rc": None if timed_out else os.waitstatus_to_exitcode(status),
            "out": b"".join(chunks), "wall_s": wall, "maxrss_kib": ru.ru_maxrss,
            "timeout": timed_out}


def parse_verdict(r, keys):
    """Verifier contract: exit 0 and exactly one JSON line holding the given keys."""
    if r["timeout"]:
        return None, "timeout"
    if r["rc"] != 0:
        return None, f"exit {r['rc']}"
    lines = [l for l in r["out"].decode(errors="replace").splitlines() if l.strip()]
    if len(lines) != 1:
        return None, f"{len(lines)} response lines"
    try:
        v = json.loads(lines[0])
    except ValueError:
        return None, "response is not JSON"
    if not isinstance(v, dict):
        return None, "response is not an object"
    for k in keys:
        if k not in v:
            return None, f"response lacks '{k}'"
    return v, None


def calibrate(core):
    """Machine yardstick: wall time of 200k single-block SHAKE256 calls on one core."""
    code = ("import hashlib,time;x=bytes(34);t=time.perf_counter()\n"
            "for i in range(200000): hashlib.shake_256(x).digest(32)\n"
            "print(time.perf_counter()-t)")
    out = subprocess.run(["taskset", "-c", str(core), sys.executable, "-I", "-c", code],
                         capture_output=True, text=True, check=True).stdout
    return float(out)


def median(xs):
    s = sorted(xs)
    return s[len(s) // 2]


class Run:
    def __init__(self, args):
        self.a = args
        self.rows = []
        self.failures = []

    def fail(self, row_id, why):
        self.failures.append({"id": row_id, "why": why})

    def verify(self, row_id, rho, ctx, proof, expect, need_stage=None):
        walls, rss, ins, verdicts = [], [], [], []
        for _ in range(self.a.repeat):
            r = run(self.a.verifier, self.a.core,
                    {"op": "verify", "rho_key": rho, "context": ctx, "proof": proof.hex()},
                    self.a.timeout)
            v, err = parse_verdict(r, ("result", "stage"))
            if not err and v["result"] not in ("accept", "reject"):
                err = f"result '{v['result']}'"
            if err:
                self.fail(row_id, f"verifier contract: {err}")
                self.rows.append({"id": row_id, "expect": expect, "result": "run-failure",
                                  "pass": False, "error": err})
                return
            walls.append(r["wall_s"])
            rss.append(r["maxrss_kib"])
            verdicts.append(v)
            if isinstance(v.get("verify_ns"), int):
                ins.append(v["verify_ns"])
        results = {v["result"] for v in verdicts}
        stages = sorted({str(v["stage"]) for v in verdicts})
        result = results.pop() if len(results) == 1 else "inconsistent"
        ok = result == expect
        if not ok:
            self.fail(row_id, f"expected {expect}, got {result}")
        elif need_stage and stages != [need_stage]:
            ok = False
            self.fail(row_id, f"expected stage '{need_stage}', got {stages}")
        row = {"id": row_id, "expect": expect, "result": result, "pass": ok, "stage": stages,
               "proof_bytes": len(proof),
               "cli_wall_ms_samples": [round(w * 1000, 3) for w in walls],
               "cli_wall_ms_median": round(median(walls) * 1000, 3),
               "peak_rss_kib_max": max(rss)}
        if len(ins) == len(verdicts):
            row["inproc_verify_ms_samples"] = [round(n / 1e6, 3) for n in ins]
            row["inproc_verify_ms_median"] = round(median(ins) / 1e6, 3)
        self.rows.append(row)

    def prove(self, row_id, xi, rho, ctx, expect_proof, op="prove"):
        r = run(self.a.prover, self.a.core, {"op": op, "xi": xi, "rho_key": rho, "context": ctx},
                self.a.timeout)
        row = {"id": row_id, "op": op, "prover_rc": r["rc"], "timeout": r["timeout"],
               "prove_wall_ms": round(r["wall_s"] * 1000, 3), "prove_peak_rss_kib": r["maxrss_kib"]}
        if r["timeout"]:
            row["pass"] = False
            self.fail(row_id, "prover timeout")
        elif expect_proof:
            row["pass"] = r["rc"] == 0 and len(r["out"]) > 0
            row["proof_bytes"] = len(r["out"])
            if not row["pass"]:
                self.fail(row_id, f"no proof (exit {r['rc']}, {len(r['out'])} bytes)")
        else:
            row["pass"] = r["rc"] == PROVER_REFUSED and len(r["out"]) == 0
            if not row["pass"]:
                self.fail(row_id, f"expected clean refusal (exit {PROVER_REFUSED}, no output), "
                                  f"got exit {r['rc']} with {len(r['out'])} bytes")
        self.rows.append(row)
        return r["out"] if (row["pass"] and expect_proof) else None


def block_items(n, chain_id_hex):
    """Bounded block: the first half distinct keys, the second half one key with
    repeated keyRefs. Every item has its own digest."""
    items = []
    chain_id = bytes.fromhex(chain_id_hex)
    for i in range(n):
        le = i.to_bytes(4, "little")
        if i < n // 2:
            xi = hashlib.sha3_256(b"xi-proof-block-key|" + le).digest()
            spend_hash = hashlib.sha3_256(b"xi-proof-block-spend|" + le).digest()
            key_ref, profile = 0, "distinct-key"
        else:
            xi = hashlib.sha3_256(b"xi-proof-block-key|repeated").digest()
            spend_hash = hashlib.sha3_256(b"xi-proof-block-spend|repeated").digest()
            key_ref, profile = i, "repeated-keyref"
        rho = hashlib.shake_256(xi + b"\x06\x05").digest(32)
        digest = hashlib.sha3_256(b"xi-proof-block-digest|" + le).digest()
        items.append({"xi": xi.hex(), "rho_key": rho.hex(),
                      "context": context(chain_id, spend_hash, key_ref, digest).hex(),
                      "profile": profile})
    return items


def bench(args):
    rel, tr = load(FIXTURES[0]), load(FIXTURES[1])
    base_ctx = tr["base"]["context"]
    R = Run(args)
    report = {"fixtures_sha3_256": fixture_digests(),
              "params": {"core": args.core, "repeat": args.repeat, "timeout_s": args.timeout,
                         "block_proofs": args.block_proofs},
              "host": {"processor": platform.processor(), "uname": " ".join(platform.uname()),
                       "shake256_200k_calls_s": round(calibrate(args.core), 4)}}

    # start-up only: the verifier answers {"op":"noop"} without verifying anything
    r = run(args.verifier, args.core, {"op": "noop"}, args.timeout)
    v, err = parse_verdict(r, ("result",))
    noop_ok = not err and v.get("result") == "noop"
    if not noop_ok:
        R.fail("startup/noop", f"verifier must answer {{\"result\":\"noop\"}} ({err or v})")
    R.rows.append({"id": "startup/noop", "pass": noop_ok, "cli_wall_ms": round(r["wall_s"] * 1000, 3),
                   "peak_rss_kib": r["maxrss_kib"]})

    # valid witnesses: a missing proof is a failure, never a skip
    proofs = {}
    for c in rel["valid"]:
        p = R.prove(f"prove/{c['id']}", c["xi"], c["rho_key"], base_ctx, True)
        if p is not None:
            proofs[c["id"]] = p
            R.verify(f"verify/{c['id']}", c["rho_key"], base_ctx, p, "accept")

    # invalid statements: the documented clean refusal is required
    for c in rel["invalid"]:
        R.prove(f"prove/{c['id']}", c["xi"], c["rho_key"], base_ctx, False)

    base_proof = proofs.get(tr["witness_id"])
    if base_proof is None:
        R.fail("transcript/*", "no proof for the transcript witness; transcript rows could not run")
    else:
        for m in tr["mutations"]:
            R.verify(m["id"], tr["rho_key"], m["context"], base_proof, "reject")
        n = len(base_proof)
        flipped = bytearray(base_proof)
        flipped[n // 2] ^= 0x01
        for mid, mp in (("malformed/empty", b""), ("malformed/truncate-1", base_proof[:-1]),
                        ("malformed/append-1", base_proof + b"\x00"),
                        ("malformed/flip-middle", bytes(flipped))):
            R.verify(mid, tr["rho_key"], base_ctx, mp, "reject")
        # candidate-supplied well-formed invalid proof: must reach the full verifier
        wf = R.prove("prove/well-formed-invalid", tr["xi"], tr["rho_key"], base_ctx, True,
                     op="well_formed_invalid")
        if wf is not None:
            R.verify("verify/well-formed-invalid", tr["rho_key"], base_ctx, wf, "reject",
                     need_stage="full")

    # bounded block replay on one core
    items = block_items(args.block_proofs, tr["base"]["chain_id"])
    blk = []
    for i, it in enumerate(items):
        p = R.prove(f"block/prove/{i}", it["xi"], it["rho_key"], it["context"], True)
        if p is None:
            break
        blk.append({"rho_key": it["rho_key"], "context": it["context"], "proof": p.hex()})
    if len(blk) != len(items):
        R.fail("block/replay", "block replay not run: a block proof is missing")
    else:
        r = run(args.verifier, args.core, {"op": "verify_block", "items": blk}, args.timeout)
        v, err = parse_verdict(r, ("results",))
        good = (not err and isinstance(v["results"], list) and len(v["results"]) == len(blk)
                and all(x == "accept" for x in v["results"]))
        if not good:
            R.fail("block/replay", f"block replay failed ({err or 'results'})")
        row = {"id": "block/replay", "pass": good, "proofs": len(blk),
               "profiles": {"distinct-key": len(blk) // 2, "repeated-keyref": len(blk) - len(blk) // 2},
               "proof_bytes_total": sum(len(x["proof"]) // 2 for x in blk),
               "cli_wall_ms": round(r["wall_s"] * 1000, 3), "peak_rss_kib": r["maxrss_kib"]}
        if not err and isinstance(v.get("verify_ns"), int):
            row["inproc_verify_ms"] = round(v["verify_ns"] / 1e6, 3)
        R.rows.append(row)

    report["rows"] = R.rows
    report["failures"] = R.failures
    report["all_pass"] = not R.failures
    text = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0 if report["all_pass"] else 1


# ---------------------------------------------------------------------------------------
# Insecure toy candidate, ONLY to test the harness: its "proof" contains xi in clear.
TOY_COMMON = r'''
import sys, json, hashlib, time
def ok(xi, rho, ctx, tag):
    return (len(xi) == 32 and hashlib.shake_256(xi + b"\x06\x05").digest(32).hex() == rho
            and hashlib.sha3_256(bytes.fromhex(ctx) + xi).digest() == tag)
'''
TOY_PROVER = TOY_COMMON + r'''
q = json.load(sys.stdin); xi = bytes.fromhex(q["xi"])
if len(xi) != 32 or hashlib.shake_256(xi + b"\x06\x05").digest(32).hex() != q["rho_key"]: sys.exit(2)
tag = hashlib.sha3_256(bytes.fromhex(q["context"]) + xi).digest()
if q.get("op") == "well_formed_invalid": tag = bytes([tag[0] ^ 1]) + tag[1:]
sys.stdout.buffer.write(b"TOY1" + xi + tag)
'''
TOY_VERIFIER = TOY_COMMON + r'''
q = json.load(sys.stdin)
def one(rho, ctx, p):
    if len(p) != 68 or p[:4] != b"TOY1": return "reject", "decode"
    return ("accept" if ok(p[4:36], rho, ctx, p[36:]) else "reject"), "full"
if q["op"] == "noop":
    print(json.dumps({"result": "noop"})); sys.exit(0)
t = time.perf_counter_ns()
if q["op"] == "verify_block":
    res = [one(i["rho_key"], i["context"], bytes.fromhex(i["proof"]))[0] for i in q["items"]]
    print(json.dumps({"results": res, "verify_ns": time.perf_counter_ns() - t})); sys.exit(0)
r, s = one(q["rho_key"], q["context"], bytes.fromhex(q["proof"]))
print(json.dumps({"result": r, "stage": s, "verify_ns": time.perf_counter_ns() - t}))
'''
# Broken candidates for the harness's own regression test (Dado's reproduced cases first).
BROKEN = {
    "valid prover exits 3 after writing a proof": (
        TOY_PROVER.replace('sys.stdout.buffer.write(b"TOY1" + xi + tag)',
                           'sys.stdout.buffer.write(b"TOY1" + xi + tag); sys.exit(3)'), TOY_VERIFIER),
    "verifier prints accept then exits 5": (TOY_PROVER, TOY_VERIFIER + "\nsys.exit(5)\n"),
    "prover crashes (exit 1) on an invalid witness": (TOY_PROVER.replace("sys.exit(2)", "sys.exit(1)"),
                                                     TOY_VERIFIER),
    "verifier prints two lines": (TOY_PROVER, TOY_VERIFIER + "\nprint('{}')\n"),
    "well-formed invalid proof rejected at decode": (
        TOY_PROVER.replace('tag = bytes([tag[0] ^ 1]) + tag[1:]', 'xi = xi[:31]'), TOY_VERIFIER),
    "verifier hangs": (TOY_PROVER, TOY_VERIFIER.replace("q = json.load(sys.stdin)",
                                                        "q = json.load(sys.stdin)\nif q['op'] == 'verify': time.sleep(60)")),
}


def write_toy(d, prover_src, verifier_src):
    pp, vp = os.path.join(d, "p.py"), os.path.join(d, "v.py")
    with open(pp, "w") as f:
        f.write(prover_src)
    with open(vp, "w") as f:
        f.write(verifier_src)
    return f"{sys.executable} -I {pp}", f"{sys.executable} -I {vp}"


def selftest(args):
    import contextlib
    import io
    import tempfile
    args.repeat = 1
    args.block_proofs = min(args.block_proofs, 4)
    out = args.out
    args.prover, args.verifier = write_toy(tempfile.mkdtemp(), TOY_PROVER, TOY_VERIFIER)
    with contextlib.redirect_stdout(io.StringIO()):
        good = bench(args)
    print(f"toy candidate: {'pass' if good == 0 else 'FAIL'}")
    args.out = None
    all_caught = True
    for name, (ps, vs) in BROKEN.items():
        args.prover, args.verifier = write_toy(tempfile.mkdtemp(), ps, vs)
        args.timeout = 3.0 if "hangs" in name else 120.0
        with contextlib.redirect_stdout(io.StringIO()):
            rc = bench(args)
        all_caught &= rc != 0
        print(f"broken, {name}: {'caught' if rc != 0 else 'NOT CAUGHT'}")
    args.out = out
    return 0 if (good == 0 and all_caught) else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prover")
    ap.add_argument("--verifier")
    ap.add_argument("--core", type=int, default=0)
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--block-proofs", type=int, default=16)
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        sys.exit(selftest(args))
    if not (args.prover and args.verifier):
        ap.error("--prover and --verifier are required (or --selftest)")
    sys.exit(bench(args))


if __name__ == "__main__":
    main()
