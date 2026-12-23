#!/usr/bin/env python3
"""Extract the SLH-DSA-SHAKE-192s cases used by tests/test_pq_slh_dsa.cpp from
the NIST ACVP-Server JSON files (FIPS 205 keyGen, sigGen, sigVer).

usage: gen_slh_dsa_vectors.py <ACVP-Server/gen-val/json-files> > slh_dsa_shake_192s_acvp.txt

Writes a plain "name = hex" file grouped in [sections]. Pre-hash groups are
left out: Discrete signs a 32-byte digest with the pure interface. Only a few
cases of each group are kept to keep the file small; keyGen keeps all of them.
"""
import json
import sys

PARAM = "SLH-DSA-SHAKE-192s"
KEEP = {"sigGen": 3, "sigVer": 5}


def groups(root, name):
    with open(f"{root}/SLH-DSA-{name}-FIPS205/internalProjection.json") as f:
        data = json.load(f)
    for g in data["testGroups"]:
        if g.get("parameterSet") == PARAM:
            yield g


def main(root):
    out = []
    for g in groups(root, "keyGen"):
        for t in g["tests"]:
            out.append("[keyGen]")
            out.append(f"tcId = {t['tcId']}")
            for k in ("skSeed", "skPrf", "pkSeed", "sk", "pk"):
                out.append(f"{k} = {t[k]}")
            out.append("")
    for g in groups(root, "sigGen"):
        if g.get("preHash") == "preHash":
            continue
        iface = "internal" if g["signatureInterface"] == "internal" else "pure"
        for t in g["tests"][: KEEP["sigGen"]]:
            out.append(f"[sigGen {iface}]")
            out.append(f"tcId = {t['tcId']}")
            out.append(f"sk = {t['sk']}")
            out.append(f"message = {t['message']}")
            if iface == "pure":
                out.append(f"context = {t.get('context', '')}")
            if not g["deterministic"]:
                out.append(f"addrnd = {t['additionalRandomness']}")
            out.append(f"signature = {t['signature']}")
            out.append("")
    for g in groups(root, "sigVer"):
        if g.get("preHash") == "preHash":
            continue
        iface = "internal" if g["signatureInterface"] == "internal" else "pure"
        tests = g["tests"]
        # Keep both outcomes: the first passing cases and the first failing ones.
        chosen = [t for t in tests if t["testPassed"]][:2] + [t for t in tests if not t["testPassed"]][: KEEP["sigVer"] - 2]
        for t in chosen:
            out.append(f"[sigVer {iface}]")
            out.append(f"tcId = {t['tcId']}")
            out.append(f"pk = {t['pk']}")
            out.append(f"message = {t['message']}")
            if iface == "pure":
                out.append(f"context = {t.get('context', '')}")
            out.append(f"signature = {t['signature']}")
            out.append(f"testPassed = {1 if t['testPassed'] else 0}")
            out.append("")
    sys.stdout.write("\n".join(out))


if __name__ == "__main__":
    main(sys.argv[1])
