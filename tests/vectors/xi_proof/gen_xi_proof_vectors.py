#!/usr/bin/env python3
"""Shared fixture for the xi-proof benchmark (DISCRETE-AUTH-SPEC-001 v0.6, section 8.2).

Writes xi_proof_relation.json and xi_proof_transcript.json next to this file.

Dependencies: Python 3.11+ standard library, plus dilithium-py (pure-Python FIPS 204)
for the full ML-DSA-65 public keys. Its keygen is checked against the liboqs-derived
deposit-key vector of spec 5.1 before anything is written.

Run with:  python3 -I gen_xi_proof_vectors.py
"""
import hashlib
import json
import os
import struct

from dilithium_py.ml_dsa import ML_DSA_65

HERE = os.path.dirname(os.path.abspath(__file__))

DOMAIN = b"discrete-pq-xi-proof-v1"
SUITE_XI_PROOF = 0x0102
KEYGEN_SUFFIX = b"\x06\x05"  # FIPS 204 KeyGen_internal: xi || k || l for ML-DSA-65


def rho_key(xi: bytes, suffix: bytes = KEYGEN_SUFFIX) -> bytes:
    return hashlib.shake_256(xi + suffix).digest(32)


def sha3(b: bytes) -> bytes:
    return hashlib.sha3_256(b).digest()


def tag(label: str) -> bytes:
    """Deterministic 32-byte test value. Not a real chainId or digest."""
    return sha3(b"discrete-xi-proof-fixture-v1|" + label.encode())


def context(chain_id: bytes, spend_pub_hash: bytes, key_ref: int, digest: bytes,
            suite: int = SUITE_XI_PROOF, domain: bytes = DOMAIN) -> bytes:
    """Bound context of spec 8.2, absorbed in this order. All fields after the domain
    string have fixed length, so plain concatenation is unambiguous."""
    return (domain + struct.pack("<H", suite) + chain_id + spend_pub_hash
            + struct.pack("<I", key_ref) + digest)


# --- cross-check dilithium-py against the liboqs-derived vector of spec 5.1 ---
XI_DEPOSIT = bytes.fromhex("e7e984ab361ae47440fb5e7842cf5112165c90e1915a4805eea51c669c123d68")
pk_dep, _ = ML_DSA_65.key_derive(XI_DEPOSIT)
assert pk_dep[:32].hex() == "133ac8cf3eff208063bf0705f8e09f74ca32fa26a9943ed93654eb7aefecb10d"
assert sha3(pk_dep).hex() == "39e9d6002d3391edd1e2037d5454b38358d4996d75ea5260d1015536f81c597a"

# --- witnesses ---
WITNESSES = {
    "dado-fixture": bytes(range(32)),  # 000102..1f, cross-checked by Dado in Node and .NET
    "spec-5.1-main": bytes.fromhex("56e791279e5d6af0ffd876fb54bc739d8ea53c59f15a9bdb3c587c333a92c17a"),
    "spec-5.1-deposit-7": XI_DEPOSIT,
}
assert rho_key(WITNESSES["dado-fixture"]).hex() == "48683d91978e31eb3dddb8b0473482d2b88a5f625949fd8f58a561e696bd4c27"
assert rho_key(WITNESSES["dado-fixture"], b"\x05\x06").hex() == "33007cb7a851681cf445c941d52a3ccea829d6f486ffcc95e20cc44e98169ae2"
assert rho_key(WITNESSES["spec-5.1-main"]).hex() == "05cdbf2bc06e0c0c1e11efd24b4defe7253055512d80479a7a09884c484cea27"

keys = {}
for name, xi in WITNESSES.items():
    pk, _ = ML_DSA_65.key_derive(xi)
    assert pk[:32] == rho_key(xi)
    keys[name] = pk

# --- relation fixture ---
valid = [{"id": f"valid/{n}", "xi": xi.hex(), "rho_key": rho_key(xi).hex(), "expect": "accept"}
         for n, xi in WITNESSES.items()]

base_xi = WITNESSES["dado-fixture"]
base_rho = rho_key(base_xi)
flipped = bytearray(base_xi); flipped[0] ^= 0x01
invalid = [
    {"id": "invalid/suffix-0506",
     "why": ("statement is SHAKE256(xi || 05 06): a candidate that swaps the keygen suffix would "
             "prove it, a correct one cannot. The correct rho_key for this xi is in correct_rho_key."),
     "xi": base_xi.hex(), "rho_key": rho_key(base_xi, b"\x05\x06").hex(),
     "correct_rho_key": base_rho.hex(), "expect": "no-proof"},
    {"id": "invalid/sha3-256-padding",
     "why": ("statement is SHA3-256(xi || 06 05): same permutation, padding 0x06 instead of 0x1F. "
             "A candidate with SHA3 padding would prove it, a correct one cannot."),
     "xi": base_xi.hex(), "rho_key": sha3(base_xi + KEYGEN_SUFFIX).hex(),
     "correct_rho_key": base_rho.hex(), "expect": "no-proof"},
    {"id": "invalid/xi-bit-flip",
     "why": "witness with bit 0 of byte 0 flipped",
     "xi": bytes(flipped).hex(), "rho_key": base_rho.hex(), "expect": "no-proof"},
    {"id": "invalid/xi-31-bytes",
     "why": "31-byte witness; xi is exactly 32 bytes",
     "xi": base_xi[:31].hex(), "rho_key": base_rho.hex(), "expect": "no-proof"},
]

relation = {
    "spec": "DISCRETE-AUTH-SPEC-001 v0.6 section 8.2",
    "relation": "rho_key == SHAKE256(xi || 0x06 || 0x05)[0..32], |xi| = 32",
    "note": ("xi || 06 05 is 34 bytes, one SHAKE256 block (rate 136): a single Keccak-f[1600] "
             "permutation with SHAKE256 padding (first pad byte 0x1F, final byte 0x80)."),
    "keygen_crosscheck": "dilithium-py key_derive matches the liboqs deposit-key vector of spec 5.1",
    "valid": valid,
    "invalid": invalid,
}

# --- transcript fixture ---
spk = keys["dado-fixture"]
# A second full key with the same 32-byte prefix: only t1 differs.
spk_same_prefix = spk[:32] + bytes(b ^ 0xFF for b in spk[32:])
assert spk_same_prefix[:32] == spk[:32] and spk_same_prefix != spk

base = {
    "chain_id": tag("chain-A"),
    "spend_pub_hash": sha3(spk),
    "key_ref": 0,
    "digest_v3": tag("digest-A"),
}


def ctx_entry(cid, fields, expect, why, suite=SUITE_XI_PROOF, domain=DOMAIN):
    c = context(fields["chain_id"], fields["spend_pub_hash"], fields["key_ref"],
                fields["digest_v3"], suite, domain)
    return {"id": cid, "why": why, "expect": expect,
            "domain": domain.decode(), "suite_id": suite,
            "chain_id": fields["chain_id"].hex(),
            "spend_pub_hash": fields["spend_pub_hash"].hex(),
            "key_ref": fields["key_ref"],
            "digest_v3": fields["digest_v3"].hex(),
            "context": c.hex(), "context_sha3_256": sha3(c).hex()}


def mutated(**kw):
    f = dict(base); f.update(kw); return f


transcript = {
    "spec": "DISCRETE-AUTH-SPEC-001 v0.6 section 8.2, bound context",
    "layout": "domain ASCII || LE16(suite_id) || chain_id[32] || SHA3-256(spend_pub)[32] || LE32(key_ref) || digest_v3[32]",
    "note": ("chain_id and digest_v3 are fixed test values, not real ones. Digest v3 is not "
             "implemented yet. A proof is made for 'base' and must be rejected under every "
             "mutation; each mutation changes exactly one field."),
    "witness_id": "valid/dado-fixture",
    "xi": base_xi.hex(),
    "rho_key": base_rho.hex(),
    "spend_pub": spk.hex(),
    "base": ctx_entry("base", base, "accept", "the context the proof is made for"),
    "mutations": [
        ctx_entry("mut/chain-id", mutated(chain_id=tag("chain-B")), "reject", "other network"),
        ctx_entry("mut/spend-pub-same-prefix", mutated(spend_pub_hash=sha3(spk_same_prefix)), "reject",
                  "second full key with the same rho_key prefix (t1 inverted)"),
        ctx_entry("mut/key-ref", mutated(key_ref=3), "reject", "other input group"),
        ctx_entry("mut/digest-v3", mutated(digest_v3=tag("digest-B")), "reject", "other transaction"),
        ctx_entry("mut/suite-id", base, "reject", "other suite version", suite=0x0103),
        ctx_entry("mut/domain", base, "reject", "other domain string", domain=b"discrete-pq-xi-proof-v2"),
    ],
    "spend_pub_same_prefix": spk_same_prefix.hex(),
}

for name, obj in (("xi_proof_relation.json", relation), ("xi_proof_transcript.json", transcript)):
    with open(os.path.join(HERE, name), "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
print("ok")
