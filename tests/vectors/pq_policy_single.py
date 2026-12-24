#!/usr/bin/env python3
"""Independent reference for the SINGLE policy vectors pinned in
tests/test_pq_policy.cpp (DISCRETE-AUTH-SPEC-001 v0.6, 6.1 and 6.4, nullifier
v2 of 7.2). Standard library only.

SLH-DSA key generation itself is checked against the NIST ACVP vectors in
test_pq_slh_dsa.cpp; this script stops at the three 24-byte seeds and takes the
public key as input (PK_HEX below, the output of KeyGen_internal on them).

"""
import hashlib
import hmac

SEED_MASTER = bytes(range(32))
RHO = bytes(range(0x20, 0x40))
PREV_TXID = bytes(range(0x40, 0x60))
PREV_INDEX = 7
PK_HEX = "4484dd19107496b5201d3db76ce1e025a36f3736e3a16f2e54159c604acc246192584a57cefb0adbf9c41f7cc54e7bbd"  # KeyGen_internal of the seeds below


def sha3(*parts):
    return hashlib.sha3_256(b"".join(parts)).digest()


def hkdf_sha3_256(ikm, info, length=32, salt=b"\x00" * 32):
    prk = hmac.new(salt, ikm, hashlib.sha3_256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha3_256).digest()
        okm += t
        i += 1
    return okm[:length]


def single_policy(pk):
    key_hash = sha3(b"discrete-pq-policy-key-v1", pk)
    return bytes([0x01, 0x04]) + (0x0101).to_bytes(2, "little") + key_hash + (0).to_bytes(2, "little") + b"\x00" * 32


def main():
    recovery_seed = hkdf_sha3_256(SEED_MASTER, b"discrete-pq-recovery-root-v1")
    expanded = hashlib.shake_256(recovery_seed).digest(72)
    print("recovery_seed =", recovery_seed.hex())
    print("sk_seed       =", expanded[:24].hex())
    print("sk_prf        =", expanded[24:48].hex())
    print("pk_seed       =", expanded[48:72].hex())
    if True:
        pk = bytes.fromhex(PK_HEX)
        policy = single_policy(pk)
        ph = sha3(b"discrete-pq-policy-v1", policy)
        print("policy        =", policy.hex())
        print("policy_hash   =", ph.hex())
        print("spend_commit  =", sha3(b"discrete-pq-policy-commit-v1", ph, RHO).hex())
        print("nullifier_v2  =", sha3(b"discrete-pq-nullifier-v2", ph, RHO, PREV_TXID,
                                      PREV_INDEX.to_bytes(4, "little")).hex())


if __name__ == "__main__":
    main()
