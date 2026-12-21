# DISCRETE-AUTH-SPEC-001 — Authorization suites, policy outputs and recovery

| | |
|---|---|
| Status | Non-normative draft v0.6 |
| Date | 2026-12-17 |
| Scope | Surviving a cryptanalytic break of the primitives Discrete relies on, ML-DSA-65 first |
| Based on | `master` `a39f0c2`, PQ wire format and ownership model docs, design reviews by Chi, Mira and Dado (v0.6 binding and QROM requirements: Chi; selection gates, limits and the v0.5 fallback correction: Dado) |
| Changes in v0.6 | Section 8: commit-reveal rescue (v0.5, `386c253`) is replaced by a ξ-proof, a hash-only zero-knowledge proof of knowledge of ξ that signs the spending transaction. Commit-reveal stays as the fallback (8.3). |

## 1. Summary

Every Discrete spend key already carries a hash anchor. The wallet derives a 32-byte seed
ξ = HKDF-SHA3-256(seedMaster, domain) and calls `ML-DSA.KeyGen_internal(ξ)`. FIPS 204
computes ρ = SHAKE256(ξ ‖ k ‖ l)[0..32] and stores ρ as the first 32 bytes of the public
key. A lattice break lets an attacker forge signatures or recover (s1, s2), but not ξ,
because ξ is a SHAKE preimage. So knowing ξ proves ownership with nothing but a hash.

This holds for every key the reference code has ever produced, back to genesis
(section 8.1). The protocol therefore only needs **dormant rules** that switch on when a
break is proven or a height is scheduled:

1. a registry of primitives and suites with a `RECOVERY_ONLY` state;
2. a RECOVERY path for legacy outputs whose witness is a zero-knowledge proof of knowledge
   of ξ that signs the transaction (a ξ-proof);
3. a NUMS canary that activates `RECOVERY_ONLY` automatically on a proven forgery;
4. a hash-based (SLH-DSA) suite for coins moved after a break.

Policy outputs (recoverable, vault, guarded) are optional extras on top.

A break of the math becomes a scheduled upgrade, not a confiscation.

## 2. Goals and non-goals

Goals:

- A break of ML-DSA-65 does not mean loss of coins, provided the network switches the
  primitive to `RECOVERY_ONLY`.
- Zero extra bytes on unspent outputs until the rules fire.
- ML-DSA and ML-KEM breaks are handled independently.
- Suite state changes only by consensus rule at a known height or by a proven canary
  spend, deterministically under reorgs, mempool revalidation and history sync.
- A fixed set of policy templates; no script language.
- No expiry: the right to rescue never lapses.

Non-goals:

- Protection against seed theft. Lifeboat-style recovery protects against cryptanalysis
  only; seed theft needs a vault or guarded output with an independent key (section 6.5).
- Dual-PQ (hybrid KEM) delivery: a separate spec after HQC is standardized.
- A break of SHA3/SHAKE: every commitment depends on it, so it is outside the model.
- Hidden-amount constructions and supply proofs: only the interface points (section 10).
- Who decides a manual activation: only the mechanics are specified here.

## 3. Design principles

1. **Policy lives in `spendCommit`.** A new domain `discrete-pq-policy-commit-v1`
   replaces `discrete-pq-spend-commit-v1` for policy outputs. Output types `0x10` and
   `0x11` keep their layout; the policy becomes visible only when spent.
2. **Authorization and delivery are separate axes.** The ownership suite is named in the
   policy; the delivery suite is given by the output type. A single monolithic suite id
   would force an ownership migration when only the KEM breaks, and vice versa.
3. **Domain separation prevents downgrade.** Legacy and policy commitments use different
   domains. Passing a policy output off as legacy requires a SHA3-256 preimage.
4. **Recovery is never an OR alternative in normal operation.** An OR policy is as weak as
   its weakest scheme. The recovery path is accepted only in `RECOVERY_ONLY`.
5. **Cryptanalysis breaks primitives, not suites.** Emergency transitions are keyed by
   primitive and applied atomically to every suite that uses it.
6. **Minimal consensus change:** fixed templates, one new input form, digest v3,
   nullifier v2, a state table.

## 4. Primitives, suites and lifecycle

### 4.1 Primitives

| primitiveId | Primitive | Used by |
|---|---|---|
| `0x01` | ML-DSA-65 | suites `0x0001`, `0x0002`, DiscretePower block signatures |
| `0x02` | SLH-DSA-SHAKE-192s | suite `0x0101` |
| `0x03` | ML-KEM-768 | delivery suite `0x10` |
| `0x04` | ξ-proof system (8.3, not chosen yet) | suite `0x0102` |

An emergency transition (canary or manual activation) is declared for a primitive and
applies atomically to every suite built on it. A suite's effective state is the worst of
its primitives' states and its own scheduled state.

### 4.2 Ownership suites

| suiteId | Name | Scheme | Role |
|---|---|---|---|
| `0x0001` | `LEGACY_MLDSA65` | ML-DSA-65, domain `discrete-pq-spend-commit-v1` | every existing output; no recovery key |
| `0x0002` | `MLDSA65` | ML-DSA-65 (FIPS 204) | primary key in a policy |
| `0x0101` | `SLHDSA_SHAKE_192S` | SLH-DSA-SHAKE-192s (FIPS 205) | default destination after a break, recovery key, vault second key |
| `0x0102` | `XI_PROOF` | ξ-proof over ρ_key (section 8) | RECOVERY path of legacy outputs |

`0x0003–0x00FF` are reserved for future primary schemes, `0x0103–0x01FF` for hash-based
recovery schemes.

### 4.3 Ownership states

There are three states. `RECOVERY_ONLY` is terminal. There is no `RETIRED` state for
ownership: only the normal path is ever switched off, and the right to rescue is
permanent, because an expiry date on ownership would contradict "no confiscation".

| State | Normal path | Rescue (recovery key or ξ) | Next |
|---|---|---|---|
| `ACTIVE` | yes | no | `DEPRECATED` or `RECOVERY_ONLY` |
| `DEPRECATED` | only for outputs created below the deprecation height | no | `RECOVERY_ONLY` (planned or on a break) |
| `RECOVERY_ONLY` | no | yes, forever | — (terminal) |

Consensus cannot check at creation time that an output avoids a deprecated suite, because
the policy is hidden in `spendCommit`. The rule is enforced at spend time instead: the
normal path is rejected if the output was created at or above the deprecation height of
its primary suite.

Transitions never go backwards. Each transition is a hard-fork table entry or a proven
canary spend. Nodes revalidate the mempool at each activation height.

### 4.4 Delivery suites

The delivery suite is given by the output type: `0x10` is ML-KEM-768 + ChaCha20-Poly1305
with `out-context-v2`; `0x11` (coinbase) has no delivery. `0x12` stays reserved. A KEM break exposes privacy but cannot steal coins, so delivery suites only use
`ACTIVE`, `DEPRECATED` and `RETIRED`.

## 5. Spend-key hash anchor (derivation invariant)

The rescue in section 8 is only sound while every spend key is seed-derived. This was
accidental; it is now a rule:

| Risk | Protection | Status |
|---|---|---|
| liboqs upgrade or a changed derand patch alters keygen | `dsa_keygen_from_seed` checks ρ in `detail::validate_dsa_keygen_seed`, clears the secret key and throws on mismatch; note in `external/liboqs/UPSTREAM.md` | implemented (PR #9), unit-tested |
| random keygen used for a spend key | random `dsa_keygen()` removed; tests use seeded keys | implemented (PR #9) |
| HKDF derivation or domain changes | known-answer test with vectors computed outside this code base | implemented |
| the test exists but never runs | `PqDomainsTests` added to the CI security job | implemented |
| import of a raw ML-DSA secret | no such path: wallets import only seedMaster or the mnemonic; keep it that way | verified |
| third-party wallets (JS web wallet, hardware) | normative test vectors (section 5.1) in their test suites | open |
| a consensus branch that predates the guard (the hidden-amounts branch still has random `dsa_keygen()`) | merge master into every consensus branch before its fork, so the guard and `PqDomainsTests` come with it | open |
| a new signature scheme in the registry | admission rule: the public key must commit to a hash of its seed, or the scheme must carry a separate recovery commitment | spec rule |

Consensus cannot verify that someone else's key is anchored; only the owner knows ξ. The
protection lives in wallet code, tests and this spec.

### 5.1 Test vectors

seedMaster = `000102…1f` (32 bytes, counting up).

| Value | Hex |
|---|---|
| ξ = HKDF-SHA3-256(seedMaster, `discrete-pq-spend-root-v1`) | `56e791279e5d6af0ffd876fb54bc739d8ea53c59f15a9bdb3c587c333a92c17a` |
| spend pub[0..32] = SHAKE256(ξ ‖ 06 ‖ 05)[0..32] | `05cdbf2bc06e0c0c1e11efd24b4defe7253055512d80479a7a09884c484cea27` |
| SHA3-256(spend pub) | `c1e326f1c0134e10c5314ad5047138b6fcf76b9f1ab71458e6806ae4428691b1` |
| ξ_d = HKDF(seedMaster, `discrete-pq-deposit-spend-v1` ‖ LE32(7)) | `e7e984ab361ae47440fb5e7842cf5112165c90e1915a4805eea51c669c123d68` |
| deposit pub[0..32] | `133ac8cf3eff208063bf0705f8e09f74ca32fa26a9943ed93654eb7aefecb10d` |
| SHA3-256(deposit pub) | `39e9d6002d3391edd1e2037d5454b38358d4996d75ea5260d1015536f81c597a` |

ξ and ρ were computed independently in Python (`hmac` + `hashlib.sha3_256`,
`hashlib.shake_256`); the full-key hashes were cross-checked against OpenSSL's ML-DSA-65 and pin
wallet-restore compatibility.

## 6. Policy outputs (optional)

### 6.1 Encoding

A policy is 70 bytes:

| Field | Size | Value |
|---|---|---|
| `version` | 1 | `0x01` |
| `template` | 1 | `0x01` RECOVERABLE, `0x02` VAULT, `0x03` reserved (inheritance), `0x04` SINGLE, `0x05` GUARDED |
| `primarySuite` | LE16 | e.g. `0x0002`, or `0x0101` for SINGLE rescue destinations |
| `primaryKeyHash` | 32 | SHA3-256(`discrete-pq-policy-key-v1` ‖ primaryPub) |
| `recoverySuite` | LE16 | `0x0101`, or `0` for SINGLE |
| `recoveryKeyHash` | 32 | SHA3-256(`discrete-pq-recovery-key-v1` ‖ recoveryPub), or zero for SINGLE |

```
policyHash  = SHA3-256("discrete-pq-policy-v1" || policy)
spendCommit = SHA3-256("discrete-pq-policy-commit-v1" || policyHash || rho)
```

Unknown `version`, `template` or suite values are rejected at spend time.

### 6.2 Templates

| Template | Normal path | Recovery path (`RECOVERY_ONLY` only) | Use |
|---|---|---|---|
| `0x01` RECOVERABLE | primary signature | recovery signature | recovery with an established SLH-DSA signature |
| `0x02` VAULT | primary **and** recovery signatures | recovery signature | cold storage with an offline key |
| `0x04` SINGLE | primary signature | — | rescue destination on `0x0101` |
| `0x05` GUARDED | primary alone, but only into an unvaulting output with `unlockHeight = h + T` | recovery key may claw back before `h + T`, ignoring `unlockHeight` | daily key plus cold claw-back key |

### 6.3 Addresses and the account registry

A sender needs only the recipient's `policyHash`, not the 1952-byte `spend_pub`. Address
v2 = ML-KEM view pub ‖ `policyHash`, about 1.9 KB shorter. H-I-A-C registry records v2
hold the same. Linkability is unchanged: one `policyHash` per wallet is revealed at spend
time, as `spend_pub` is today.

### 6.4 Recovery-key derivation

- recovery seed = HKDF-SHA3-256(seedMaster, `discrete-pq-recovery-root-v1`);
- SK.seed, SK.prf and PK.seed (3 × 24 bytes) are expanded from it with SHAKE256 for
  SLH-DSA-SHAKE-192s;
- the existing mnemonic yields the recovery key without a new backup. This diversifies
  algorithms, not secrets, which is enough against cryptanalysis.

### 6.5 Protecting new outputs from seed theft

An independent recovery key protects against theft of the main seed only if all four hold:

1. **Independent secret:** a separate mnemonic on a separate device. A key from
   `recovery-root-v1` of the same seed is stolen with the seed. Mining sends seedMaster to
   the daemon, so a mining machine is always hot.
2. **The recovery key is needed on the normal path:** VAULT or GUARDED. RECOVERABLE does
   not help: the thief simply spends with the main key.
3. **No bypass:** the ξ-proof never applies to policy outputs, and the keys behind an H-I-A-C
   number cannot be changed with the main key alone. The registry is immutable today;
   this is a binding rule for any future rotation.
4. **Everything under the same policy:** change and deposit addresses use the same
   recovery key.

Not protected: outputs created before switching to a vault, privacy (the thief holds the
view key), and simultaneous theft of both secrets.

## 7. Spending

### 7.1 Input fields

| Field | Size | When |
|---|---|---|
| `prevTxid`, `prevOutIndex` | 32 + LE32 | always |
| `form` | 1 | `0x01` LEGACY, `0x02` POLICY |
| `path` | 1 | `0x00` NORMAL, `0x01` RECOVERY |
| `policy` | 70 | `form = POLICY` |
| `primaryPub` | suite-defined (1952 for ML-DSA-65, 48 for SLH-DSA-192s) | NORMAL |
| `recoveryPub` | suite-defined (48) | RECOVERY, and NORMAL for VAULT |
| `rho` | 32 | always |
| `sigPrimary` | suite-defined (3309 for ML-DSA-65, 16 224 for SLH-DSA-192s) | NORMAL |
| `sigRecovery` | suite-defined (16 224) | RECOVERY, and NORMAL for VAULT |
| `spendPub` | 1952 | LEGACY, both paths |
| `xiProof` | proof-system-defined (8.3) | LEGACY, RECOVERY |

### 7.2 Digest v3 and nullifier v2

`discrete-pq-tx-sign-v2` already exists in `PqDerive.cpp` (chainId, v1 body, per-input
`keyRef` and `inputIndex`) and is gated by `PQ_TRANSCRIPT_V2_HEIGHT`, still unscheduled.
Digest v3 uses domain `discrete-pq-tx-sign-v3`, builds on v2 and adds per input `form`,
`path`, `policyHash`, hashes of revealed keys and `rho`. `keyRef` grouping is kept:
policy inputs with the same `policyHash` share the first group input's signatures.
Signature fields are excluded. In VAULT both signatures sign the same digest.

```
nullifier_v2 = SHA3-256("discrete-pq-nullifier-v2" || policyHash || rho || prevTxid || LE32(prevOutIndex))
```

Every outpoint has exactly one nullifier, fixed by the form of its output (legacy → v1,
policy → v2), whatever path spends it.

### 7.3 Policy input verification

```cpp
bool verifyPolicyInput(const PqInputV3& in, const Output& prev, uint32_t h,
                       const Hash& digest, const Tx& tx) {
    Policy p = parsePolicy(in.policy);             // version 1, template in {1, 2, 4, 5}
    Hash ph = sha3("discrete-pq-policy-v1", in.policy);
    require(sha3("discrete-pq-policy-commit-v1", ph, in.rho) == prev.spendCommit);

    SuiteState st = suiteState(p.primarySuite, h);
    if (in.path == NORMAL) {
        bool fresh = prev.creationHeight >= deprecationHeight(p.primarySuite);
        require(st == ACTIVE || (st == DEPRECATED && !fresh));
        require(keyHash(in.primaryPub) == p.primaryKeyHash);
        require(verifySig(p.primarySuite, in.primaryPub, digest, in.sigPrimary));
        if (p.tmpl == VAULT) {
            require(recoveryKeyHash(in.recoveryPub) == p.recoveryKeyHash);
            require(verifySig(p.recoverySuite, in.recoveryPub, digest, in.sigRecovery));
        }
        if (p.tmpl == GUARDED) require(allOutputsAreUnvaulting(tx, p, h));
    } else {                                        // RECOVERY
        require(p.tmpl != SINGLE && st == RECOVERY_ONLY);   // SINGLE has no recovery key
        require(suiteState(p.recoverySuite, h) == ACTIVE);
        require(recoveryKeyHash(in.recoveryPub) == p.recoveryKeyHash);
        require(verifySig(p.recoverySuite, in.recoveryPub, digest, in.sigRecovery));
        require(allOutputsUseActiveDeliverySuites(tx, h));
    }
    return true;
}
```

A LEGACY input on the NORMAL path verifies as today, plus: suite `0x0001` is `ACTIVE`, or
`DEPRECATED` with the output created below the deprecation height. On the RECOVERY path it
verifies `spendCommit` from `spendPub` and `rho` as today, then the ξ-proof over
ρ_key = `spendPub[0..32]` and the bound context of 8.2 instead of the ML-DSA signature (8.2).

## 8. Rescue of legacy outputs (ξ-proof)

The owner proves knowledge of ξ without revealing it, and the proof signs the spending
transaction. Every legacy output already commits to the public half: its `spendCommit`
commits to `spend_pub`, whose first 32 bytes are ρ_key = SHAKE256(ξ ‖ 6 ‖ 5)[0..32]. The
key is not published by the output; it is committed there since genesis and disclosed when
the output is spent. A ξ-proof is therefore a hash-based signature under a key every
output has committed to. Rescue needs no commit, no reveal, no binding state and no
waiting period.

Two different values are both called rho elsewhere and must not be confused:

- **ρ_key** = `spend_pub[0..32]`, the ML-DSA public-key prefix derived from ξ;
- **rho_out**, the per-output opening in
  `spendCommit = SHA3-256("discrete-pq-spend-commit-v1" || spend_pub || rho_out)`, carried
  in the input field `rho` (7.1).

### 8.1 Which outputs can be rescued

Verified against `master` `a39f0c2`: `deriveSpendSeed` = HKDF-SHA3-256(seedMaster,
`discrete-pq-spend-root-v1`), passed as ξ to `OQS_SIG_ml_dsa_65_keypair_derand`; the
patched `crypto_sign_keypair_derand` in vendored liboqs 0.13.0 computes
ρ = SHAKE256(ξ ‖ 6 ‖ 5). Every keygen call site in `src/` goes through `PqSeed`.

| Outputs | ξ reproducible | Why |
|---|---|---|
| ordinary wallet outputs (main key) | yes, from the mnemonic or wallet file | one `spend_pub` per wallet |
| Spec-1 deposit addresses | yes, one ξ per index | HKDF(seedMaster, `deposit-spend-v1` ‖ LE32(index)) |
| SingleKeyIndex deposits | yes | on the main key |
| coinbase | yes | `deriveMinerPqKeys` always uses the wallet's main key |
| genesis Treasury Reserve | yes, if the offline mnemonics are kept | `admin-tools` uses the same derivation |
| third-party wallet keys | unknown | depends on their derivation; needs the vectors in 5.1 |
| keys from random keygen | — | no random spend-key path exists since PR #9 |
| lost seed | no | lost without any break too |

Many outputs on one key is the norm: all non-deposit outputs and all coinbase of a wallet
share one `spend_pub`, so one proof covers them all.

### 8.2 Rule

In `RECOVERY_ONLY` a LEGACY input may take the RECOVERY path (7.1). Its witness is a
ξ-proof instead of an ML-DSA signature:

- **statement:** ρ_key = `spend_pub[0..32]`, where `spend_pub` is the exact encoded key
  that every consumed output of the group opens to with its own rho_out;
- **witness:** a 32-byte ξ with SHAKE256(ξ ‖ 0x06 ‖ 0x05)[0..32] = ρ_key;
- **bound context:** the Fiat–Shamir transcript absorbs, in this order,
  `discrete-pq-xi-proof-v1` ‖ LE16(suiteId = `0x0102`) ‖ chainId ‖ SHA3-256(`spend_pub`)
  ‖ LE32(keyRef) ‖ digest v3 (7.2). keyRef is the index of the first input of the group
  the proof authorizes. A proof is valid only for the full key, network, suite version,
  input group and transaction it was made for.

ξ ‖ 0x06 ‖ 0x05 is 34 bytes, below the SHAKE256 rate of 136 bytes, and ρ_key is 32 bytes of
the first squeeze. The relation is therefore a single Keccak-f[1600] permutation with a
partly fixed input and a partly public output. The circuit must encode SHAKE256 padding
(domain bits `1111`, first pad byte `0x1F`), not SHA3-256 padding (`0x06`). The
permutation is the same, so costs measured for SHA3-256 carry over; test vectors do not.

Consensus rules:

1. **When.** Valid only while suite `0x0001` is `RECOVERY_ONLY` with its activation at
   depth ≥ K = 2 × `CRYPTONOTE_FINALITY_DEPTH` = 20 (9.1 rule 3), and the ξ-proof suite
   `0x0102` is `ACTIVE`.
2. **Grouping.** Legacy inputs with the same `spend_pub` share one ξ-proof through
   `keyRef`, as ML-DSA inputs share one signature. Each input still opens its own output:
   `spendCommit` is recomputed from the exact encoded `spend_pub` and that input's
   rho_out.
3. **Outputs.** Any outputs on `ACTIVE` delivery suites, as on the policy recovery path
   (`allOutputsUseActiveDeliverySuites`). Wallets pay to their SINGLE policy address on
   `0x0101` by default.
4. **Nullifiers.** Unchanged: a legacy outpoint keeps its v1 nullifier on either path, so
   a double spend across paths is impossible.
5. **Witness and limits.** The proof travels in the transaction witness, and the block
   commits to the proof bytes. Each suite defines deterministic verification units.
   Consensus enforces byte and work ceilings per proof, per transaction and per block,
   and fees are weighted by verification units.
6. **Order of checks.** Canonical encoding, ancestry and activation, UTXO existence, every
   input's `spendCommit` opening, `keyRef` consistency and the fee are checked before any
   proof is verified.
7. **Relay.** An invalid proof pays no fee, so fees alone cannot bound the cost of junk.
   Nodes keep per-peer admission and verification-work budgets and bound verifier
   concurrency. These are relay policy, not consensus rules.
8. **Legacy only.** Policy outputs recover through their recovery key (7.3). A ξ-proof
   never applies to them; otherwise a seed thief could bypass a vault (6.5).
9. **No expiry.**

**Why this is enough.** A lattice break gives an attacker (s1, s2) and forged signatures,
but not ξ: ξ is a SHAKE preimage. Producing a ξ-proof needs that preimage or a break of the
proof system's soundness, and both rest on the hash alone. A proof is bound to the full
`spend_pub` and to its transaction, so it cannot be copied into another transaction or
chain, or reused for another key with the same ρ_key. Only the owner can
spend, so there is nothing to race: the first valid spend wins, as for any double spend.
ξ is never revealed, so the key is not burned. A payment that arrives at the old address
later is spent the same way.

**What it removes.** The commit and reveal transactions (`0x05`, `0x06`), the RescueOutput
type `0x12`, the RecoveryBinding state, commit maturity, ordering of commits, the
censorship assumption, default early commits in wallets, and special rules for network
splits. These identifiers stay reserved and unused.

### 8.3 Proof system

Suite `0x0102` names the construction, which gets its own document,
DISCRETE-XIPROOF-SPEC-001. A different construction gets a new suite id. The construction
is not chosen yet. **Gate:** one is selected only after it has passed the independent
verifier, QROM and measured-DoS requirements below; Phase 1 consensus code starts only
then.

1. **Hash-only and transparent.** It rests on SHA3/SHAKE and Fiat–Shamir alone: no
   lattices, no pairings, no trusted setup.
2. **Zero-knowledge.** Proofs reveal nothing about ξ or the undisclosed part of the Keccak
   state, for at least 2^64 proofs per key.
3. **Signature of knowledge.** Knowledge soundness with the bound context of 8.2, argued in
   the quantum random-oracle model, at NIST category 1 or better (category 3, matching
   ML-DSA-65, preferred). It must hold after the adversary has seen many valid proofs
   (strong unforgeability), not only for a single proof. The argument must be explicit
   for many proofs and many keys, for the exact transcript of 8.2 and the concrete
   parameters. A bound in the classical ROM is not enough.
4. **Measured cost.** Qualification targets, not consensus rules: verification ≤ 50 ms
   and ≤ 64 MiB on one low-end core, and a proof of at most 128 KiB. They are measured for
   worst-case valid and rejected witnesses, for batch verification if it is used, and in
   a full one-core replay. Consensus enforces only the deterministic limits of 8.2 rule 5.
5. **Reviewed.** Published, with an independent verifier implementation, shared test
   vectors and proof encodings tested across verifiers.

Candidates:

| Order | Family | Status for this relation |
|---|---|---|
| 1 | zero-knowledge binary-field FRI/STARK for the one-permutation SHAKE256 relation | benchmark first; a small fixed relation makes proof bytes against verifier cost a real trade-off |
| 2 | commit-and-open MPC-in-the-head | comparison baseline; a QROM analysis of commit-and-open exists (arXiv 2202.13730) |
| 3 | VOLE-in-the-head with QuickSilver (FAEST family) | OneVec (ePrint 2026/3220, Dec 2026) reports about 16.5 KB, but about 18 s and 12 GB to verify on 18 threads, for a 16-byte SHA3-256 secret. The 32-byte ξ, SHAKE256 padding and the 8.2 transcript are still to be measured. New and unreviewed. |

None of them has cleared these requirements yet.

**Fallback.** If no construction meets 8.3 by Phase 1, the commit-reveal rescue of draft
v0.5 (commit `386c253`, section 8) is the fallback. It needs only SHA3, but it needs
commits, a maturity delay and a binding state. It is a fallback for the specification,
not a second consensus path: it would be activated by its own hard fork and only in place
of the ξ-proof, never next to it. If it is ever used, its text is corrected as follows:

- **Conditional guarantee.** The security clock starts at the first exposure of ξ,
  including an unconfirmed or orphaned reveal. The owner's binding must reach finality
  before any commit made after that exposure becomes eligible (depth K_C) on a chain that
  nodes might adopt. K_C buys a delay in blocks under that assumption only; a partition,
  relay isolation or an earlier leak of ξ breaks it. The v0.5 claims of a continuous
  hash-rate majority and of general equivalence to a challenge window are withdrawn.
- **Rules.** The first mature reveal in canonical chain order binds. A reveal cites
  (commit block hash, exact commit slot), looked up directly, with maturity counted on
  the candidate parent chain. keyId = H(full `spend_pub`). Every sweep input, including a
  third party's, opens its own UTXO under that key, keeps its legacy nullifier, and is
  checked for payout to D, maturity and fee bounds. Grouping and work limits are explicit.
- **Reorgs.** Detaching a binding restores the binding and UTXO state atomically and
  revalidates the pool. The old reveal is re-included only if its cited commit and the
  activation are still eligible.
- **Tests.** Duplicate reveals, depth K_C − 1 and K_C, and re-inclusion from a stale
  fork.

### 8.4 Required tests

Written before any consensus code:

- a RECOVERY-path legacy spend before `RECOVERY_ONLY`, or while the activation is below
  depth K, is rejected;
- a NORMAL-path legacy spend in `RECOVERY_ONLY` is rejected;
- a ξ-proof for another ρ_key, another digest (other outputs, fee or inputs), another chainId,
  another suiteId or another keyRef group is rejected;
- a ξ-proof moved to a second full key with the same ρ_key prefix is rejected;
- an input whose output does not open under the exact encoded `spend_pub` and its own
  rho_out is rejected before any proof is verified;
- a ξ-proof copied from a mempool transaction into a new transaction is rejected;
- a `keyRef` group whose inputs do not share `spend_pub` is rejected;
- an output on a non-`ACTIVE` delivery suite is rejected;
- a proof, transaction or block above its byte or verification-unit ceiling is invalid,
  and a block whose committed proof bytes do not match its transactions is invalid;
- worst-case valid and rejected witnesses stay within the measured targets of 8.3 rule 4;
- the same outpoint spent on the NORMAL path and on the RECOVERY path conflicts by
  nullifier;
- proof test vectors use SHAKE256 padding and are verified by two independent
  implementations, starting from the ξ → ρ vectors in 5.1.

## 9. Canaries

A valid signature under a canary key is a proof of break that consensus can check by
itself. Only that may switch a primitive to `RECOVERY_ONLY` automatically. Automation is
safe here because the trigger confiscates nothing, it only enables rescue, and it cannot
be faked without a real break. The idea follows BitMEX Research's canary for Bitcoin; the
difference is that in Discrete the trigger enables rescue, not a freeze.

### 9.1 NUMS canary (first release)

```
rho_c = SHAKE256("discrete-pq-canary-nums-v1" || chainId || 0x00)[0..32]
t1_c  = SHAKE256("discrete-pq-canary-nums-v1" || chainId || 0x01)[0..1920]
pk_c  = rho_c || t1_c   (1952 bytes, ML-DSA-65 encoding)
```

Any 1920-byte string is a valid packed t1 (6 × 256 ten-bit coefficients), so no rejection sampling is needed. chainId (the genesis id, as in `txSigningDigestV2`) makes mainnet and testnet canaries distinct. Nobody knows a secret for `pk_c`; a short secret almost surely does not exist. A valid
signature implies forgery (SelfTargetMSIS) or a SHAKE break.

Consensus rules:

1. Canary keys are derived from chainId as above and are therefore distinct per network.
2. A canary output is an ordinary legacy output with
   `spendCommit = SHA3-256("discrete-pq-spend-commit-v1" || pk_c || rho_out)` and public
   `rho_out`. Anyone may fund it; the treasury may seed a bounty.
3. If the block at height h contains a valid spend of a canary output, its primitive
   enters `RECOVERY_ONLY` from h + 1, atomically for all suites on it. Until that block is
   at depth K the activation is not final and RECOVERY-path spends are forbidden.
4. Manual activation by hard fork remains for breaks the canary does not catch.

Implementation (Phase 1; `docs/auth-resilience/CANARY.md` has the addresses):

- **Fund address.** The canary is published as an ordinary address: spend key `pk_c`,
  view key `ML-KEM-768 KeyGen(SHAKE256("discrete-pq-canary-nums-v1" || chainId ||
  0x02)[0..64])`. The view secret is public, so any wallet can pay the canary, anyone can
  audit it, and anyone can recover the `rho_out` of each funding output (rule 2's "public
  rho_out"). Spending still needs a signature under `pk_c`.
- **Detection.** A spend of a canary output is any input whose ML-DSA key (`authPub`) is
  `pk_c`, in a valid block at or above `PQ_CANARY_HEIGHT`. Consensus has already checked
  that the signature verifies and that the output's `spendCommit` opens under that key, so
  the key alone identifies the canary.
- **Arming height.** `PQ_CANARY_HEIGHT` (unscheduled) gates rule 3, because rule 3 makes
  formerly valid blocks invalid: arming the canary is itself a hard fork. Currency refuses
  an arming height below grouped authorization or v2 delivery.
- **Activation state.** The first canary spend in the main chain is the trigger T. Nodes
  keep it in a table keyed by `BE32(height) || txHash`, written when the block is applied
  and removed when it is popped, so a reorg that drops block T drops the activation.
  RECOVERY_ONLY is `min(scheduled height, T + 1)`.
- **Drill.** On testnet only, `--testnet-canary-drill` replaces `pk_c` with the wallet of
  the public seed `SHAKE256("discrete-pq-canary-nums-v1" || chainId || 0x03)[0..32]`, so
  a drill can spend the canary.

### 9.2 Limits

- A stealthy attacker steals instead of claiming the bounty. The canary catches public
  breakthroughs (a lab or researcher publishing), not silent ones.
- Key-recovery (MLWE) attacks, the class of the Anthropic result of 2026-11-30, do not
  help against a NUMS key: there is nothing to recover.
- An ML-KEM break is not caught; it exposes privacy but cannot steal coins.

### 9.3 Ceremony canary (research)

n participants with a common ρ_c publish t_i = A·s1_i + s2_i and destroy s_i;
t = Σ t_i, then Power2Round. This would catch MLWE key recovery. Open: the summed secret
has norm up to n·η, outside the standard ML-DSA distribution, so it must be shown that a
valid signature can be produced from it and that one honest participant suffices; a
malicious participant could also silently turn it into a NUMS key without a proof that
t_i is well formed (lattice ZK, e.g. LaZer).

## 10. Coinbase, DiscretePower and hidden amounts

**Coinbase.** Coinbase stays as it is: `spendCommit` derives from `signerSpendPub` and a
deterministic `rho_C`. After a break a coinbase output is spent on the RECOVERY path with
a ξ-proof, like any legacy output, so neither the coinbase format nor its validation
changes. Extra tag `0x08` stays reserved.

**DiscretePower.** Block signatures are ML-DSA-65 over the DiscretePower digest. Block and
coinbase validity do not depend on suite state; `RECOVERY_ONLY` restricts spends only, so
mining continues. A forgeable block signature makes outsourcing and pools possible
(non-outsourceability and the rev D delegation tiers stop holding), but yespower stays
intact. Block signing gets its own registry entry and migration spec.

**Hidden amounts (Phase 2).** Ownership is orthogonal to amounts. Hidden outputs launch
with legacy authorization: `spendCommit` over `spend_pub` (suite `0x0001`), with the input
revealing `authPub` and `rho` under an ML-DSA signature, as the current hidden-amounts
implementation does. They are therefore covered by the ξ-proof, which replaces only the
signature. Amounts stay hidden after an ML-DSA break, because the balance and range proofs
are untouched; only a break of the commitment suite forces amounts open (the turnstile
below). Requiring policy outputs from launch would block
hidden amounts on RECOVERABLE (12.1 layer 3); once RECOVERABLE ships, new hidden outputs
move to policy commitments in a separate change. `discrete-pq-ct-mask-v1` stays separate. Amount commitments get a
third axis, a commitment suite with the same states; the `alreadyGeneratedCoins` reserve
cap becomes its invariant. Turnstile: leaving a commitment suite that is `DEPRECATED` or
`RECOVERY_ONLY` requires opening the amount or proving it under an independent suite, so
the old pool's supply is audited exactly when its cryptography is in doubt. Inflation
already circulating inside the pool is detected and bounded, not undone.

## 11. Sizes

Dormant rules cost nothing until they fire. Approximate, from digest fields, without
framing:

| Case | Unspent output | Input |
|---|---|---|
| legacy, today | 1176 B | ≈ 5329 B |
| RECOVERABLE, normal | 1176 B | ≈ 5401 B |
| RECOVERABLE or VAULT, recovery | 1176 B | ≈ 16 412 B |
| VAULT, normal | 1176 B | ≈ 21 673 B |
| legacy, RECOVERY path (ξ-proof) | 1176 B | ≈ 2020 B + one proof per `spend_pub` (8.3, ≤ 128 KiB) |

SLH-DSA-192s verification is much slower than ML-DSA-65; vault fee and DoS rules need
benchmarks. SLH-DSA-SHAKE-192s is recommended (category 3, matching ML-DSA-65, one hash
family); SHAKE-128s halves the signature (7856 B) at category 1.

## 12. Open questions

### 12.1 Decided layering (2026-12-17)

Rescue is built in layers:

1. **ξ-proof RECOVERY path** (section 8) in the Phase 1 dormant hard fork. It rests on
   hashes only, covers every output back to genesis and needs nothing from owners before
   a break.
2. **RECOVERABLE policy outputs for new coins** (section 6), optional. Recovery then uses
   an established SLH-DSA signature instead of a young proof system.

Commit-reveal (draft v0.5, `386c253`) is the fallback if no proof system meets 8.3.
Rejected: always-on hybrid ML-DSA + SLH-DSA signatures (about 16 KB more per input,
forever), stateful hash signatures such as XMSS/LMS (state reuse after a wallet restore
leaks the key), and any freeze of legacy outputs (contradicts "no confiscation").

### 12.2 Before a break

Owners do nothing. A wallet only has to be able to derive ξ from its seed, as every
reference wallet already does (8.1). There are no early commits and no extra on-chain
data. SLH-DSA key derivation from `discrete-pq-recovery-root-v1` (6.4) and the SINGLE
policy encoding (6.1) must be frozen before the Phase 1 release, because wallets start
receiving to SINGLE addresses at `RECOVERY_ONLY`.

### 12.3 Addresses after a break

ξ stays secret, so a legacy key is not burned: its owner keeps spending it on the RECOVERY
path, and payments that arrive later are not lost.

- **Wallets** switch receiving to their SINGLE address on `0x0101` at `RECOVERY_ONLY` and
  refuse to build outputs to legacy-suite addresses, because each later spend costs a
  ξ-proof.
- **Account numbers.** An H-I-A-C record keeps pointing at the legacy key, because the
  registry is immutable. Paying it stays safe. Open: should resolution return the
  owner's SINGLE address instead? Nothing may let anyone but the key's owner change the
  record (6.5 rule 3).

### 12.4 Other open questions

- The proof system and its parameters (8.3), the verification-work cap per block and the
  fee weight of a ξ-proof.
- How `TX_PQ_V2` / transcript v2 map onto the activation table.
- Final K and the relation to first-seen finality.
- SLH-DSA-SHAKE-192s or 128s.
- Do the LaZer/LNP22 parameters for hidden amounts grow the ring degree n? The Anthropic
  result scales along that axis.
- Ceremony canary (9.3), a canary ladder with reduced (k, l), and whether to add a
  BitMEX-style look-back window before a trigger.
- Inheritance template `0x03`.

## 13. Roadmap

| Phase | Content | Consensus change |
|---|---|---|
| 0 (this branch) | hash-anchor guard and tests (merged in PR #9); this spec; registry scaffolding with every primitive and suite `ACTIVE`; NUMS canary key derivation; the v0.5 commit/reveal library with test vectors, kept as the fallback and not wired into validation | none |
| 0.5 | proof-system selection: benchmark the candidates of 8.3 against its rules, an independent verifier, proof test vectors | none |
| 1 | dormant hard fork together with `PQ_TRANSCRIPT_V2_HEIGHT`: registry, `RECOVERY_ONLY`, the LEGACY RECOVERY path with ξ-proof (8.2), SINGLE on `0x0101`, NUMS canary; consensus work starts after the 8.4 tests exist. Implementation in progress on branch `auth-resilience/phase-1` (PHASE-1-IMPLEMENTATION.md) | yes, dormant |
| 2 | wallet `rescue` command; testnet drill with forced activation; emergency release kit where manual activation is a height choice | none |
| next | RECOVERABLE policy outputs for new coins (12.1 layer 2) | yes |
| later | VAULT and GUARDED policy outputs, ceremony canary, Phase 2 with commitment suite and turnstile | yes |

## References

- NIST FIPS 204, ML-DSA: https://doi.org/10.6028/NIST.FIPS.204
- NIST FIPS 205, SLH-DSA: https://doi.org/10.6028/NIST.FIPS.205
- BitMEX Research, "Avoiding An Unnecessary Quantum Freeze": https://www.bitmex.com/blog/Avoiding-An-Unnecessary-Quantum-Freeze
- CIRG, "Initial Assessment of Anthropic's Findings on Lattice Cryptography" (2026-11-30): https://cirg.org
- Discrete PQ wire format and ownership model: https://docs.discrete.cash
- Baum et al., "Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures from VOLE-in-the-Head": https://eprint.iacr.org/2023/996
- Gligoroski, "OneVec: Compact Zero-Knowledge Preimage Proofs for SHA3-256 and Ascon-Hash256": https://eprint.iacr.org/2026/3220
