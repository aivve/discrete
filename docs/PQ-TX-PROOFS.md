# PQ Transaction Proofs (payment proof / tx secret key / view-key check)

Status: **core implemented + tested; front-end wiring partial**. Proposed 2026-07-11,
implemented 2026-07-12. Wallet/tooling only — **no consensus or wire change** (see §6).

Implemented and tested in this repo:
- Crypto core [`src/crypto_pq/PqTxProof.{h,cpp}`](../src/crypto_pq/PqTxProof.cpp) —
  KAT-pinned (`PqTxProofTests`, and `tx_secret_key`/`txkey_*`/`payment_proof_base58`
  in [`tests/pq/kat_vectors.json`](../tests/pq/kat_vectors.json)).
- Deterministic send path (r → every output) in
  [`PqTransactionBuilder.cpp`](../src/Wallet/PqTransactionBuilder.cpp) +
  [`PqSender.cpp`](../src/Wallet/PqSender.cpp); `WalletGreen::transfer` returns r.
  Wire bytes unchanged; all 21 `Pq*` suites green, incl. a real-send roundtrip
  (`PqSender.TxSecretKeyProvesRealSend`).
- Front-end adapter [`src/Wallet/PqProofTool.{h,cpp}`](../src/Wallet/PqProofTool.cpp)
  (tx ⇄ ProofOutput, address decode, verify + prove) — tested via
  `PqSender.ProofToolAdapterOnRealSend`.
- `simplewallet` prints the tx secret key **and** a ready base58 payment proof after
  `transfer`; `greenwallet` prints the tx secret key.

Remaining (see §6): daemon verify RPC (`check_tx_key` / `check_tx_proof`) that backs
the explorer, walletd `get_tx_key`/`get_tx_proof` RPC, and the explorer "Prove
payment" UI (separate repo).

---

## 1. What we are reproducing

Karbo/CryptoNote lets a payer prove, after the fact, that a specific transaction
paid a specific address — and lets a payee prove they received it — without moving
funds. The Karbo block explorer exposes exactly this on the transaction page: paste
a **tx secret key**, a **wallet view key**, or a **signed payment proof** together
with an address, and it reports how much that address received in that transaction.

Discrete needs the same three capabilities. This document specifies them for the
post-quantum transaction family (TX_PQ, Phase 1 transparent outputs).

## 2. Why the classical mechanism does not port

Every CryptoNote proof rests on one ECDH identity. The payer draws a per-tx secret
`r` (public `R = rG`); the payee has a view secret `a` (public `A = aG`); both
compute the same shared secret `rA == aR`. The three proof modes are three ways to
demonstrate that shared secret:

| Karbo mode        | who proves | reveals | verifier recomputes |
|-------------------|-----------|---------|---------------------|
| tx secret key     | payer     | `r`     | `rA` for each output |
| wallet view key   | payee     | `a`     | `aR` for each output |
| payment proof     | payer     | *nothing* (a Schnorr proof) | the `rA` relation |

Discrete excised ECDH (quantum-broken). It replaces stealth delivery with
**ML-KEM-768** ([`PqKem.h`](../src/crypto_pq/PqKem.h)):

```
sender:     (kem_ct, ss) = ML-KEM.Encaps(view_pub ; m)   // m = 32-byte encaps message
recipient:   ss          = ML-KEM.Decaps(view_sk, kem_ct)
```

The KEM shared secret `ss` plays the **exact role** of the ECDH secret `rA`: two
parties can produce it — the **sender** (ran Encaps, knows `m`/`ss`) and the
**recipient** (knows `view_sk`). That asymmetry is all a proof needs.

## 3. What a Discrete proof must establish

An on-chain `PqOutput` is `kem_ct (1088) ‖ enc_payload (56) ‖ spend_commit (32)`,
with the ownership binding ([`PqDerive.h`](../src/crypto_pq/PqDerive.h),
[`PqOwnershipFix`](PQ-OWNERSHIP-FIX.md)):

```
spend_commit = SHA3-256("discrete-pq-spend-commit-v1" ‖ spend_pub ‖ rho)
```

where `spend_pub` is the recipient's long-term ML-DSA-65 key **embedded in their
address** ([`PqAddress.h`](../include/PqAddress.h)), and `rho` is a per-output
secret delivered AEAD-encrypted inside `enc_payload`.

Therefore **"output *j* pays address X"** is precisely the predicate:

```
spend_commit_j == SHA3-256("discrete-pq-spend-commit-v1" ‖ X.spend_pub ‖ rho_j)
```

`X.spend_pub` is public (in the address). `spend_commit_j` is on-chain. The output
`amount` is the plaintext `TransactionOutput.amount` (Phase 1 is transparent). **The
only secret gating the proof is `rho_j`.** Every mode below is a different way to
obtain an authentic `rho_j` (or the `ss_j` that unlocks it), which the verifier then
hashes against the public address. This is the receiver scan
([`PqScan.cpp`](../src/crypto_pq/PqScan.cpp)) run "from the outside".

## 4. Foundational change: a deterministic per-tx secret `r`

Today the send path throws away all per-output randomness: `rho` is a fresh CSPRNG
draw in [`PqOutputBuilder.cpp`](../src/crypto_pq/PqOutputBuilder.cpp), the KEM message
`m` is consumed inside `kem_encaps`, and `WalletGreen::transfer` returns
`NULL_SECRET_KEY` ([`WalletGreen.cpp:1401`](../src/Wallet/WalletGreen.cpp)). With
nothing retained, a payer can never prove anything after the fact.

We fix this by making every output a deterministic function of one per-tx secret
`r`, derived from the wallet master seed and the transaction's `inputs_hash`:

```
r      = HKDF-SHA3-256(IKM = seed_master, salt = 0,
                       info = "discrete-pq-txkey-root-v1" ‖ inputs_hash, L = 32)

m_j    = HKDF-SHA3-256(IKM = r, salt = 0,
                       info = "discrete-pq-txkey-kem-v1" ‖ LE32(j), L = 32)   // KEM message
rho_j  = HKDF-SHA3-256(IKM = r, salt = 0,
                       info = "discrete-pq-txkey-rho-v1" ‖ LE32(j), L = 32)   // per-output rho
```

`inputs_hash` is the value the builder already computes
([`PqDerive.h:124`](../src/crypto_pq/PqDerive.h), `pqTransactionInputsHash`). The
output is then built exactly as today, but `m_j` feeds `kem_encaps_derand(view_pub,
m_j)` (the deterministic encaps already implemented for reproducible genesis,
[`PqKem.h:68`](../src/crypto_pq/PqKem.h)) and `rho_j` replaces the CSPRNG rho.

Why derive `r` from `seed_master ‖ inputs_hash` rather than store a random `r`:

- **Zero persistence.** Because a UTXO can be spent only once, `inputs_hash` is 1:1
  with a confirmed transaction. The wallet re-derives `r` for *any* of its past
  sends purely from `(seed_master, on-chain tx)` — it recovers `inputs_hash` from
  the tx inputs, confirms it authored the tx (its `spend_pub` is the input
  `auth_pub` in Phase 1), and re-runs the HKDF. Nothing is written to the wallet
  file; a restored-from-seed wallet can prove every send it ever made.
- **One-way.** `r` is an HKDF leaf; disclosing one `r` reveals neither
  `seed_master` nor any other tx's `r`.
- **Unpredictable.** `rho_j` is a PRF output keyed by a seed-derived secret, so it
  is as unpredictable to third parties as the current CSPRNG rho — the security
  property `rho` needs.
- **No repetition.** Distinct input sets ⇒ distinct `r` ⇒ distinct `rho_j`; `LE32(j)`
  separates outputs within a tx.

`r` **is** the transaction secret key (analogous to Karbo's deterministic tx key).

## 5. The three proof modes

### 5.A — wallet view key (payee grants standing view access)

Reveal the wallet's **ML-KEM secret key** (`view_sk`). The verifier runs the
existing scan ([`scanPqOutput`](../src/crypto_pq/PqScan.cpp)) over the tx:
`ss = Decaps(view_sk, kem_ct_j)` → derive AEAD key → decrypt `enc_payload_j` →
`rho_j` → check `spend_commit_j` against `X.spend_pub`, sum amounts.

- **No protocol change** — this is literally the scan path with a supplied key.
- **Tradeoff (identical to Monero's view key):** exposes *every* past and future
  incoming output to that wallet, not just this tx. Right for an auditor/exchange
  with ongoing view rights; wrong for a one-off payment proof.

### 5.B — transaction secret key (payer proves the whole tx)

Reveal `r`. Verifier, given `r`, the tx, and target address X:

```
for each output j:
    m_j    = txkey-kem(r, j)
    rho_j  = txkey-rho(r, j)
    (ct', ss') = ML-KEM.Encaps_derand(X.view_pub, m_j)
    if ct' == kem_ct_j                                    # KEM'd to X's view key with r
       and spend_commit_j == SHA3(spend-commit ‖ X.spend_pub ‖ rho_j):   # pays X's spend key
        received += TransactionOutput.amount_j
return received
```

The `kem_ct` equality proves the output was addressed to X's view key using
randomness from `r` (so X's wallet can *discover* it), and `spend_commit` equality
proves it pays X's spend key. Both are `T`-independent (subaddress index unneeded).
Amount is read on-chain.

- **Soundness.** To forge "paid X" for an output that actually pays Y, an attacker
  needs `ct' = Encaps(X.view_pub, m_j)` to collide with the on-chain `kem_ct`
  (ML-KEM ciphertexts are public-key-binding — infeasible) **and** `rho_j` with
  `SHA3(… X.spend_pub ‖ rho_j) = spend_commit_j` (a SHA3 preimage — infeasible). A
  payer cannot overstate the amount (amounts are per-output and on-chain).
- **Privacy.** `r` reveals recipient + rho for *every* output including the payer's
  own change. Like Monero's tx key: publish it only when whole-tx disclosure is
  acceptable; otherwise use 5.C for a single recipient.

### 5.C — payment proof (minimal, single output, no key revealed)

The minimal proof that output *j* pays address X is simply **`rho_j`**:

```
proof = { output_index: j, rho: rho_j }
verify(proof, X):  spend_commit_j == SHA3(spend-commit ‖ X.spend_pub ‖ rho_j)
                   ⇒ received = TransactionOutput.amount_j
```

- **Who can produce it.** The **payer** re-derives `rho_j = txkey-rho(r, j)`. The
  **payee** already has `rho_j` in their wallet (`PqOwnedOutput.rho` from scanning,
  [`PqScan.h:46`](../src/crypto_pq/PqScan.h)) — so a payee can prove receipt of any
  output **today, with no protocol change**, once the RPC is exposed.
- **Soundness.** Same preimage argument as 5.B: forging a `rho'` that hashes with a
  *different* address's `spend_pub` to the fixed on-chain `spend_commit` is a SHA3
  second-preimage. Neither party can lie about the recipient.
- **Reveals one output only** — the payer's other outputs (change) stay private,
  unlike 5.B. Nothing about other outputs leaks (`rho` is per-output).
- **Optional hardening.** To stop a proof being replayed by a third party who merely
  observed it, bind a verifier-supplied challenge and sign it. The natural signer is
  the party's long-term ML-DSA `spend_sk` — but note that in Phase 1 the payer's
  `spend_pub` is already public in the tx inputs, and the payee's is in the address,
  so a challenge-signature adds non-repudiation, not privacy. Ship the bare `rho`
  proof first; treat challenge-signing as a v2 add-on.

> An `ss_j`-reveal variant (give the verifier the shared secret, let them decrypt
> `enc_payload_j` and rely on the Poly1305 tag as authenticator) is equivalent but
> strictly *more* disclosing — it also exposes the subaddress index `T`. The
> `rho`-reveal above is preferred. `ss_j` becomes relevant only in Phase 2 (§7).

## 6. What changes, and what does not

**Nothing on the wire.** `kem_ct / enc_payload / spend_commit` are byte-identical;
consensus, the frozen wire ([`PQ-WIRE-FROZEN.md`](PQ-WIRE-FROZEN.md)), and the KAT
vectors for those types are untouched. We only fix *where* `m` and `rho` come from
inside the wallet's own send path. **No hard fork.** Deployable at any time; it is
not even observable by other nodes.

Consequence: only transactions built by the deterministic path are provable via the
**tx key** (5.B) or **payer-side** payment proof (5.C). Recipient-side view-key
(5.A) and recipient-side payment proofs (5.C) work for **any** received output,
past or future, because the payee's wallet already stores `rho`. Introduce the
deterministic path before mainnet genesis so every mainnet send is payer-provable.

Surface — **[done]** unless marked:

- **[done] crypto_pq:** `PqTxProof.{h,cpp}` — the derivations and verifiers of §4/§5,
  with KAT vectors in `tests/pq/kat_vectors.json` (proof interop, not consensus, but
  independent verifiers/explorers must agree byte-for-byte).
- **[done] Send path:** `buildPqTransaction` builds every output from `m_j`/`rho_j`
  when a `proofSeed` is supplied and returns `r`; `PqSender`/`WalletGreen::transfer`
  thread it through. `r` is packed into the existing 32-byte `Crypto::SecretKey`
  out-param of `IWallet::transfer` (previously `NULL_SECRET_KEY`).
- **[done] Adapter API** `src/Wallet/PqProofTool.{h,cpp}` (mirroring Karbo names):
  `pqDeriveTxSecretKey(seed, tx) → r`; `pqCheckTxKey(tx, r_hex, address) → amount`;
  `pqMakePaymentProof… → base58`; `pqCheckPaymentProof(tx, proof, address) → amount`.
  Tx key is hex; payment proof is a checksummed base58 blob (`encode_addr`, tag
  `0x504431`).
- **[done] simplewallet / greenwallet:** the tx secret key (and, in simplewallet, a
  ready payment proof for the recipient) are printed after `transfer`.
- **[remaining] Daemon verify RPC** `check_tx_key` / `check_tx_proof`: the node holds
  the tx, so verification is pure recompute. LAYERING: the verify half of the adapter
  (`pqProofOutputs` / `pqCheckTxKey` / `pqCheckPaymentProof`) needs only `Transaction`
  + `decodePqAddress` + `crypto_pq` — and `decodePqAddress` lives in **CryptoPq**
  ([`PqAddress.cpp`](../src/crypto_pq/PqAddress.cpp)), which `CryptoNoteCore` already
  links. So move (or mirror) the verify functions into `CryptoNoteCore` and the Rpc
  layer can call them with no dependency on `Wallet`. (The prove half stays in
  `Wallet`: it needs the seed + `pqTransactionInputsHash`.)
- **[remaining] walletd RPC** `get_tx_key` / `get_tx_proof` (payer side; needs the
  wallet seed + the built tx). Reuse `PqProofTool`.
- **[remaining] Explorer** (separate repo): a "Prove payment" box on the tx page
  taking `(address, {tx key | payment proof})` → calls the daemon verify RPC. Same UX
  as Karbo; the client already decodes bech32m addresses.
- **[not needed for v1] view-key check** (`checkTxWithViewKey`): a thin wrapper over
  the existing scan; deferred (exposes the whole view key — §5.A).

## 7. Forward compatibility (Phase 2 / Phase 3)

- **Phase 2 (hidden amounts,** [`PQ-PHASE2-CONFIDENTIAL.md`](PQ-PHASE2-CONFIDENTIAL.md)**).**
  The amount stops being on-chain plaintext, so a proof must *also* open the amount
  commitment. `r`/`ss_j` already carry the material to reveal the amount and its
  blinding — extend the proof object with an amount opening; the `rho` binding of
  §5 is unchanged. Design `r` now (this doc) so Phase 2 hangs off it.
- **Phase 3 (shielded/untraceable,** [`PQ-PHASE3-UNTRACEABILITY.md`](PQ-PHASE3-UNTRACEABILITY.md)**).**
  **Do not extend the `rho`-reveal proofs to shielded coins.** There the outpoint is
  hidden and the serial/nullifier is the only spend tag; revealing `rho`-class
  material would expose the coin's serial linkage. A shielded payment proof must be a
  genuine NIZK over the shielded relation. Keep §5.B/§5.C scoped to transparent
  (Phase 1/2) outputs.

## 8. Security notes

- **`rho`-reveal is safe in Phase 1** precisely because a spend already reveals `rho`
  and the outpoint openly ([`PqDerive.h:88-94`](../src/crypto_pq/PqDerive.h)), and the
  nullifier `SHA3(… spend_pub ‖ rho ‖ outpoint)` is computable by anyone who knows
  the address once `rho` is out. Phase 1 spends are already fully traceable
  (the input names its outpoint), so a proof leaks nothing a later spend wouldn't.
  This **differs from Monero**, where the tx key never exposes the key image — here
  `rho` is not spend-authorizing (spending needs `spend_sk`), so revealing it cannot
  move funds, but it *does* make that coin's future spend linkable to the disclosed
  recipient. Harmless in transparent Phase 1; it is the reason Phase 3 needs §7's
  different treatment.
- **`r` is one-way and per-tx.** Disclosing a tx key never reveals `seed_master` or
  any other tx's key. Never reuse `r` across transactions (distinct `inputs_hash`
  guarantees this).
- **Amount trust.** A confirmed output's on-chain amount is what the payee received:
  consensus enforces `Σinputs ≥ Σoutputs`, and a tampered amount breaks the payee's
  AEAD `aad` bind (they would never have accepted the output). Reading the on-chain
  amount in a proof is therefore correct in Phase 1.

## 9. Implementation risk: deterministic encaps thread-safety

`kem_encaps_derand` currently forces determinism by swapping OQS's **process-global**
RNG under a mutex ([`PqKem.cpp:103-123`](../src/crypto_pq/PqKem.cpp)); its own header
warns it must not race any other randomized OQS call (`kem_keygen`, `dsa_keygen`,
`kem_encaps`). That is fine for offline genesis but risky on a multi-request wallet
daemon's send/verify paths. Before wiring §4/§5, pick one:

1. **Preferred:** add a true explicit-coins encapsulation (ML-KEM Encaps takes `m`
   as its only randomness; expose an OQS/mlkem-native `encaps_derand(pk, m)` that
   never touches the global RNG). Clean and reentrant.
2. **Fallback:** a process-wide lock covering *all* randomized OQS operations. Simple
   but serializes unrelated crypto.

## 10. Open questions for review

1. Derive `r` from `seed_master ‖ inputs_hash` (recommended, zero-persistence) vs.
   draw random `r` and store it per-tx in the wallet file? The former is strictly
   more convenient and no less secure; the latter avoids re-deriving `inputs_hash`
   on verify but adds wallet-format state.
2. Ship challenge-signed payment proofs in v1, or bare `rho` first (§5.C)?
3. Proof/tx-key serialization format for the explorer — reuse bech32-ish encoding, or
   plain hex? (Karbo uses hex for tx keys, a base58 blob for signed proofs.)
