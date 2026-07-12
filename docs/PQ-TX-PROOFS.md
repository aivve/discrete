# PQ Transaction Proofs (payment proof / tx secret key / receipt / view-key check)

Status: **spec at revision 2 — not yet re-implemented.** Proposed 2026-07-11; first
implementation `7d2b0055`; **security review round 1 (2026-07-12) rejected that
implementation** and **round 2 (2026-07-12) accepted the payer-proof architecture but
found further receipt / wire / encoding gaps** (see §12). This document is the corrected
design after both rounds. The committed code still reflects the *original* approach and
must be reworked to match this spec — and the spec still needs the external PQ/protocol
review of §11 — before anything is wired toward a release.

Scope: TX_PQ, Phase 1 transparent outputs. Wallet/tooling + one authenticated
`tx_extra` field; **no change to the `PqOutput` layout or consensus validation**.

---

## 1. What we are reproducing

Karbo lets a payer prove, after the fact, that a transaction paid a specific address —
and lets a payee prove they received it — without moving funds. The block explorer
exposes this on the transaction page: paste a **tx secret key**, a **wallet view key**,
or a **signed payment proof** with an address, and it reports what that address
received. Discrete needs the same capabilities for the post-quantum transaction family.

## 2. Why the classical mechanism does not port

Every CryptoNote proof rests on one ECDH identity: the payer's per-tx secret `r`
(public `R=rG`), the payee's view secret `a` (public `A=aG`), and the shared value
`rA == aR`. Discrete excised ECDH (quantum-broken) and replaced stealth delivery with
**ML-KEM-768** ([`PqKem.h`](../src/crypto_pq/PqKem.h)):

```
sender:     (kem_ct, ss) = ML-KEM.Encaps(view_pub ; m)   // m = 32-byte encaps message
recipient:   ss          = ML-KEM.Decaps(view_sk, kem_ct)
```

The KEM shared secret `ss` plays the role of `rA`: the **sender** (ran Encaps, knows
`m`/`ss`) and the **recipient** (knows `view_sk`) can both produce it. That is the
asymmetry a proof needs.

## 3. What a proof must establish  ⚠ CHANGED (was: spend-commit opening only)

An on-chain `PqOutput` is `kem_ct (1088) ‖ enc_payload (56) ‖ spend_commit (32)`, with
`spend_commit = SHA3("discrete-pq-spend-commit-v1" ‖ spend_pub ‖ rho)`. An address
carries **two** keys: `view_pub` (ML-KEM) and `spend_pub` (ML-DSA)
([`PqAddress.h`](../include/PqAddress.h)).

**The correct predicate for "output *j* is a payment to address X of amount a" is the
full receiver-scan predicate** ([`PqScan.cpp`](../src/crypto_pq/PqScan.cpp)), i.e. X's
wallet, operating normally, **detects and can spend** it:

```
ss   = ML-KEM.Decaps(X.view_sk, kem_ct_j)                 # delivered to X's VIEW key
oc   = outContext(inputs_hash, kem_ct_j, j, T)            # for the T X scans at
key  = deriveAeadKey(ss, oc)
pt   = AEAD_decrypt(key, nonce=0, aad = oc ‖ LE64(a), enc_payload_j)   # authenticates
require pt == rho ‖ LE64(T)                               # recovers rho, T
require spend_commit_j == SHA3("…spend-commit-v1" ‖ X.spend_pub ‖ rho) # names X's SPEND key
```

The earlier design checked only the last line (or that plus `kem_ct` equality). That is
**unsound**: it certifies outputs X can neither detect nor recognise. Concretely, a
modified payer wallet could

- encapsulate to its **own** view key while committing to `X.spend_pub`, or
- write **garbage** (or a wrong `T`) into `enc_payload`,

and still pass a `spend_commit`-only or `kem_ct`+`spend_commit` check — even though X's
wallet, decapsulating with `X.view_sk`, gets the wrong `ss`, fails the AEAD tag, and
never sees the payment. **Every proof below therefore verifies the entire predicate
above, not a subset** (§8 explains why consensus cannot do this for us, and what
*does* bound the damage).

> The output is not permanently *burned* — once a proof reveals `rho`, X holds
> `spend_sk` and could spend it — but "a proof verifies while the recipient's wallet
> shows nothing" is exactly the failure a payment proof must exclude.

## 4. Deterministic per-tx secret `r`  ⚠ CHANGED (added authenticated salt)

The send path throws away all per-output randomness today, so a payer can prove
nothing after the fact. We make every output a deterministic function of one per-tx
secret `r`. **`r` must be unique per transaction** — deriving it from `inputs_hash`
alone is unsafe (see §12/finding 2): two transactions that share an input set (a
sibling process on the same seed; a rebuild; a fee change) would reuse `r`, hence the
same ML-KEM message, the same `rho`, and — with the all-zero AEAD nonce
([`PqOutputBuilder.cpp:58`](../src/crypto_pq/PqOutputBuilder.cpp)) — the **same
ChaCha20-Poly1305 key+nonce over different AAD**, a Poly1305 one-time-key reuse
(RFC 8439 §4). ML-KEM likewise requires fresh encapsulation randomness (FIPS 203).

So `r` is bound to a **fresh 32-byte CSPRNG salt** carried in an authenticated
`tx_extra` field:

```
salt   = 32 random bytes (CSPRNG), placed in tx_extra under TX_EXTRA_TAG_PROOF_SALT
r      = HKDF-SHA3-256(IKM = seed_master, salt = 0,
                       info = "discrete-pq-txkey-root-v1" ‖ inputs_hash ‖ salt, L = 32)
m_j    = HKDF-SHA3-256(IKM = r, salt = 0, info = "discrete-pq-txkey-kem-v1" ‖ LE32(j), L = 32)
rho_j  = HKDF-SHA3-256(IKM = r, salt = 0, info = "discrete-pq-txkey-rho-v1" ‖ LE32(j), L = 32)
```

- **Seed-only recovery is preserved.** The salt is on-chain and public; `r` is
  recoverable for any past send from `(seed_master, on-chain tx)` — read `inputs_hash`
  from the inputs and `salt` from `tx_extra`. No wallet state is stored. The public
  salt does not weaken `r`: secrecy comes from the secret `seed_master` IKM.
- **The salt is authenticated.** `tx_extra` is inside the ML-DSA signing digest
  ([`PqDerive.h:106`](../src/crypto_pq/PqDerive.h)), so no relayer can strip or alter
  it without invalidating the transaction.
- **`m_j` uses explicit ML-KEM coins** — see §4.1. `rho_j` replaces the CSPRNG rho in
  the output builder.

**⚠ CONSENSUS-ADJACENT — the salt tag is NOT a neutral, ignorable field.**
`parseTransactionExtra` has no `default` case and no generic unknown-tag skip: an
unrecognized tag byte is followed by re-reading its payload as further tags
([`TransactionExtra.cpp:49`](../src/CryptoNoteCore/TransactionExtra.cpp)). A node that
does not know `TX_EXTRA_TAG_PROOF_SALT` would misparse the 32 salt bytes as tags,
which for a **paid account registration** can make `getPqAccountRegistrationFromExtra`
return false and change whether the account is deemed registered
([Blockchain.cpp:2625](../src/CryptoNoteCore/Blockchain.cpp)) — a node-vs-node split.
Therefore the tag:
- has an **exact fixed format: `tag(1) ‖ salt(32)` = 33 bytes** (no length prefix,
  like the other fixed PQ tags);
- must be added as a real `case` in `parseTransactionExtra`/serializer so every node
  skips it identically;
- must be listed in [`PQ-WIRE-FROZEN.md`](PQ-WIRE-FROZEN.md) and treated as a
  wire/parser change. Introducing it **before genesis** (all nodes on the new parser)
  is clean; introducing it post-launch is activation/hard-fork territory.
- Ordering: it coexists with the registration tag in a paid-registration TX_PQ; it is
  never added to a TX_FREE_REG (no payment, no proof), so the "PoW tag last" invariant
  is untouched.

Cost: **33 bytes of `tx_extra` per spending tx** — a real, wire-observable addition, so
the earlier "zero wire change" claim is downgraded to "no change to the `PqOutput`
layout or consensus *validation*." It fits the extra budget incl. a paid registration
(3137 B tag + 33 B ≤ the 3200 B free allowance), but see §4.2 for the fee/size ordering
requirement.

Note on replacement transactions: fee-bump / RBF is **not a Discrete goal and is not
implemented in the wallets**. The salt is not here to support it; it is here to make
per-tx output uniqueness unconditional so the AEAD invariant holds even by accident
(and it matches the ledger's existing same-input-different-tx handling,
[`test_pq_wallet_state.cpp:308`](../tests/test_pq_wallet_state.cpp), which already
assumes outputs are "randomized per build").

### 4.1 Explicit-coins ML-KEM encapsulation  ⚠ CHANGED — release prerequisite

`m_j` must be passed **directly** as ML-KEM's encapsulation message via a reentrant
`enc_derand(pk, m)` (mlkem-native exposes `crypto_kem_enc_derand(ct, ss, pk, coins)`).
The existing `kem_encaps_derand` is **not** acceptable for production:

- it expands its argument as `SHA3(seed ‖ counter)` through the RNG callback rather
  than using it as `m` ([`PqKem.cpp:49`](../src/crypto_pq/PqKem.cpp)), so KAT vectors
  pinned to it would lock us out of the clean primitive; and
- it swaps a **process-global** RNG selector under a **thread-local** seed, so a
  concurrent OQS keygen on another thread can observe the deterministic/zero seed and
  emit predictable keys.

The explicit-coins path must land **before** any proof KAT vectors are treated as
normative. FIPS 203 cautions that internal derandomised functions are for testing;
building production proofs on recoverable encapsulation coins warrants specialist
sign-off (§12). **We do not claim strict FIPS-203-conforming ML-KEM usage on the
deterministic proof path pending that review.**

### 4.2 Salt is inserted before all fee/size math  ⚠ CHANGED (was: builder adds it)

The salt must be generated and appended to `tx_extra` in **`buildPqSend`**, at the very
top, **before** the flat fee is computed from `extra.size()`
([`PqSender.cpp:242`](../src/Wallet/PqSender.cpp)), before change calculation, output
decomposition, and the `MAX_EXTRA_SIZE_PQ` / serialized-size checks. Adding it later
(e.g. inside `buildPqTransaction`, as the first draft did) can push an extra near the
3200 B surcharge boundary across it (under-fee tx) or an extra near the cap over it
(invalid tx). `buildPqTransaction` then merely *derives* `r` from the salt already
present in `extra`; it does not add bytes.

## 5. The proof modes

Let `scanMatch(view_or_ss, X, tx, j) → {amount | ⊥}` denote the full §3 predicate.

### 5.A — wallet view key (payee grants standing view access; LOCAL only)  ⚠ CHANGED
Run `scanMatch` with the supplied `view_sk`. **The verifier MUST first check the
supplied secret matches X: recompute `view_pub` from `view_sk` and require it equals
`X.view_pub`** — otherwise a party could pair someone else's `view_sk` with X's spend
key. This exposes *all* of a wallet's incoming outputs, so it runs **only in the
wallet / client-side**, never by handing `view_sk` to a remote explorer or daemon.

### 5.B — transaction secret key (payer proves the whole tx)
Reveal `r`. For each output, re-derive `m_j`, run `enc_derand(X.view_pub, m_j)`, and
run the complete `scanMatch` (require `kem_ct` equality, AEAD authentication, recovered
`rho == rho_j(r)`, `T` match, and `spend_commit`). Sum the matched amounts. Reveals
recipient + amount for every output incl. change — use 5.C for a single recipient.

### 5.C — payment proof (minimal, one output)  ⚠ CHANGED (reveal m_j, full scan)
**Artifact (serialized): `{ version, j, m_j }`** (§9). The **txid**, the **resolved
recipient** (§6, `ResolvedRecipient`), and the **network/genesis_id** are *verification
context* supplied separately — the verifier already needs the txid to fetch the tx and
the address to know who is being proven to (exactly Karbo's "paste proof + txid +
address" flow); serializing them into the artifact would be redundant and forgeable.
Verify: `enc_derand(X.view_pub, m_j)` must reproduce the on-chain `kem_ct_j` (delivery
to X's view key), then AEAD-decrypt `enc_payload_j` with the derived `ss` to recover
`rho ‖ LE64(T)`, and check `spend_commit_j == SHA3(… ‖ X.spend_pub ‖ rho)`. Returns the
on-chain amount. Reveals only output *j* (`m_j` is a one-way HKDF leaf; it discloses
neither `r` nor any other output). This forces the delivery + authentication checks
that bare `rho` skipped.

> Bare `{ j, rho }` is retained only as a low-level **commitment opening** (it proves
> `spend_commit` binds `rho` to a spend key) and is **not** a payment or receipt proof.

### 5.D — payee receipt (payee proves ownership/spendability)  ⚠ CHANGED (bind rho + spend_commit)
**Semantics (state this exactly):** this proves X *controls the spend key AND holds
everything needed to spend output j*. It does **not** prove the output was delivered
over the normal KEM/view-key path — proving delivery without revealing `view_sk` or the
payer's `m_j` would require a KEM-relation NIZK, which is out of scope. It is an
**ownership/spendability receipt**, not a delivery receipt.

The earlier transcript (`… ‖ txid ‖ j ‖ address ‖ challenge`, signed by `X.spend_sk`)
was unsound: it proved only that the signer controls X, with **nothing binding output j
to X**. Any address owner could sign it for any unrelated output. The receipt must bind
`rho` and check the commitment. The verifier requires:

```
spend_commit_j == spendCommit(X.spend_pub, rho)            # output j is X's, X holds rho
Verify(X.spend_pub, sig, H(transcript))                    # X authored it
transcript = "discrete-pq-receipt-v1" ‖ LE8(version) ‖ genesis_id ‖ txid ‖ LE32(j)
           ‖ canonical(X.view_pub, X.spend_pub, LE64(T)) ‖ rho
           ‖ LE32(len(challenge)) ‖ challenge
```

Canonicalisation is mandatory: every field is fixed-size or length-prefixed and the
signature is over `H(transcript)`, so variable-length fields cannot be re-segmented
(raw `address ‖ challenge` concatenation is ambiguous). `genesis_id` binds the network.

**Replay honesty:** a `challenge` supplied fresh by an interactive verifier prevents
replay. A self-chosen nonce yields a *transferable* receipt, which is a bearer artifact
and is **inherently replayable** by anyone who holds it — use the interactive form when
replay must be excluded.

## 6. Surface to build

- **crypto_pq `PqTxProof.{h,cpp}`** — the §4 derivations and the §5 verifiers, all
  performing the full §3 scan. `ProofOutput` **must carry `enc_payload`** (the old
  struct omitted it, which is why the old check couldn't be sound). The verifiers take a
  **canonical `ResolvedRecipient { KemPublicKey viewPub; DsaPublicKey spendPub; uint64_t
  subaddrIndexT; }`**, NOT an address string — because the T that the scan needs is not
  always in the address (§ below).
- **Recipient resolution is a separate, node-aware step.** `decodePqAddress` yields
  `viewPub`/`spendPub` for a raw PQ address (T = 0, or an encoded subaddress index), but
  **H-I-C / H-I-T-C account numbers resolve their keys *and* T through the node-side
  registry.** So the caller (daemon/wallet) resolves the user-facing recipient into a
  `ResolvedRecipient` first, then invokes the pure crypto verifier. Keeps the crypto
  core node-independent.
- **`tx_extra` tag** `TX_EXTRA_TAG_PROOF_SALT` — a **recognized, fixed-format (33 B)
  parsed tag** added to `parseTransactionExtra`/serializer and to `PQ-WIRE-FROZEN.md`
  (§4): every node must skip it identically. It is authenticated (in the signing
  digest) but is **not** a consensus-ignorable field.
- **Send path** — `buildPqSend` draws the salt and appends it to `extra` **first**
  (§4.2), then `buildPqTransaction` derives `r`, builds every output from `m_j`/`rho_j`
  via explicit-coins encaps, **self-verifies each output (§8)**, and returns `r`;
  `PqSender`/`WalletGreen::transfer` thread it through.
- **Adapter `PqProofTool`** — split by trust: the **verify** half (taking
  `ResolvedRecipient` + `Transaction`, needing only `crypto_pq`) belongs in
  **CryptoNoteCore** so the daemon can call it with no `Wallet` dependency. The
  **prove** half (needs the seed) stays in `Wallet`.
- **Daemon verify RPC** `check_tx_key` / `check_tx_proof` — resolves the recipient
  (account number → `ResolvedRecipient`) then recomputes. **No `check_view_key` RPC**
  (§5.A is local-only).
- **Wallets** — `simplewallet`/`greenwallet` print the tx key (and a §5.C proof) after
  `transfer`; view-key and receipt proofs run locally.
- **Explorer** (separate repo) — a "Prove payment" box taking `(recipient, { tx key |
  payment proof })` → daemon RPC. **No view-key field.**

## 7. Forward compatibility (Phase 2 / Phase 3)

- **Phase 2 (hidden amounts).** The amount stops being on-chain plaintext, so a proof
  must additionally open the amount commitment; `m_j`/`ss` already carry the material.
  The §3 scan predicate is unchanged.
- **Phase 3 (shielded).** **Do not** extend `rho`/`m_j`-reveal proofs to shielded
  coins: there the outpoint is hidden and the serial is the only spend tag, so
  revealing that material would expose serial linkage. A shielded payment proof must be
  a genuine NIZK over the shielded relation. Keep §5.B/§5.C scoped to transparent
  outputs.

## 8. Threat model & hardening  ⚠ NEW (answers "can we secure more?")

- **Third-party / relayer tampering — already closed.** The ML-DSA signature covers the
  whole prefix — inputs, **every output**, `tx_extra` (incl. the salt), and fee
  ([`PqDerive.h:106`](../src/crypto_pq/PqDerive.h)). A modified relayer cannot alter an
  output, strip the salt, or mutate the extra without invalidating the transaction.
- **Malicious / buggy *sender* emitting an undetectable output — bounded, not
  eliminable by consensus.** The network sees only `kem_ct` and `enc_payload`; it cannot
  verify the AEAD delivered `rho‖T` without X's `view_sk`, so it cannot reject a
  mis-addressed or garbage output without breaking privacy. This is inherent to private
  stealth outputs (the same class as Monero's wrong-key / burn sends). The damage is
  bounded and does **not** include theft or state corruption:
  - **No theft** — spending still requires `X.spend_sk`; consensus validates signatures,
    nullifiers, and amounts regardless.
  - **No recipient-state corruption** — X's scan rejects a malformed output (AEAD fail →
    "not mine"), so it never enters X's wallet.
  - **No false certification** — §3/§5 proofs run the full scan, so a malformed output
    cannot be certified as a payment.
  The residual effect is only "a hostile sender can pay in a way its recipient's wallet
  won't notice" — a self-inflicted, non-stealable loss for the sender.
- **Hardening — NORMATIVE sender self-check.** The builder already holds `ss` from
  Encaps for every output, so it MUST, before signing, re-run the §3 scan on each output
  it built and abort if any output does not round-trip to `rho_j ‖ LE64(T)` and its
  `spend_commit`. This makes an **honest** wallet structurally incapable of emitting an
  undetectable output (catching decomposition/`T` bugs and non-adversarial
  modifications); it cannot stop a deliberately malicious build, but that only harms the
  attacker's own payments.
- **Out of scope.** Making delivery *consensus-verifiable* would require the sender to
  attach a ZK proof that `enc_payload` correctly encrypts `rho‖T` consistent with
  `kem_ct` and `spend_commit` — expensive and unwarranted for transparent Phase 1.
  Explicitly deferred.

## 9. Encoding  ⚠ CHANGED (bech32m for typos + type tag only; network binding is elsewhere)

Artifacts use versioned, checksummed, HRP-tagged **bech32m** — but only for **typo
detection and a human-readable type/network *label***. Bech32m is **not** authentication:
anyone can re-encode the same payload bytes under a different HRP (BIP-350). **Actual
network binding comes from `genesis_id` inside the signed/verified data** (the §5.D
receipt transcript) and from the verification context the caller supplies (txid,
`ResolvedRecipient`, network) for the payer proofs — never from the checksum/HRP.

Artifact payloads (fields not listed are verification *context*, per §5.C/§6):

- **tx secret key** — HRP `disctxk`/`tdisctxk`, payload `version ‖ r`.
- **payment proof** — HRP `disctxp`/`tdisctxp`, payload `version ‖ LE32(j) ‖ m_j`.
- **receipt** — HRP `disctxr`/`tdisctxr`, payload `version ‖ LE32(j) ‖ rho ‖
  LE32(len(challenge)) ‖ challenge ‖ ML-DSA_signature`. (`rho` and `challenge` must be
  carried so a verifier can reconstruct the §5.D transcript and check `spend_commit`;
  `genesis_id`/`txid`/keys are context.)

## 10. Adversarial test matrix (required)

Malformed `enc_payload`; wrong `T`; `kem_ct` encapsulated to a foreign view key with X's
spend commit (5.B/5.C must reject); mixed view/spend keys in a view-key check (5.A must
reject); same-input different-output transactions (no AEAD key/nonce reuse — distinct
salts ⇒ distinct `r`); cross-network replay of a proof/receipt; duplicate / out-of-range
output indices; concurrent OQS operations during a deterministic encaps; a sender
self-check that fires on a deliberately corrupted output; **a §5.D receipt signed for an
unrelated output must fail (the `spend_commit`/`rho` bind rejects it)**; **a
transcript re-segmentation attempt (length-prefix canonicalisation) must fail**; **a
salted paid-registration tx must parse identically on every node (salt tag skipped) and
still register**; **fee/size correctness for an extra near the 3200 B / cap boundary
after salt insertion**; **account-number (H-I-T-C) recipient resolves the correct T via
`ResolvedRecipient` and verifies**.

## 11. Open items for external review

1. Independent PQ/protocol review of the deterministic-encaps construction (recoverable
   coins) and the salt-derivation, per §4.1 / FIPS 203. No strict-FIPS claim until then.
2. Assign the `TX_EXTRA_TAG_PROOF_SALT` tag number, freeze the 33 B format in
   `PQ-WIRE-FROZEN.md`, and confirm before-genesis introduction (else it is a fork).
3. Domain-string, transcript layout, and encoding HRP freeze (must precede any
   normative KAT vectors).
4. Future work (not blocking Phase 1): a KEM-relation NIZK would let a §5.D receipt also
   prove *delivery* (not just ownership) without revealing `view_sk`/`m_j`.

## 12. Review history

### Round 1 (2026-07-12) — rejected the first implementation (`7d2b0055`)
1. **Bare-`rho` / `kem_ct`-only checks are not payment proofs** — they certify outputs
   the recipient cannot detect or recognise. → §3 full-scan predicate; §5.C reveals
   `m_j`; `ProofOutput` carries `enc_payload`.
2. **`r` from `inputs_hash` alone is not unique** → AEAD key+nonce reuse across
   same-input transactions. → §4 authenticated per-tx salt.
3. **View-key check unbound and remotely exposed** → §5.A binds `view_sk` to
   `X.view_pub` and is local-only; no explorer view-key field.
4. **Deterministic encaps unfit for production** (non-reentrant global RNG; not real
   explicit coins) → §4.1 native `enc_derand`, a release prerequisite before KATs.

### Round 2 (2026-07-12) — accepted the payer-proof architecture; five further gaps
1. **[High] Receipt proved address control, not receipt** — the transcript bound nothing
   to output j, so any address owner could sign for any output. → §5.D now binds `rho`
   and requires `spend_commit_j == spendCommit(X.spend_pub, rho)`; re-scoped as an
   *ownership/spendability* receipt (delivery would need a KEM-relation NIZK, §11.4); and
   replay honesty stated (only a fresh verifier challenge prevents it).
2. **[High] The `tx_extra` salt tag is NOT consensus-neutral** — the extra parser has no
   safe unknown-tag skip, so an unrecognised salt corrupts parsing and can flip paid-
   registration outcomes. → §4 classifies it as a fixed 33 B parsed tag, added to every
   node's parser and to `PQ-WIRE-FROZEN.md`, introduced before genesis.
3. **[Medium] Salt must precede fee/size math** — the sender fees off `extra.size()`
   before the builder ran. → §4.2 moves salt generation to the top of `buildPqSend`.
4. **[Medium] Artifact vs. transcript field mismatch + bech32m over-claim** — §5.C/§5.D
   listed fields the encodings didn't carry, and bech32m was treated as authentication.
   → §9 fixes payloads (context vs. serialized) and states bech32m is typo/label only;
   network binding is via signed `genesis_id`. §5.D transcript is length-prefixed.
5. **[Medium] Verifier lacked T/account-number resolution** — `decodePqAddress` doesn't
   cover account numbers (T via node registry). → §6 verifies against a
   `ResolvedRecipient { viewPub, spendPub, subaddrIndexT }` resolved upstream.

Verdict adopted: fund-theft resistance was never weakened (spending needs `spend_sk`);
after the round-2 corrections above and the external PQ/protocol pass of §11, the
approach is sound without changing the `PqOutput` layout.
