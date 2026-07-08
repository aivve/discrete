# Phase 3: PQ Untraceability — Shielded Coins (DRAFT)

**Status: DRAFT groundwork on branch `pq-phase2-crypto` — NOT consensus.** The
crypto layer (`src/crypto_pq/PqShield.*`, the pair one-out-of-many in
`src/crypto_pq/lattice/LatticeLogOneOutOfMany.*`, serial helpers in
`lattice/ShieldedSerial.*`) is implemented and gate-tested; no transaction
version carries these objects yet. Everything here inherits the Phase 2
gating list (docs/PQ-PHASE2-CRYPTO-GROUNDWORK.md): lattice-estimator run,
QROM Fiat-Shamir review, independent reimplementation diff, constant-time
pass. Phase-3-specific gating additions are at the end.

Goal (from the plan): **fungibility**, not maximal anonymity. A spend hides
*which* pool coin it consumed, so the spend graph fans out per hop and
"tainted coin" stops being well-defined — against a quantum archival
adversary, from the same single commitment family and proof system as
Phase 2. Amounts are already hidden by the Phase 2 tier.

---

## Model

A **shielded coin** is a pair of BDLOP commitments recorded by consensus in
append order (the pool):

```
leaf_i  = Com(poly(s_i); rLeaf_i)     s_i  = 32-byte per-coin serial secret
value_i = Com(v_i;      rValue_i)     v_i  = ONE canonical denomination
```

`poly(s)` packs the 32 bytes as 32 byte-valued coefficients
(`serialSecretToPoly`). The value side is exactly a Phase 2 hidden amount:
one denomination per coin, denomination-membership proof at creation, no
range proof (CRT-large-Q).

A **shielded spend** names no outpoint. It reveals:

* `s` — the serial secret (32 B on wire). Spent marker =
  `SHA3-256("discrete-pq-serial-v1" ‖ s)` into the unified `spent_keys` set
  (domain reserved since Phase 1, PqDerive.h).
* `cPseudo = Com(v; rPseudo)` — a fresh pseudo-commitment to the same value.
* One **pair one-out-of-many proof** over the pool window: for some hidden
  index `j`,

```
leaf_j  − publicPolyCommitment(poly(s))  opens to zero      (serial leg, w=1)
value_j − cPseudo                        opens to zero      (value leg,  w=2)
```

`cPseudo` then enters the **unchanged Phase 2 balance proof** as one more
hidden input. One spend ≈ 148 KB: 141,920 B proof + 6,144 B cPseudo + 32 B
serial (measured, N = 64).

### Why the serial design is what it is

The serial **is the committed leaf message, revealed at spend**
(Lelantus-shape). Consequences:

* **Serial-to-coin binding is structural.** The revealed `s` is inside the
  proof statement itself (`leaf_j − poly(s)·G opens to zero`). There is no
  separate serial-image equation for an implementation to forget — the BTX
  SMILE2 audit-critical C-002 class (serials not forced to derive from the
  proven coin → forged nullifiers → double spend) is *inexpressible* here,
  not merely tested-against. The `PqShieldAdversarial.F1/F2` tests pin the
  nearby shapes anyway.
* **Uniqueness is exact.** One leaf opens to one message under commitment
  binding, so one coin has exactly one serial. Designs where the serial is a
  *rounded* image of a secret (LWR-style, considered for compressive
  serials) were rejected: proof-slack on the rounding error makes `S ± 1`
  a second valid serial for the same coin — approximate uniqueness is no
  uniqueness for a double-spend tag.
* **Linear-image serials were rejected for linkability.** Any serial of the
  form `S = L(k_wallet, per-coin-data)` that is *linear* in a wallet-fixed
  secret lets whoever knows the per-coin data (at minimum the coin's
  creator) strip their part and recover a wallet-constant fingerprint,
  linking all of that wallet's spends. Non-linear per-coin serials in
  lattice land need a PRF-in-ZK (out of reach of this proof system) — the
  revealed-message design sidesteps the problem by making the whole secret
  per-coin.
* **`s` is public after the spend, and nothing rests on its secrecy
  post-reveal.** Pre-spend hiding is Module-LWE (the leaf is a hiding
  commitment). Knowing a *spent* coin's `s` does not help forge any other
  coin's serial (each leaf binds its own `s`) and does not identify the
  leaf (testing `leaf =? Com(poly(s); ·)` still requires the hidden
  randomness).

### Self-shield launch scope (important)

Every per-coin secret — `s`, the leaf randomness seed, the value blinding —
derives from the **KEM shared secret** `ss` and the output context, exactly
like `rho`/`blindSeed` in Phases 1–2 (so a seed-restored wallet recovers
everything by decapsulation, with no extra payload bytes: `encPayload` keeps
the Phase 2 57-byte layout).

That means **the creator of a shielded output knows its full opening**. In
the plain and hidden tiers this is harmless because spends require an ML-DSA
signature over a recipient-only key (see docs/PQ-OWNERSHIP-FIX.md, which
removed a Phase-1 draft derivation for exactly this reason). In the shielded
tier there is no signature — *knowledge of the opening is spend authority*.
A shielded output paid to a third party would be spendable (stealable /
burnable) by its sender.

**Launch scope is therefore self-shield:** wallets create shielded outputs
only to themselves. The pool is a fungibility mixer — shield your own coins,
hop them inside the pool, unshield to pay (amounts stay hidden via the
Phase 2 tier at the boundary). Consensus cannot and does not distinguish who
a leaf "belongs to"; creating a leaf for someone else is exactly as unsafe
as sharing a spend key, and wallet policy simply never does it.

*Earlier plan note (superseded):* the original Phase 3 plan memory sketched
`encPayload` carrying `s` from sender to recipient. That shape is unsound
under signature-less spend authority — it is the sender-can-spend hole
above. Recorded here so it is not re-introduced.

**Third-party in-pool payments (future):** need a recipient-only secret the
sender can commit to. The workable shape is MatRiCT-style *fresh
per-payment shield keys* delivered out of band (payment-request / invoice
flow): recipient sends a fresh serial pubkey, sender binds it into the leaf,
spend proves knowledge of its preimage with the same machinery plus one
auxiliary linear witness. A static per-wallet shield key inside the address
was rejected: stealth-style derivation from `ss` re-opens sender knowledge,
and a wallet-fixed key with linear serials re-opens sender linkability (see
above). This is additive work on the same proof system; nothing in the
launch wire blocks it.

## The pair proof (why two legs share one bit structure)

The spend statement must bind "the leaf I proved membership of" and "the
value commitment I'm withdrawing" to the **same hidden index**. Three designs
were considered:

1. **Random-linear-combination folding** — one GK proof over
   `T_j = (leaf_j − S·G) + ψ·(value_j − cPseudo)` with an FS challenge `ψ`.
   Rejected by the **norm envelope**: the combined witness bound becomes
   `1 + 2·kKappa = 49`, and the aggregate-leg mask must satisfy
   `maskGamma = 2·kKappa·(kD·kLambda)·(kKappa^k·w + Σ kKappa^i) < q/4`.
   At k = 6 the envelope admits w ≤ 3 only (numbers below) — 49 is far out.
2. **Unweighted sum** (`ψ = 1`) — fits the envelope and is **forgeable**:
   `cPseudo` is chosen by the prover *after* seeing the window, so the coin's
   owner sets `cPseudo := leaf_j + value_j − S'·G − Com(0; r*)` with any
   forged serial `S' = poly(s) − Δ` and gets `T_j = Com(0; r*)` — a valid
   proof with a *wrong serial* (double-spend later with the true one) and a
   pseudo-value inflated by Δ. Message mass moves freely between the two
   summed legs.
3. **Two aggregate legs sharing one GK bit structure** — implemented
   (`proveLogPair`/`verifyLogPair`). One set of index-bit commitments
   (B, C), masked bits `f`, and ONE challenge `x` drive both legs; each leg
   keeps its own garbage commitments `E1/E2` and its own aggregate
   zero-opening with its own witness bound (w = 1 leaf leg, w = 2 value
   leg). A single extracted bit vector opens both legs — index binding is
   structural. Cost: k extra garbage commitments + one extra zero-opening
   (~49 KB of the 142 KB proof at N = 64).

### Norm envelope at the current parameters

`maskGamma < q/4 = 2^45.86` with `maskGamma = 98304·B*`,
`B* = kKappa^k·w + Σ_{i<k} kKappa^i` (kKappa = 24):

| k (N = 2^k) | w = 1 | w = 2 | w = 3 | w = 4 |
|---|---|---|---|---|
| 6 (64) | 2^44.1 ✓ | 2^45.1 ✓ | 2^45.7 ✓ | 2^46.1 ✗ |
| 7 (128) | 2^48.7 ✗ | — | — | — |

k = 7 is out for **any** witness bound, which pins the launch window at
**N = 64** (`PQ_SHIELD_MAX_WINDOW`). Pinned by
`PqDomains.Phase3DraftParameters` and `PqLatticeAdversarial.LogPairEnvelopeGuard`.
Larger windows are the β-ary generalization of the GK skeleton (β = 16,
k = 3 → N = 4096 at `B* ≈ 2^14·w`) — a deliberate, separately-gated upgrade
because of its sum-to-one soundness surface; the doc of record is
LatticeLogOneOutOfMany.h.

### Window rule

* The pool is append-only; consensus stores `(leaf, value)` records in
  creation order (the pairing IS the leaf↔value binding; the proof binds the
  full ordered statement sets in its Fiat-Shamir transcript).
* A window under 64 coins pads to the next power of two by repeating the
  last record (multiset padding, both legs alike) — coins are spendable
  before a window fills; the honest anonymity set is the distinct-record
  count.
* The CommitmentTree (Merkle-from-genesis, `lattice/CommitmentTree.*`)
  remains the anchoring/upgrade data model for the consensus milestone; the
  proof itself runs over the flat window at launch.

## Measured (2026-07-08, N = 64)

| quantity | value |
|---|---|
| spend proof | 141,920 B |
| + cPseudo | 6,144 B |
| + serial | 32 B |
| prove | 84 ms |
| verify | 18 ms |
| shielded output (leaf + value + kemCt + payload) | 13,433 B |

Prove/verify are per input and O(N) in the window; both are three orders of
magnitude below the BTX reality anchor (10–22 s prove at ring ≤ 32).
Size knobs not yet pulled: Merkle-root statement binding (hash-input
compression), E-leg sharing analysis, t0 low-bit compression, β-ary.

## Consensus milestone sketch (next; nothing below is implemented)

* `TRANSACTION_VERSION_3`, `TX_PQ` only. Output target 0x12
  `PqShieldedOutput { kemCt 1088, encPayload 57, leafCommit 6144,
  valueCommit 6144 }`; per-output denomination-membership proof on
  `valueCommit` (same witness section pattern as v2).
* New input type `PqShieldedInput { windowId, serial s (32), cPseudo 6144,
  spendProof }`. NO outpoint, NO ML-DSA authPub/signature — spend authority
  is the proof, bound to the v3 signing digest via its FS context
  (digest ‖ input index ‖ window binding).
* 0x12 outputs are structurally unspendable by outpoint inputs (no
  spendCommit exists); reject at validation.
* Spent set: `serialFromSecret(s)` into the existing unified `spent_keys`
  (domain separation already reserved + tested).
* Pool liability: the Phase 2 `shieldedSupply` invariant already covers the
  whole hidden envelope — any tx's transparent delta
  (`plainIn − plainOut − fee`) is public regardless of hidden/shielded
  composition, so the SAME single invariant gates value creation across
  both tiers. Verify this explicitly with chain tests at the milestone.
* BTX operational lessons to build in from day one: size/relay caps BEFORE
  any proof verification (DoS); failed mempool proof must never trigger
  state rebuilds; emergency-brake config (unshield velocity cap, exit-only
  sunset switch) as launch-policy knobs.
* Wallet: WalletLedger records owned shielded coins (scan is implemented at
  the crypto layer incl. T-window); spend selection must track window
  composition; ledger format bump.

## Phase-3 additions to the security gating list

1. **Lattice estimator must additionally cover:** binding for the
   small-coefficient serial message (byte-valued coeffs, distance ≤ 255
   between serial polys — same relaxed-binding analysis, message side);
   the pair proof's extraction slack (one extra challenge-difference factor
   from the two-leg fork on top of the k-level GK slack).
2. **QROM FS review** now includes the pair transcript (domains
   `discrete-pq-ct-fs-gk2-v1`, `-agg1-`, `-agg2-`).
3. **Independent reimplementation** must cover `masterHashPair` and the pair
   wire layout (`PqLattice.LogPairTranscriptIndependentlyRecomputed` is the
   in-repo byte-exact replica; the external diff is the gate).
4. **Serial pseudorandomness statement for the whitepaper:** unlinkability
   of two spends of one wallet needs only that distinct coins' serials are
   independent (they are: SHA3 of distinct (ss, outContext)) — no new
   assumption; state it precisely rather than claiming more.
5. μ = 3, kKappa = 24, q = 29·2^43+1 remain PROVISIONAL until the estimate.

## Test map

* `PqLattice.LogPair*` / `PqLatticeAdversarial.LogPair*` — pair-proof
  completeness, canonical serialization, transcript replica, index binding,
  cross-leg/cross-proof swaps, envelope guard.
* `PqShield.*` — build/scan (incl. T-window, tamper, domain separation),
  spend roundtrips (full/partial/every-index windows), window-shape guards,
  prover own-opening refusal, measured sizes.
* `PqShieldAdversarial.F1–F5` — the BTX serial-forgery corpus mapped to this
  design (arbitrary serial, other-coin serial, pseudo-value inflation,
  window substitution, byte-level tamper), plus double-spend serial
  determinism and cross-coin transplant rejection.
* `PqDomains.Phase3DraftDomainStrings` / `Phase3DraftParameters` — tag
  no-collision matrix + envelope pins.
