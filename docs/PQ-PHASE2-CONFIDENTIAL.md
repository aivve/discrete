# PQ Phase 2 Confidential Amounts

Status: DRAFT IMPLEMENTATION on branch `pq-phase2-crypto` (see §"Draft wire
design" below). Discrete ships today as a PQ-from-genesis plain-amount chain:
every non-coinbase transaction is `TX_PQ` or `TX_FREE_REG` under
`TRANSACTION_VERSION_1`.

No wire field, parameter, proof system, or activation rule in this document is
consensus until it is implemented, audited, and frozen in `docs/PQ-WIRE-FROZEN.md`.
The draft implementation makes the design concrete and testable; its parameters
remain provisional pending the gating items in
`docs/PQ-PHASE2-CRYPTO-GROUNDWORK.md` (MSIS/MLWE estimation, QROM FS review,
cross-validation, constant-time pass).

## Direction

The priority is hidden amounts while preserving the current PQ ownership model:

- ML-KEM remains the per-output delivery channel.
- ML-DSA spend authority and nullifier ownership remain the spend model.
- The output amount is replaced by a committed denomination bundle.
- A balance proof shows inputs, outputs, and fee sum to zero value.
- The signing digest binds the value commitment root so relayers cannot swap
  commitments under a valid spend signature.
- The encrypted output payload is authenticated against the output context and
  value commitment root so recipients reject tampered commitments.

## Open Work

The proof system and parameters must be selected before any implementation is
accepted. The audit focus is supply integrity: denomination membership, balance,
overflow bounds, commitment binding, and transaction malleability.

Future unlinkability research is out of scope for this repository until a concrete
post-quantum construction is selected and reviewed.

## Reference Implementation: BTX SMILE2 (reviewed 2026-07-05)

[btxchain/btx](https://github.com/btxchain/btx) (MIT license) is a
Bitcoin-derived post-quantum chain whose shielded pool implements the SMILE
lattice confidential-transaction construction (Lyubashevsky–Nguyen–Seiler,
CRYPTO 2021, eprint 2021/564) end to end in `src/shielded/smile2/`: BDLOP
commitments under one shared randomness, recursive base-32 one-out-of-many
membership, amounts as base-4 digits in NTT slots (range proof folded into
the main proof), carry-polynomial balance, and revealed serial numbers.
Their `doc/btx-smile-implementation-spec.md` is a complete implementation
guide (proof-size formulas, prime-selection criteria, per-component test
specifications), and the SMILE paper text is mirrored in their
`doc/research/`.

BTX is equally valuable as a failure catalog. An external audit found two
critical breaks after launch — nullifiers not cryptographically bound to the
proven spend key (double spend, their C2/C-002) and proofless
transparent-to-shielded pool credits (inflation, their C3) — and the pool
was hardened, then sunset at block 125000 (exit-only since). Measured launch
reality: 1-in/2-out spend = 51 KB proof, 10–22 s prove, ~300 ms verify at
ring size ≤ 32; the large-anonymity-set recursion never shipped in
production.

### Worth borrowing for the hidden-amount fork

- **A licensed cross-validation oracle.** Unlike Abelian `pqringct` (no
  license), BTX is MIT: statement shapes, wire encoders, and the adversarial
  test corpus (`src/test/smile2_*_tests.cpp`: forged serials, recomputed
  Fiat-Shamir seeds, carry forgery, context-binding mismatch, oversized
  shapes) can be ported. Ring parameters differ (their d=128, q=2^32−959
  with 32 degree-4 NTT slots vs the groundwork module's d=256, 48-bit q), so
  scenarios and statements transfer; raw test vectors do not.
- **Proof-size knobs validated at scale:** omit every commitment the
  verifier can reconstruct and bind it with a digest instead (BTX carries
  small residues plus 32-byte binding digests); Dilithium-style low-bit
  compression of the binding commitment rows (their `COMPRESS_D = 12` — a
  knob the groundwork module has not pulled); entropy coding of Gaussian
  responses (~15–20%); the paper's bimodal rejection sampling
  (σ ≈ 0.675·T vs the standard 11·T, ~10x smaller masks; the one-bit leak
  is acceptable for one-time openings).
- **β-ary membership confirmed by measurement.** BTX measured
  Groth–Kohlweiss at ~112 KB for N=2^15 against a ≤20 KB SMILE base-32
  recursion target — direct evidence for the groundwork plan's β-ary
  generalization at large N. SMILE Appendix E plus their `membership.cpp`
  recursion (`ComputeNextP`, garbage-polynomial framework check) are the
  blueprint.
- **Single-commitment amortization.** SMILE places every proof component
  (selectors, amounts, garbage terms) in one commitment opened by one masked
  vector, so proof size grows weakly with inputs (their 1x2 = 51 KB →
  2x4 = 84 KB). This is the blueprint for the planned aggregate bundle
  proof across the K denomination slots.
- **Keep the CRT-large-Q balance design.** BTX's digit/carry balance proof
  produced a real forgery surface (a carry polynomial forged to absorb the
  fee; mandatory carry-validity checks were retrofitted). The
  no-carry CRT-large-Q route eliminates that class entirely.
- **Transcript hygiene checklist:** bind all commitments into the transcript
  before any challenge; add a proof-binding hash H(transcript || z); bind
  the anonymity/context so proofs cannot be replayed across contexts. BTX
  retrofitted all three after launch (their wire v3).
- **Do not copy:** their monomial challenge space (c = ±X^k, ~2^8
  challenges, weak per-round soundness with admittedly untuned rejection
  rules). Use the paper's challenge distribution.

### Design decision: denomination bundles over an integrated range proof (2026-07-05)

The BTX/SMILE amount layer was evaluated as an alternative to denomination
bundles: amounts encoded as 32 base-4 digits in the NTT slot constants
(exact 64-bit values), with digit constraints and a carry polynomial folded
into the single SMILE proof. **Verdict: keep denomination bundles.**

- **No carry surface.** The base-4 encoding needs a carry polynomial to lift
  digit-wise equality mod q to integer equality, and that exact component is
  where BTX's audit trouble concentrated (the C1 inflation-forge claim; the
  mandatory carry-validity checks retrofitted in their wire v3, without
  which a forger absorbs the fee). The CRT-large-Q route deletes the class:
  balance is one zero-opening, and per-slot membership in D bounds every
  committed value. The soundness story fits on a page.
- **Prover stays wallet-friendly.** Denomination membership runs over
  |D| ≈ 8–16 per slot. BTX's folded amount machinery lives inside a proof
  that took 10–22 s to build at ring 32 — prover cost is why their full
  anonymity-set configuration never shipped.
- **Zero migration.** The slot encoding requires X^d+1 to split into
  degree-4 factors (their d=128, q=2^32−959). The groundwork ring (d=256,
  48-bit q, fully splitting) is exactly the incompatible shape their own
  spec §3.1 rules out. Adopting it means a new prime search, new NTT, and
  redone security estimation; denominations build on the module that is
  already green.
- **Matches the chain.** The plain-amount tier already decomposes every
  value through the 64-denomination table; Phase 2 keeps that model and
  hides which denominations. The SMILE encoding would replace the amount
  model entirely.
- **Comparable size anyway.** Their measured 1x2 proof is 51 KB (including
  ring-32 membership); the denomination estimate is 45–65 KB per 1-in/2-out
  with no size knobs pulled yet. Bimodal masking, t0 compression, and
  entropy coding apply to both schemes equally.

**Accepted cost (state in any spec/whitepaper):** quantization. An amount
needing more nonzero digits than K slots must split across outputs, so
output count can correlate with amount complexity — a mild structural leak
the SMILE encoding does not have. Uniform zero-padded K slots hide digit
count within an output; a fixed output-count policy or padding outputs
mitigate the rest.

**Upgrade path if the expressiveness wall is ever hit:** base-β digit
encoding done paper-faithfully — with the mandatory carry-validity checks
BTX learned about in production — priced honestly as a ring-parameter
migration. The piece worth taking from their amount layer regardless is the
amortization architecture (one commitment and one masked opening shared
across the K slot proofs), which is the planned aggregate bundle proof.

### Worth borrowing for the later untraceability fork

Recorded here as reference for the unlinkability stage, which remains out of
scope until a construction is selected:

- **Serial-to-key binding is the #1 consensus test.** BTX shipped serials
  that were not forced to derive from the proven spend key — a critical
  double-spend hole. Fix shape: a mask `w_sn = ⟨b_sn, y0⟩` bound into the
  transcript before the challenge, with the verifier checking
  `⟨b_sn, z0⟩ = w_sn + c0·serial`. The membership statement must force the
  revealed serial to come from the same secret opened in the proof; encode
  this as named adversarial tests (their `f1`–`f5` serial tests are the
  template).
- **Structurally gate every pool-credit path.** Their second critical was a
  proofless mint into the shielded pool. A `pool liability >= 0` invariant
  is necessary but not sufficient: every credit path that is not the
  proof-checked one must be structurally disabled and individually tested.
- **Registry/witness data model.** Consensus state commits the full
  account-leaf payload; the on-wire spend witness stays lean
  (leaf index + leaf commitment + sibling path ≈ 106 bytes in BTX), with
  the proof binding the hidden spender to the public leaf. Light-client
  inclusion proofs measured ~13.5 KB.
- **DoS discipline:** a failed mempool proof must never trigger expensive
  state rebuilds; enforce size and relay-budget caps before running
  verification.
- **Design the emergency brake in from day one:** unshield velocity cap,
  exit-only sunset mode, and a narrow recovery-exit path. BTX needed all
  three under fire; retrofitting them was consensus-critical surgery.
- **Prover-cost reality anchor:** 10–22 s proving at ring ≤ 32 is what kept
  BTX's 2^15 anonymity set from ever shipping. Size the pool window and
  prover budget against measured numbers, not paper targets.

---

## Draft wire design (branch `pq-phase2-crypto`, 2026-07-07)

DRAFT — nothing here is frozen. This section is the implementation contract for
the hidden-amount transaction tier; it becomes normative only when copied into
`docs/PQ-WIRE-FROZEN.md` at activation.

### Model

One hidden output commits to exactly ONE canonical denomination from the
64-entry table in `include/Denominations.h` (count cemented there for this
purpose). The plain tier already decomposes every payment into denomination
outputs; the hidden tier keeps that decomposition and hides WHICH denomination
each output is. Membership is proven with the log-N Groth–Kohlweiss
one-out-of-many proof over N = 64 = 2^6 (`LatticeLogOneOutOfMany`, k = 6, no
padding). Balance is one zero-opening proof on the homomorphic residual
(CRT-large-Q: q > total supply, so mod-q balance implies integer balance; no
range proof, no carries).

Accepted structural leak (quantization): output COUNT still correlates with
amount complexity, exactly as in the plain tier today. Wallet-side padding
policy (e.g. fixed output count using 1-au denominations) is mitigation, not
consensus.

### Transaction version 2 (`TRANSACTION_VERSION_2 = 2`)

- `txType` must be `TX_PQ`. Coinbase and `TX_FREE_REG` stay v1.
- v1 stays valid forever (deposits and any amount-transparent use keep it).
- Outputs may MIX plain `PqOutput` (0x10) and hidden `PqHiddenOutput` (0x12);
  at least one hidden output is required (otherwise use v1). This one rule set
  covers shield (plain in → hidden out), hidden transfer, and unshield
  (hidden in → plain out). (Wire tag 0x11 is the lean `CoinbaseOutput`; the
  hidden output was moved to 0x12 when the coinbase type was frozen.)
- Inputs are unchanged `PqInput`s (explicit outpoint + ML-DSA); they may
  reference plain or hidden outputs.
- The prefix carries an EXPLICIT `fee` field (varint, after `extra`) — with
  hidden outputs the fee is no longer derivable, and it stays public.
- Witness section (after `pqSignatures`, all length-prefixed with hard caps
  enforced at parse):
  - `pqBalanceProof` — serialized zero-opening proof on the balance residual.
  - `pqMembershipProofs` — one serialized log-N proof per hidden output, in
    output order (count = number of 0x12 outputs; derived, not transmitted).

### `PqHiddenOutput` (variant tag 0x12)

```
LE64(amount = 0)              ||   // consensus: MUST be 0 on hidden outputs
LE64(unlockHeight)            ||   // same per-output lock semantics as 0x10
0x12                          ||
kemCt (1088)                  ||   // ML-KEM-768, unchanged
encPayload (57)               ||   // ChaCha20-Poly1305: 41 ct + 16 tag
spendCommit (32)              ||   // binds ownership AND value commitment
valueCommit (6144)                 // BDLOP commitment: (kMu+1)=4 polys × 256 × 48 bits
```

- `encPayload` plaintext (41 B): `rho (32) || LE64(T) || denomIdx (1)`.
  AEAD key = `deriveAeadKey(ss, outContext)` (unchanged); nonce 12 zero bytes;
  AAD = `outContext (32) || valueCommitRoot (32)` — replacing the plain tier's
  `LE64(amount)` binding, so a tampered commitment breaks decryption.
- Commitment randomness is DERIVED, never transmitted:
  `rSeed = SHA3-256(kDomainCtMask || ss || outContext)` (the reserved
  `discrete-pq-ct-mask-v1` tag, activated), `r = sampleRandomness(rSeed, 0)`.
  Sender and recipient both derive it; the recipient re-computes
  `commitValue(DENOMINATIONS[denomIdx]; r)` and rejects on mismatch. The spender
  re-derives it at spend time from KEM decapsulation (nothing extra persisted).
- `valueCommitRoot = SHA3-256(kDomainCtCommitRoot || serializedCommitment)`.
- `spendCommit = SHA3-256(kDomainCtSpendCommit || spendPub || rho || valueCommitRoot)`
  — extends the Phase-1 idiom so ownership and value cannot drift apart; a new
  domain tag keeps it disjoint from the 0x10 formula.
- Nullifier: UNCHANGED (`kDomainNullifier` over `spendPub || rho || outpoint`),
  same unified spent-key set.

### Commitment key (nothing-up-my-sleeve)

`ctKeySeed = SHA3-256("discrete-pq-ct-commit-key-seed-v1")`. The scalar
`CommitKey` and the `VecCommitKey(ell = 6)` both expand from this one seed —
their uniform parts are domain-separated (`discrete-pq-ct-matrix-v1` vs
`discrete-pq-ct-matrix-vec-v1`).

### Signing digest v2 (`kDomainCtTxSign = "discrete-pq-ct-tx-sign-v1"`)

```
SHA3-256(
  kDomainCtTxSign || version(1) || txType(1) || LE64(unlockHeight) ||
  LE32(#inputs)  || per input: prevTxid(32) || LE32(prevOutIndex) ||
                               authPub(1952) || rhoReveal(32) ||
  LE32(#outputs) || per output:
      type(1) || LE64(amount) || LE64(unlockHeight) ||
      LE32(len(encPayload)) || kemCt(1088) || encPayload ||
      spendCommit(32) || [type==0x11: valueCommitRoot(32)] ||
  LE32(extra_len) || extra || LE64(fee)
)
```

> NOTE: the signing-digest `type` byte is an INTERNAL discriminator of this
> digest domain — `0x10` plain, `0x11` hidden — and is deliberately independent
> of the on-wire output variant tag (`PqOutput` 0x10, `CoinbaseOutput` 0x11,
> `PqHiddenOutput` 0x12). The digest only needs plain vs hidden to be distinct;
> both builder and verifier set it by hand, so it never touches serialization.

The digest binds commitments through their roots (statements). The PROOFS are
witness data: not signed, but each proof's Fiat–Shamir transcript binds this
digest as context (balance: `digest`; membership for output i:
`digest || LE32(i)`), so proofs cannot be replayed across transactions or
outputs. A third party cannot re-prove altered statements without the openings.

### Shield / transfer / unshield (one tx shape)

The v2 output mix covers every direction across the transparent boundary — no
separate transaction types:

- **Shield** — plain inputs, ≥1 hidden output (optionally plain change).
- **Hidden transfer** — hidden inputs, hidden outputs.
- **Unshield** — hidden inputs, plain outputs. May keep a **hidden change**
  output (partial unshield) or be fully transparent (no hidden output). The
  recipient's plain `PqOutput` (0x10) is an ordinary output any v1 wallet can
  spend.

The only structural rule is that a v2 tx must touch the hidden tier: at least
one hidden input **or** one hidden output. An all-plain v2 tx is rejected at
input validation ("use version 1"). The fee is always paid from the transparent
side, so it always leaves the hidden pool.

### Shielded-supply accounting (consensus-tracked, reorg-safe)

Even though amounts are hidden, the net value crossing the boundary per
transaction is fully public by conservation:

```
Δshielded = plainIn − plainOut − fee
```

`plainIn` sums only referenced plain (0x10) input amounts (hidden refs are 0);
`plainOut` sums all output amounts (hidden outputs carry amount 0). So a shield
raises the pool by the value entering, an unshield lowers it by the value
leaving (plain out + fee), and a hidden transfer lowers it only by the fee.

Consensus maintains a running `shieldedSupply` as a per-block cumulative in
`DbBlockMeta` (exactly like `alreadyGeneratedCoins`, so a reorg reverts it by
reading the previous block's meta). Each v2 tx's Δ is applied in block order with
a hard **pool-liability invariant**: an unshield can never draw more transparent
value out of the pool than the pool holds (`outflow ≤ shieldedSupply`), or the
block is rejected. This is a defense-in-depth consensus net that catches
systemic inflation even if the per-tx balance proof's soundness is ever
weakened: the pool integer is an independent, publicly-auditable witness that
the hidden tier is solvent. Exposed via `getShieldedSupply()` (RPC `getinfo`
`shielded_supply`, builtin explorer "Shielded").

### Consensus rules (v2 TX_PQ), in check order

1. Height gate: v2 accepted only at height ≥ `PQ_HIDDEN_AMOUNTS_MIN_HEIGHT`.
2. Semantic (context-free): counts within `MAX_PQ_INPUTS_PER_TX` /
   `MAX_PQ_OUTPUTS_PER_TX`, hidden outputs ≤ `MAX_PQ_HIDDEN_OUTPUTS_PER_TX`,
   serialized size ≤ `MAX_PQ_TX_SIZE_V2`, exact blob lengths (incl. 6144-byte
   commitment and exact proof sizes), `amount == 0` on every 0x12 and ≠ 0 on
   every 0x10, ≥ 1 hidden output, `unlockHeight == 0` (per-tx), signature
   count == input count. Size checks precede all proof verification (DoS).
3. Input binding: per input, referenced output resolved from chain; plain ref →
   Phase-1 `spendCommit` check; hidden ref → `kDomainCtSpendCommit` check with
   the root recomputed from the STORED commitment.
4. Intra-tx nullifier uniqueness; on-chain nullifier lookups (caller).
5. Fee: explicit `fee ≥ pqTxFeeFloor(MINIMUM_FEE, extra size)`; plain-side sums
   overflow-checked.
6. ML-DSA signature per input over the v2 digest.
7. Balance: `Σ C_in(hidden) + publicValue(Σ plain_in) − Σ C_out(hidden) −
   publicValue(Σ plain_out + fee)` opens to zero; witness norm bound =
   (#hidden ins + #hidden outs).
8. Membership: per hidden output, `verifyValueInSetLog` against the 64-entry
   table (the table is transcript-bound through `(c, denominations)`).

### Validation performance — denomination shortcut (measured 2.38× verify)

The membership verify is the consensus hot path (one per hidden output). Because
every statement is `C_j = c − d_j·G` over the *fixed* denomination table, the
work that a naive verifier redoes per denomination collapses (the lattice analog
of precomputing an ECC denomination ring). Two exploits, both keyed off the GK
identity `Σ_j p_j(x) = x^k`:

- **Aggregate collapse.** `Σ_j p_j(x)·C_j = (x^k·c.t0, x^k·c.t1 − Σ_j d_j·p_j(x))`,
  so the 2^k commitment-scalings (2^k·(kMu+1) ring mults) become `kMu+1` scalings
  of the shared `c` plus 2^k *scalar* poly-scalings (no NTT). The `p_j(x)` are
  built with a product tree (2^{k+1}−2 mults vs 2^k·(k−1)). This is pure
  computation — the resulting `C*` is bit-identical, so a bug can only show up as
  a completeness failure, never a soundness hole.
- **Compact Fiat-Shamir binding.** The transcript binds `(c, denominations)`
  instead of re-serializing all 2^k derived statements (`c.t0` was repeated 2^k
  times ≈ 524 KB → ≈ 9 KB). This is *soundness-equivalent* (the statements are
  deterministically derived) but it is a **normative transcript change**: an
  independent implementation MUST bind `(c, denominations)` the same way, and the
  challenge value differs from the naive binding. It changes no wire *size*.

### Norm bounds are transcript-bound (normative, 2026-07-07)

The acceptance-box parameters are part of the statement, so they are bound into
the Fiat-Shamir transcripts (adversarial-corpus hardening; no wire-size change):

- zero-opening (`discrete-pq-ct-fs-open-v1` / `-fs-balance-v1` / `-fs-gk-agg-v1`):
  `H(domain ‖ key.seed ‖ LE32(len(ctx)) ‖ ctx ‖ LE64(witnessNormBound) ‖
  LE64(maskGamma) ‖ C ‖ w)`. For the balance proof this transitively binds the
  claimed hidden input/output counts (they define the witness bound), so a
  proof cannot be presented under any other counts or box.
- OR one-out-of-many (`discrete-pq-ct-fs-ooom-v1`): `LE64(witnessNormBound)`
  after the context, before the statements.
- log-N membership: unchanged directly — its aggregate leg is a zero-opening
  whose (witnessBound, maskGamma) are injective in the outer
  `witnessNormBound` and `k`, so the binding is inherited.

An independent implementation MUST reproduce these layouts;
`PqLatticeAdversarial.RecomputedSeedForgery{ZeroOpening,LogProof}` carry
byte-exact transcript replicas that fail on drift.

`parseLogProof` is canonical like `parseZeroOpeningProof` always was: exact
length and zero padding bits (re-serialize-equal), so each proof value has one
byte representation at the lattice layer too, not only behind
`verifyCtMembership`.

Measured (`PqLattice.DenomAggregateFastPathMatchesAndIsFaster`, N=64):
**8804 µs → 3692 µs per membership verify (2.38×).** Both prover and verifier
take the shortcut (`proveValueInSetLog` / `verifyValueInSetLog` pass the hint);
the generic per-statement path stays for arbitrary statement sets (Phase 3 coin
membership). A further prover-side win (the garbage commitments `E_i` obey
`Σ_j p_{j,i} = 0` for i<k, so their statement leg vanishes too) is noted but not
yet pulled — it only speeds wallet-side proof generation, not consensus.

### New domain tags (to join the no-collision test set)

| Tag | Use |
|---|---|
| `discrete-pq-ct-mask-v1` | rSeed (commitment randomness) from `ss ‖ outContext` (activated from reserved) |
| `discrete-pq-ct-commit-root-v1` | `valueCommitRoot` over the serialized commitment |
| `discrete-pq-ct-spend-commit-v1` | hidden-output `spendCommit` |
| `discrete-pq-ct-tx-sign-v1` | v2 signing digest |
| `discrete-pq-ct-commit-key-seed-v1` | preimage of the pinned commitment-key seed |
| `discrete-pq-ct-matrix-v1` | scalar commit-key expansion (lattice module) |
| `discrete-pq-ct-matrix-vec-v1` | vector commit-key expansion (lattice module) |
| `discrete-pq-ct-fs-open-v1` | zero-opening FS transcript |
| `discrete-pq-ct-fs-balance-v1` | balance FS transcript |
| `discrete-pq-ct-fs-ooom-v1` | one-out-of-many FS transcript |

### Sizes (measured on real mined transactions, μ=3 pulled)

The binding rank was dropped `kMu = 4 → 3` (the "μ=3" knob), which is the
dominant term in every transmitted commitment. Measured through the live Core
(`PqChainTests::runShieldedSupply`):

| Component | μ=4 (was) | μ=3 (now) |
|---|---|---|
| N=64 membership log-proof (per hidden output) | 106,560 B | **92,992 B** |
| value commitment (per hidden output) | 7,680 B | **6,144 B** |
| balance proof (per tx, `kLambda`-sized) | 5,152 B | 5,152 B |
| **1-in / 1-hidden-out + plain-change shield tx** | **127,091 B** | **111,987 B** |

So a hidden output is ~100 KB and a single-hidden-output tx ~112 KB (−12%). A
full unshield (hidden in → all-plain out, no membership proof) stays ~11 KB. A
1-in/2-hidden-out transfer is ~2× the hidden-output cost ≈ 205 KB.

`kMu` touches only the Module-SIS binding *margin*, not the protocol, so this
cannot introduce a soundness hole — it can only be found too weak by the pending
lattice estimate (gating item #1), which MUST validate `kMu = 3` before any
freeze. Further knobs still on the table (all in the groundwork doc): β-ary
membership (β=4, k=3 ≈ another −10%, but a proof-system change with its own
soundness surface), per-tx amortization of the bit commitments across a tx's
hidden outputs, the f-mask (its ±1 signal is far below the current 2^19 mask),
bimodal masking, and Dilithium t0 low-bit compression. Consensus caps meanwhile:
`MAX_PQ_HIDDEN_OUTPUTS_PER_TX` and `MAX_PQ_TX_SIZE_V2` (see `CryptoNoteConfig.h`).
