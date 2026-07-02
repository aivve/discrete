# Phase 2/3 Lattice Crypto Groundwork

Branch: `pq-phase2-crypto`. Module: `src/crypto_pq/lattice/`. Tests: `PqLatticeTests`.

**Status: GROUNDWORK — NOT CONSENSUS.** Nothing here is wired into any wire
format, wallet, or validation path. This module makes the Phase 2 (hidden
amounts) and Phase 3 (untraceability) cryptography real — correct algebra,
working proofs, exercised end-to-end in tests — so the remaining work is
parameterization, review, and integration rather than construction.

Plan documents: `docs/PQ-PHASE2-CONFIDENTIAL.md` (design intent), and the
denomination-bundle / untraceability plans this implements the machinery for.

## What is implemented

| Piece | File | Role |
|---|---|---|
| Ring `R_q = Z_q[X]/(X^256+1)`, NTT mul, SHAKE samplers | `LatticeRing.{h,cpp}` | arithmetic substrate |
| Module-SIS/LWE commitment (BDLOP shape), additively homomorphic | `LatticeCommit.{h,cpp}` | value/serial commitments |
| FS-with-aborts zero-opening proof + balance proof | `LatticeZk.{h,cpp}` | supply integrity: `Σin − Σout − fee` opens to 0 |
| One-out-of-many (Σ-protocol OR-composition) + denomination membership | `LatticeOneOutOfMany.{h,cpp}` | "committed value ∈ D" without revealing which |
| Serial scheme prototype (`S = H(s)`, serial commit, coin-commit binding) | `ShieldedSerial.{h,cpp}` | Phase 3 double-spend tag machinery |
| Append-only SHA3-256 Merkle tree | `CommitmentTree.{h,cpp}` | Phase 3 pool data model |

### The commitment

```
key:  A0 = [I_mu | A0'],  a1 = [0_mu | 1 | a1']   (uniform parts from a seed)
C(m; r) = (t0, t1) = (A0·r, <a1,r> + m),   r ∈ ternary^lambda
```

Binding rests on Module-SIS (relaxed openings), hiding on Module-LWE. Amounts
are constant polynomials; `q = 3·2^30 + 1` exceeds the total atomic supply
(2.1e9), so the homomorphic balance identity mod q implies integer equality —
the CRT-large-Q route: **no range proof is needed for balance**, only
denomination membership per slot (which is what bounds each committed value).

### The proofs

Both proofs are instances of ONE primitive — "this commitment opens to zero":

* **Balance**: `Σ C_in − Σ C_out − fee·G` opens to zero with witness
  `Σ r_in − Σ r_out`. Public/plain amounts (coinbase, fee, shield/unshield
  boundary) fold in as zero-randomness public-value terms.
* **Denomination membership**: `C − d_j·G` opens to zero for a hidden `j`,
  OR-composed across the denomination set with XOR-shared Fiat-Shamir
  challenge seeds. The proof is linear in |D| — right-sized for denominations
  (8–64), and a placeholder for the Phase 3 pool window, where the log-N
  "Short Lattice-based One-out-of-Many Proofs" construction replaces it.
  **The statement and API are the Phase 3 statement** ("one of these
  commitments opens against my witness"), so that upgrade is a proof-system
  swap, not a redesign.

### Provisional parameters (LatticeRing.h)

d=256, q=3·2^30+1, lambda=8, mu=4, eta=1 (ternary), kappa=60, gamma=2^19.
Chosen to make the protocols real and to sit in the plausible range; the
tests pin the facts the design needs (q prime, q ≡ 1 mod 2d, q > supply,
acceptance box wide enough for a 32-in/64-out balance witness).

## Gating items before any consensus use

1. **Security estimation** of the Module-SIS/MLWE parameters (lattice
   estimator; relaxed-opening binding bounds; challenge-space/soundness
   accounting for the OR-composition).
2. **QROM Fiat-Shamir review** — FS-with-aborts soundness in the quantum
   random-oracle model is a research-grade line item for a PQ coin.
3. **MatRiCT-family patent due diligence** — resolve before committing to the
   log-N one-out-of-many construction (flagged in the plan; applies to the
   clean-room implementation too).
4. **Abelian cross-validation** — run `pqringct` (reference only, no code
   reuse: their repos carry no license) to emit commitment / one-out-of-many
   test vectors and cross-check this module, the same discipline as the
   NIST-KAT gate for ML-KEM/ML-DSA. Their production q / ranks / proof sizes
   also sanity-check our parameter selection.
5. **Wire design**: hidden-output tag (0x11) layout, `spendCommit` extension
   to bind `valueCommitRoot`, encPayload growth (denomination indexes +
   openings), signing-digest changes — per `docs/PQ-WIRE-FROZEN.md` process.
6. **Constant-time / side-channel pass** — the samplers and NTT here are
   straightforward variable-time code; wallet-side proving must be hardened
   before shipping.
7. Domain tags used here (`discrete-pq-ct-*-v1`, and the DRAFT serial-secret
   tag) must be added to the PqDerive no-collision test set when frozen.

## Deliberate simplifications (groundwork honesty)

* Proof serialization is raw 4-byte coefficients — no packing/compression.
* The OR-proof retries reuse deterministic per-attempt masks derived from the
  caller's `rngSeed` (reproducible tests); production proving must use fresh
  CSPRNG masks.
* `assert`-level checks instead of hardened error handling.
* Prover time and proof sizes are unoptimized (schoolbook fallbacks kept as
  test oracles; per-branch full responses in the OR proof).
