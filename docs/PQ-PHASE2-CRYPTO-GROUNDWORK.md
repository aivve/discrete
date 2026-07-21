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
| Module-SIS/LWE commitment (BDLOP shape) + vector-message variant, additively homomorphic | `LatticeCommit.{h,cpp}` | value/serial/bit commitments |
| FS-with-aborts zero-opening proof + balance proof | `LatticeZk.{h,cpp}` | supply integrity: `Σin − Σout − fee` opens to 0 |
| One-out-of-many (Σ-protocol OR-composition), linear in N | `LatticeOneOutOfMany.{h,cpp}` | small-set baseline + size yardstick |
| **Log-N one-out-of-many** (Groth–Kohlweiss index bits over the vector commitment) | `LatticeLogOneOutOfMany.{h,cpp}` | the size-optimized membership proof |
| Bit-packed wire serialization (responses at box width, commitments at 48 bits) | `LatticePack.{h,cpp}` | smallest-transmission encoding |
| Serial scheme prototype (`S = H(s)`, serial commit, coin-commit binding) | `ShieldedSerial.{h,cpp}` | Phase 3 double-spend tag machinery |
| Append-only SHA3-256 Merkle tree | `CommitmentTree.{h,cpp}` | Phase 3 pool data model |

### The commitment

```
key:  A0 = [I_mu | A0'],  a1 = [0_mu | 1 | a1']   (uniform parts from a seed)
C(m; r) = (t0, t1) = (A0·r, <a1,r> + m),   r ∈ ternary^lambda
```

Binding rests on Module-SIS (relaxed openings), hiding on Module-LWE. Amounts
are constant polynomials; `q = 29·2^43 + 1` (48 bits) exceeds the total atomic
supply (2.1e9), so the homomorphic balance identity mod q implies integer
equality — the CRT-large-Q route: **no range proof is needed for balance**,
only denomination membership per slot (which is what bounds each committed
value). The 48-bit size is set by the log-N proof's `kappa^k` witness-norm
growth, not by the supply. A vector-message variant (`commitVec`, runtime
message rows) carries the log-N proof's per-level bits/masks in single
commitments.

### The proofs

Both proofs are instances of ONE primitive — "this commitment opens to zero":

* **Balance**: `Σ C_in − Σ C_out − fee·G` opens to zero with witness
  `Σ r_in − Σ r_out`. Public/plain amounts (coinbase, fee, shield/unshield
  boundary) fold in as zero-randomness public-value terms.
* **Denomination membership**: `C − d_j·G` opens to zero for a hidden `j`.
  Two constructions share the statement and the security posture:
  - **OR-composition** (`LatticeOneOutOfMany`): linear in N. Simplest, kept as
    the baseline and the size yardstick; smallest choice below N ≈ 16.
  - **Log-N Groth–Kohlweiss** (`LatticeLogOneOutOfMany`): the size-optimized
    construction. Commits to the k = log2 N index bits in ONE vector
    commitment, proves bit well-formedness via the GK identity
    `f(x−f) = x·[a(1−2δ)] − a²`, and reduces the whole membership statement
    to a single zero-opening on
    `Σ_j p_j(x)·C_j − Σ_i x^i·E_i = Com(0; x^k·r − Σ x^i·ρ_i)`.
    Two of the four vector commitments (A, D) are never transmitted — the
    verifier reconstructs them from the verification equations and re-checks
    the Fiat-Shamir hash. All responses are bit-packed at their acceptance-box
    width (LatticePack).

### Measured proof sizes (PqLattice.LogProofSmallerThanOrProof)

| N (set size) | OR proof | log-N proof (mu=3) | ratio |
|---|---|---|---|
| 8  | 41.2 KB | 56.0 KB | 0.74x (OR wins) |
| 16 | 82.4 KB | 68.2 KB | 1.21x |
| 64 | 329.7 KB | **93.0 KB** | **3.55x** |

The gap grows linearly in N: the log proof's N-dependent cost is only the k
garbage commitments (+1 vector-commitment row and +1 masked bit per doubling),
so the Phase 3 pool-window regime is where it pays decisively.

**Knob pulled (2026-07-07): mu = 4 → 3.** The binding rank is the dominant term
in every transmitted commitment (the k garbage commitments E, the two vector
commitments B/C, and the on-wire value commitment). Dropping it took the N=64
proof from 106.6 KB → 93.0 KB (−12.7%) and the value commitment 7680 → 6144 B,
and it improved the log/OR ratio at N=64 from 3.1x to 3.55x. It touches ONLY the
Module-SIS binding margin, so it cannot introduce a soundness hole — only be
found too weak by the security estimate, which MUST validate mu=3 before freeze.

Knobs still not pulled: the β-ary generalization (β^k = N with small k — fewer
garbage commitments AND a smaller aggregate mask, since witness growth is
kappa^k; β=16, k=3 covers N=4096 within the current q; note β>2 grows the vector
commitments by (β−1), so at N=64 β=4/k=3 is the size-optimal digit base, ≈ −10%
more — but it is a proof-system change with its own soundness surface, not a
parameter tweak), the f-mask (its masked signal ‖x·δ‖∞ ≤ 1 sits far below the
current 2^19 box), and per-output amortization of the bit commitments across a
transaction's K denomination slots (the plan's aggregate bundle proof).

### Provisional parameters (LatticeRing.h)

d=256, q=29·2^43+1 (48-bit), lambda=8, mu=3, eta=1 (ternary), kappa=24
(challenge space C(256,24)·2^24 ≈ 2^140), gamma=2^19; the log-N aggregate leg
derives its own mask from kappa^k (gkAggregateBounds), capped at k ≤ 6 (N=64)
under the current q — larger windows go β-ary rather than raising q further.
Chosen to make the protocols real and to sit in the plausible range; the
tests pin the facts the design needs (q prime and 48-bit, q ≡ 1 mod 2d,
q > supply, acceptance boxes wide enough for a 32-in/64-out balance witness
and a k=6 membership witness).

## Gating items before any consensus use

1. **Security estimation** of the Module-SIS/MLWE parameters (lattice
   estimator; relaxed-opening binding bounds; challenge-space/soundness
   accounting for the OR-composition).
2. **QROM Fiat-Shamir review** — FS-with-aborts soundness in the quantum
   random-oracle model is a research-grade line item for a PQ coin.
3. **Construction provenance** — the log-N proof implements the published
   Groth–Kohlweiss (Eurocrypt 2015) index-bit structure over our own BDLOP
   commitments, independently from any third-party code. Project decision
   (2026-07-02): proceed on the published-academic-work basis; no code or
   scheme is taken from the MatRiCT/pqringct implementations.
4. **Cross-validation** — the same discipline as the NIST-KAT gate for
   ML-KEM/ML-DSA, in three steps:
   - *(DONE 2026-07-07)* Adversarial corpus ported from the BTX/SMILE2 attack
     suites (`smile2_{adversarial,deep,extreme,realworld_attack,
     comprehensive_gap,audit}_tests.cpp`) into `PqLatticeAdversarial.*` and the
     `PqHidden` statement-attack tests: recomputed-FS-seed forgeries, forged
     selectors, cross-proof swaps, shape/norm/serialization attacks,
     key/domain/context-binding mismatches, fabricated proofs. The
     recomputed-seed tests carry byte-exact TRANSCRIPT REPLICAS — a first
     independent recomputation of the FS layouts that fails on drift.
   - Independent reimplementation of the commitment + one-out-of-many
     (Python/SageMath at our parameters) and value-level diffing against the
     C++ — the real second-implementation gate.
   - Abelian `pqringct` as an external reference point (reference only, no
     code reuse: their repos carry no license); their production q / ranks /
     proof sizes also sanity-check our parameter selection.
5. **Wire design**: hidden-output tag (0x12) layout, `spendCommit` extension
   to bind `valueCommitRoot`, encPayload growth (denomination indexes +
   openings), signing-digest changes — per `docs/PQ-WIRE-FROZEN.md` process.
6. **Constant-time / side-channel pass** — the samplers and NTT here are
   straightforward variable-time code; wallet-side proving must be hardened
   before shipping.
7. Domain tags used here (`discrete-pq-ct-*-v1`, and the DRAFT serial-secret
   tag) must be added to the PqDerive no-collision test set when frozen.

## Deliberate simplifications (groundwork honesty)

* Proof retries reuse deterministic per-attempt masks derived from the
  caller's `rngSeed` (reproducible tests); production proving must use fresh
  CSPRNG masks.
* `assert`-level checks instead of hardened error handling.
* The log-N proof is binary (β=2) with k ≤ 6; the β-ary generalization for
  Phase 3 windows is a parameter/loop extension of the same skeleton.
* Soundness of the GK extraction (relaxed openings under challenge
  differences, binding at the grown norm bounds) is asserted structurally,
  not yet proven at these parameters — part of gating item 1.
* Prover time is unoptimized (schoolbook fallbacks kept as test oracles;
  coefficient products recomputed per abort retry).
