# Compact PQ — work run of 2026-12-03

Status snapshot for branch `compact-pq-hardened` (head `1e356d8c`; no code
changes in this run). Companion document: `docs/COMPACT-PQ-HARDENING.md`.
Activation remains **OFF** throughout.

## 1. Full Core build — SUCCESS (the branch's formal gate, now closed on Linux)

The Core edits on this branch had never been compiled into the node. On
2026-12-03 the full project was built on Linux (Muse VM):

- The bundled `external/boost1_65_1` tree ships no headers; Boost **1.83.0**
  was built locally as static libs (coroutine, context, filesystem, thread,
  date_time, chrono, serialization, program_options, atomic). GMP/MPFR from
  the local review deps.
- Configure:
  `cmake -S . -B build-core -DCMAKE_BUILD_TYPE=Release -DBUILD_COMPACT_PQ=ON -DBOOST_ROOT=<local boost> -DDISCRETE_BOOST_PREFER_MODULE=ON -DCOMPACT_PQ_GMP_ROOT=<local deps> -DCOMPACT_PQ_MPFR_ROOT=<local deps>`
- Result: **100% built, 0 errors** — `discreted`, `walletd`, `greenwallet`
  and all libraries link.
- Caveat: this verifies the **Linux** build. The Windows/MSI build remains
  unverified.

## 2. Security re-audit pass — no new flaws found in the areas covered

Read-through of the compact paths, 2026-12-03:

- `src/CryptoNoteCore/CompactPqValidation.cpp` — shape checks, canonical
  commitment check, F-4 verify-once cache (key binds the full statement
  serialization + proof bytes; only successes cached; signatures, nullifiers
  and reserve recomputed per call): correct.
- `src/CompactPQ/transaction.cpp` — codec decoder is bounds-checked
  throughout (counts capped before resize, proof length ≤
  `XDS_CPQ_MAX_PROOF`, extra ≤ 4096, trailing bytes rejected);
  `makeStatement` rejects duplicate outpoints and uses checked addition for
  public aggregates; `nextPoolReserve` handles overflow/underflow explicitly.
- `src/CompactPQ/mixed_proof.c` — layout/tier selection, K=6 carry encoding,
  F-7 parameter-set digest, F-8 hedged coins: all match the hardening doc;
  entry points validate statements before use.
- `src/CompactPQ/delivery.cpp` — mask sampler's worst-case bit consumption
  exactly equals its stream buffer (no OOB read); per-output AEAD keys make
  the zero nonce sound; `recover()` re-derives and compares spend commitment,
  mask and amount commitment.
- `src/CryptoNoteCore/CryptoNoteSerialization.cpp` — compact arrays capped
  at 2 inputs / 32 outputs before allocation; proof blob capped at
  `PQ_COMPACT_MAX_PROOF_SIZE` = 131,072; fixed-size PQ fields enforced via
  `serializePqBlob`.
- Activation: `Currency::compactPqActive` defaults to `UINT32_MAX` (never);
  judged at the carrying height on the block path, tip only for pool
  admission.

Previously open review items verified **already closed in-tree** (not
re-fixed): F-6 (≈128-bit end-to-end soundness label documented), F-7 (domain
tags at `-v2` + parameter-set digest binding), F-8 (hedged prover coins).
The headroom lemma re-derivation at the widened K=6 constants is written in
`docs/COMPACT-PQ-HARDENING.md`: |B_i| ≤ 224 vs (q−1)/2 = 6,144, ≈27× margin
at tier34.

**Grouped inputs:** the symbol `MAX_PQ_GROUPED_INPUTS_PER_TX` (and the
keyRef-expansion parse path) does not exist anywhere in this repository —
checked `master`, `compact-pq-hardened`, `dev/pq`, `dev/phase2`,
`pq-phase2-crypto`. The 256→1024 cap question therefore does not apply to
this repo's current code; it can only be decided if/when that code lands
here. No constant was changed.

## 3. Merge state

`compact-pq-hardened` is **157 commits ahead of and 0 behind**
`origin/master`: master is fully contained in the branch; there is nothing
to merge in that direction. Merging the branch back into master is a
separate decision, not taken in this run. No open PRs exist on the repo.

## 4. F1 forgery proof-of-concept — not executed in this environment

The executed PoC (patching a copy of the prover to forge `h` for a false
witness) could not be produced in the Muse environment. The equation-level
analysis stands in `docs/COMPACT-PQ-HARDENING.md` (124 free `h` coefficients
vs 64 constraints at λ=4), together with the F1(b) lattice confirmation from
the 2025-11-25 external review. Producing the executed PoC remains possible
in the MSI session, which produced the F1(b) evidence.

## 5. Lattice Estimator — running

Per Aiwe's explicit go-ahead on 2026-12-03, the published Lattice Estimator
(malb/lattice-estimator, under SageMath) is being run against the in-tree
inputs in `tools/paramgen/estimator/`, unmodified. Results will land in
`tools/paramgen/estimator/RESULTS-2026-12-03.md` (environment, estimator
commit, numeric costs per parameter set, verdict per set against the claimed
ML-DSA-65 / ≈128-bit level). No parameters will be changed on the basis of
the run without a separate decision.

## 6. What still stands between this branch and production

1. End-to-end tests on the built node (local network: compact txs through
   mempool admission and block validation). The standalone harness is green
   (9 shapes accept; tamper/fee/truncation/swap/dup/wamt and cross-tier /
   cross-version all reject), but the built `discreted` has not yet carried
   a compact tx.
2. A fresh fuzz campaign against the built code (prior campaigns covered
   the standalone snapshot).
3. Estimator verdict (item 5) — and, if any set falls short, a parameter
   decision.
4. Bugs reported verbally by a project partner in "LaZer and the hidden
   amounts" — no details available yet; triage is blocked on specifics.
5. External cryptographer review. Until it happens, activation stays OFF.
