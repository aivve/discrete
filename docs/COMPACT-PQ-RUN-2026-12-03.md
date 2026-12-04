# Compact PQ — work run of 2026-12-03

Status snapshot for branch `compact-pq-hardened` (head `1e356d8c`; no code
changes in this run). Companion document: `docs/COMPACT-PQ-HARDENING.md`.
Activation remains **OFF** throughout.

> **Corrections and status after consolidation (review of 2026-12-03).**
> This note is kept as the record of that run. On consolidation the branch
> was rebuilt on current master (`a39f0c29`) from `review/compact-pq-rebased`;
> see `docs/COMPACT-PQ-HARDENING.md` (sections dated 2026-11-27 and
> 2026-11-29). Where this note and the repository disagree:
>
> - **§3 Merge state.** The branch was 19 ahead and 33 *behind* master
>   (merge base `7433142a`), and it still carried the swap code master
>   removed. It now sits on master, with swaps gone.
> - **§2 Grouped inputs.** `MAX_PQ_GROUPED_INPUTS_PER_TX` was on master
>   (#52), and #60 has since raised it to 1024. The consolidated branch takes
>   master's grouped authorization, sender and cap as they are. The
>   cherry-picked grouped commits and the ported denomination sender described
>   in the last section are superseded. Compact transactions still reject
>   key-reference inputs (`shape()`, tested in `CompactCore`).
> - **§2 "No new flaws".** Two soundness defects were open at the time and are
>   now fixed:
>   - the tier parameter sets failed the modular-lift condition, and tier34
>     accepted a wrong commitment opening (fixed, with a permanent negative);
>   - Schwartz–Zippel repetitions reused one challenge, and the l2 blocks
>     shared a domain (fixed: per-repetition seeds and per-block domains).
>
>   Node-side DoS and the flat compact fee were also open. A per-tier
>   verification weight, a weighted fee floor and a per-block budget have
>   landed, and proofs are now verified outside the locks.
> - **§4 Forgery PoC.** The F1(b) z3/z4 forgery was executed on 2026-11-26
>   (stock `496c4c22` accepted a 1-in/1-out mint) and is a permanent negative
>   in `tests/CompactPQ/standalone/forgery/`. Still unexecuted: the F1(a)
>   `h`-ordering PoC, a z3 variant and the bad-witness set. The review it
>   cites is dated 2026-11-25, not 2025, and was a model review, not an
>   external one.
> - **§5 Estimator.** `compact_pq_estimator.py` and its README are now in
>   `tools/paramgen/estimator/` and cover all eight sets plus the amount
>   commitment (`results_rough.json`, `results_full.json`).
>   `RESULTS-2026-12-03.md` is the separate run for the four native sets, and
>   its numbers agree with these.
> - **§6.4 Verbal bug reports.** These are written up, with executed PoCs, in
>   `docs/reviews/` of the reviewer's checkout: the 2026-11-25 review and the
>   2026-11-27 independent review.
> - **§6.1.** `CompactPqChainTests` already carries compact transactions
>   through real Core mempool admission, block validation, reopen and
>   rollback, in process. A live multi-node run is still owed.

## 1. Full Core build — SUCCESS (the branch's formal gate, now closed on Linux)

The Core edits on this branch had never been compiled into the node. On
2026-12-03 the full project was built on Linux:

- The bundled `external/boost1_65_1` tree ships no headers; Boost **1.83.0**
  was built locally as static libs (coroutine, context, filesystem, thread,
  date_time, chrono, serialization, program_options, atomic). GMP/MPFR from
  the local review deps.
- Configure:
  `cmake -S . -B build-core -DCMAKE_BUILD_TYPE=Release -DBUILD_COMPACT_PQ=ON -DBOOST_ROOT=<local boost> -DDISCRETE_BOOST_PREFER_MODULE=ON -DCOMPACT_PQ_GMP_ROOT=<local deps> -DCOMPACT_PQ_MPFR_ROOT=<local deps>`
- Result: **100% built, 0 errors** — `discreted`, `walletd`, `greenwallet`
  and all libraries link.
- Caveat: this verifies the **Linux** build. The Windows build remains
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
witness) has not been produced yet. The equation-level
analysis stands in `docs/COMPACT-PQ-HARDENING.md` (124 free `h` coefficients
vs 64 constraints at λ=4), together with the F1(b) lattice confirmation from
the 2025-11-25 external review. Producing the executed PoC remains an open
follow-up item.

## 5. Lattice Estimator — running

The published Lattice Estimator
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

## Grouped inputs merge — 2026-12-03

Grouped input authorization (key-reference inputs, wire tag 0x13) merged from
the upstream implementation into this branch. The feature remains gated by
`parameters::PQ_GROUPED_AUTH_HEIGHT`, which equals
`PQ_TRANSCRIPT_V2_HEIGHT` (`UINT32_MAX`): implemented, not scheduled.

### What was taken

- `consensus: add grouped input authorization to the unscheduled v2 fork`
  (upstream `feat/grouped-input-auth`): `PqInput::keyRef` and
  `PQ_NO_KEY_REF` in `include/CryptoNote.h`; the reference wire form and
  `resolvePqKeyReferences` in the Core serializer; signature counting by
  key-carrying inputs; the grouped caps in `CryptoNoteConfig.h`
  (`MAX_PQ_GROUPED_INPUTS_PER_TX` = 256 total inputs,
  `MAX_PQ_INPUTS_PER_TX` = 32 key-carrying); height gating and structural
  checks in `PqValidation` (a reference must name an earlier key-carrying
  input and hold exactly that key; the signature count must equal the
  key-carrying count); the version-2 digest binding of key references in
  `PqDerive`; `Blockchain`, explorer and swap-validation touchpoints; the
  transaction builder's grouped emission; the test suite
  `tests/test_pq_grouped_auth.cpp`.
- `serialization: refuse oversized reference lists before copying keys`:
  `resolvePqKeyReferences` refuses a list longer than
  `MAX_PQ_GROUPED_INPUTS_PER_TX` before any 1952-byte key is copied, so the
  ~28x parse-time expansion of a reference list stays bounded by the cap
  (at most 256 keys, ~0.5 MB) whatever the wire bytes claim.

Not taken: the upstream wallet consolidation feature, the
one-output-per-recipient sender rewrite and the sweep policy that the
upstream grouped branch also carries; the upstream testnet grouped-auth
heights (activation stays unscheduled on every network here); and the
separate proposal to raise the grouped cap to 1024 (the cap stays 256).

### Conflicts and adaptations

- `include/CryptoNote.h`, `CryptoNoteSerialization.cpp`: comment and
  counting conflicts only — the compact proof block and the compact
  signature-count check are kept, and the signature count now counts
  key-carrying inputs only, as the grouped design requires.
- Compact transactions: the compact serializer path does not resolve key
  references and the compact shape counts one signature per input, so a
  key-reference input is outside the compact shape. It already failed the
  field-size checks on the wire (a reference parses with an empty key);
  `CompactPqValidation` now also rejects it explicitly ("compact input
  must carry its own key"), which covers transactions built in memory.
- `src/Wallet/PqSender.{h,cpp}`: the upstream grouped sender changes build
  on a rewritten sender that is not part of this merge. The grouped
  semantics were ported onto this branch's sender instead: input selection
  tracks distinct spend keys next to the input count — while grouped
  authorization is inactive the caps coincide at 32 and selection is
  unchanged; once active, the total cap rises to 256 while distinct keys
  (and signatures) stay bounded by 32, and a candidate introducing a new
  key is skipped once the key cap is full.
- Two upstream sender tests assumed the consolidation entry point and the
  sweep policy; they were adapted to this branch's sender (an ordinary
  send that needs 256 same-key inputs; exact selection counts instead of
  sweep bounds). Three compact cases were added (a key-carrying compact
  transaction passes the shape check; a key-reference input is refused in
  memory and on the wire).

### Verification (2026-12-03, Linux)

- Full build with the recipe of section 1 (`BUILD_COMPACT_PQ=ON`):
  **100%, 0 errors** — `discreted`, `walletd`, `greenwallet` and all
  libraries link with the grouped code and the compact backend together.
- `pq_grouped_auth_tests`: **20/20 pass**. Wire form: references serialize
  without the key and parse back populated; self, forward and chained
  references and the 0x13 tag carrying the no-reference value are refused
  at parse; a 257-reference list is refused before any key is copied and
  exactly 256 resolves; a 256-input grouped transaction round-trips
  byte-identically and validates, and 257 inputs do not parse. Semantics:
  a reference must hold the referenced key; caps are 32 keys and 256
  inputs; references are refused until activation and optional after it;
  only the signer can change an input's form; a reference cannot spend
  another key's output; the one signature covers every referencing input.
  Digest: the batched digest equals the one-shot definition, and the
  version-2 digest binds every key reference while version 1 does not.
  Builder: groups only when active. Sender: a payment needing 256
  same-key inputs is refused before activation and succeeds after it with
  one signature and a serialized size under 30 KB (the 256-input maximum
  stays far below the 256 KiB transaction size cap); a 151-input payment
  selects exactly 151 inputs. Schedule: the grouped height equals the
  transcript-v2 height, `UINT32_MAX`.
- Compact interaction: a key-carrying compact transaction passes the
  compact shape check; a compact transaction carrying a key-reference
  input is refused by the semantic check both when built in memory and
  when read from the wire. The grouped and compact validation entry
  points exercised here are the same functions the chain code calls.
- Regression: `pq_chain_tests` PASS; `pq_sender_tests` 22/22;
  `pq_tx_builder_tests` 19/19; `pq_validation_tests` 33/33.
- Compact standalone harness (the pre-existing hidden-amounts suite):
  fully green — all 9 shapes prove and verify at their pinned sizes
  (23,345–103,675 bytes); the tamper, fee, truncation, swap, duplicate
  and wrong-amount classes are rejected for every case; cross-tier and
  cross-version proofs are rejected; the production-mask cases (10–15)
  all accept and reject tampering.
- Not done: a live multi-node testnet run of grouped or compact
  transactions (both features are unscheduled, so no network can carry
  them yet); the estimator run of section 5 is unaffected by this merge.
