# Compact PQ — hardened qualification branch

Base: `discretecoin/discrete` @ `7433142a` (master after PR #39) with the
September 2026 contributor package (`compact-pq-core-7433142-adapted`) applied,
plus the fixes below. Branch purpose: a reviewable, buildable record of what
"adoptable" would require — **not** a consensus candidate.
`BUILD_COMPACT_PQ` still defaults OFF and activation still defaults to never.

## Fixed in this branch

### F1 — Fiat–Shamir ordering in the vendored LaZer fork
`external/compact-pq/lazer/src/lin-proofs.c`, functions `_lnp_tbox_prove` /
`_lnp_tbox_verify`:

1. **h is now bound into the transcript before mu.** Previously the
   quad-many combination challenges were
   `mu = polyvec_urandom(H2)` with H2 independent of `h`, while the verifier
   only checks `h`'s coefficients 0 and d/2 and lets `h` enter the combined
   equation as a constant shift. At lambda = 4 a cheating prover had
   2 x 62 = 124 free `h` coefficients against 64 equations and could solve
   for an `h` that satisfies the combined check for a false witness.
   Fix: after the quad equations are built, both sides replace the
   transcript hash with `SHAKE128(H2 || enc(h))`, where `enc(h)` is the
   exact byte encoding `h` carries in the proof, and `mu` derives from
   that. Choosing `h` after seeing `mu` is no longer possible.
2. **z3/z4 Schwartz–Zippel combiners now derive from the post-tg hash.**
   Refinement of the original finding: the accumulate functions'
   `seed` argument conflates two roles — expanding the ARP matrices
   R/Rprime (which must stay seeded by `cseed`, the value saved as
   `hash0`, because `__lnp_tbox_compute_z34` expands them from `cseed`)
   and deriving the combiner matrix `V`. The functions now take a
   separate `gseed` used only for `V`; call sites pass `hash0` for the
   expansion and the post-tg `hash` for `V`. A naive "pass H2 for both"
   version breaks the honest prover (caught by LaZer's own
   `___check_coeff0` assertion); the split is the correct form.

### F3 — commitment matrix provenance
`src/CompactPQ/commitment_matrix.h` is regenerated from the documented
public seed `"XDS-LAB-COMMIT-3x13-v1"` (the RFC-1 string) by
`tools/gen_commitment_matrix.py`: SHAKE-256 stream, little-endian uint16
words, accept `w < 5*12289`, value `w mod 12289`, filled row/poly/coeff.
`python3 tools/gen_commitment_matrix.py --check` reproduces the header
byte-for-byte. The shipped table matched no documented derivation and is
replaced. (Commitments change; nothing was ever deployed.)

### F2 — parameter regeneration at an ML-DSA-65-comparable level
Second commit on this branch. All four parameter sets
(`src/CompactPQ/shape1_param.h`, `shape2_param.h`, `shape3_param.h`,
`mixed_params.h`) regenerated with the statement structure unchanged
(same m1, alpha, nbin, n, B, nprime) at **KAPPA = 192** and a root
Hermite target of **delta = delta_0f(620) ~ 1.002916** (~2^181 classical
/ ~2^159 quantum core-SVP, the ML-DSA-65 tier), up from the shipped
KAPPA = 128 / ~1.0044 (~2^101 / 2^89).

Method: the authors' own generator logic (`lnp-tbox-codegen.sage` +
`codegen.sage` from upstream LaZer) ported to pure Python in
`tools/paramgen/` (`lnp_tbox.py`, `estimator_delta.py`; statement-side
driver tails kept verbatim in `tools/paramgen/tails/`). The port was
validated before any new numbers were trusted: at the shipped targets
it reproduces all four headers byte-for-byte (one immaterial exception:
the scM4 rejection constant's lowest limb differs at ~1.8e-21 relative,
a floating-point artifact of the port), and its MLWE delta search
reproduces the shipped search boundary exactly (log2q = 43: k = 28 ->
1.0042575, the value printed in the shipped header).

Resulting levels (as printed in the regenerated headers):

- shape1: MSIS root Hermite 1.0028803, MLWE 1.0028917, m2 = 78
- shape2: MSIS root Hermite 1.0029067, MLWE 1.0028917, m2 = 78
- shape3: MSIS root Hermite 1.0028683, MLWE 1.0028883, m2 = 81
- mixed:  MSIS root Hermite 1.0028886, MLWE 1.0028883, m2 = 81

Proof sizes grew ~20–50% (see tests below); the largest measured proof
is 30,861 B, deterministic across runs, under the existing
`XDS_CPQ_MAX_PROOF` = 32,768 cap (margin ~1.9 KB) and far under the
65,536 B transaction cap. Moduli changed slightly (e.g. shape1
q: 4398046511269 -> 4398046511437), so old and new proofs are mutually
incompatible — verified below.

Caveat: the security levels above come from the generator's internal
delta model (the same model that produced the shipped sets' stated
levels). An independent run of the published Lattice Estimator against
these exact instances remains a separate gate — see Still open.

### F-6 — honest end-to-end soundness label (documentation)

The figures in the F2 section are MSIS/MLWE **hardness** estimates for
the regenerated instances. They are not the protocol's end-to-end
soundness: the knowledge error is 2^-127 in every parameter set (see
the generated headers), so the honest end-to-end soundness label is
**≈128-bit**, even though the hardness targets sit at the KAPPA = 192 /
ML-DSA-65 tier. Any wording that implies 192-bit end-to-end security
is wrong and has been corrected here.

### Stage 1 hardening (2026-11-24): F-7, F-8, F-5

**F-7 — domain separation and parameter-set binding.**
All package domain tags bumped from `-v1` to `-v2` (the parameter sets
changed materially under F2, so the old tags were false labels):
`delivery.cpp` (delivery context, mask-seed, AEAD-keys),
`transaction.cpp` (prefix hash, signing digest), and `mixed_proof.c`
(the mixed tag and the shaped-proof tag `XDS-CPQ-SHAPED-v2`). The
commitment-matrix seed string `"XDS-LAB-COMMIT-3x13-v1"` in
`commitment_matrix.h` is generation provenance for the matrix itself
and is **not** a runtime domain input; it is unchanged and the matrix
is unchanged. Additionally, `mixed_proof.c` now computes a canonical
parameter-set digest (`params_digest`: every defining constant of the
selected set serialized in struct order and hashed) and binds it into
the transcript seed in `domain()`, so a proof is valid only under the
exact parameter set it was created for.

**F-8 — hedged prover coins.**
`xds_cpq_prove` never uses the caller's coins raw. Effective coins are
`H("XDS-CPQ-HEDGED-COINS-v2" || coins || H(witness) || pp)` (the
package's SHA3-256; pp already binds statement and parameter-set
digest), ML-DSA style: a broken or repeating RNG alone cannot reuse
mask randomness across distinct witnesses or statements. The verifier
and the proof format are unchanged.

**F-5 — malicious-prover negative tests.**
The standalone harness gained a fourth case (3 notes, shape3 set —
previously uncovered) and structural negative modes: `swap`
(exchanged proof halves), `dup` (duplicated component), `wamt`
(statement commitment re-encoded for amount+1 against the original
proof) and `crossK` (proof replayed under another case's statement,
all ordered pairs). Isolation builds confirmed the domain separation
is live, not cosmetic: reverting only the two `mixed_proof.c` domain
tags to `-v1` (digest and hedging kept) makes proofs reject in both
directions, and changing only the parameter-digest input does the
same.

Stage 1 test results (standalone harness, gcc 13.3):

- positives, all four shapes ACCEPT — sizes after (before):
  case 1 (mixed) 30,835 B (30,861), case 2 (shape1) 23,483 B (23,516),
  case 3 (shape2) 25,647 B (25,661), case 4 (shape3) 28,617 B (new).
  The small shifts are the F-8 coin stream, not a format change.
- largest case across 5 coin seeds: 30,835–30,870 B; margin to the
  32,768 cap ≥ 1,898 B. Proving is deterministic per (coins, witness,
  statement): identical inputs reproduce identical proof bytes.
- negatives: tamper / fee / trunc / swap / dup / wamt / cross-shape —
  36 of 36 REJECT.
- cross-version: shipped-parameter (v1) proofs REJECT under the v2
  verifier and vice versa; v1-tag-only and digest-only isolation
  variants REJECT in both directions.

### Stage 1 gates (2026-11-24): decoder fuzzing, `abort()` reachability audit

**Coverage-guided decoder fuzzing.**
Target: `tests/CompactPQ/standalone/cpq_fuzz.c` — mutated proof bytes
fed to `xds_cpq_verify()` under the four harness statements (mixed +
shape1/2/3), i.e. the `lin_verifier_verify_bounded` decoding path a
remote peer controls. Build: gcc 13.3, ASan + UBSan
(`-fno-sanitize-recover=all`), coverage guidance via
`-fsanitize-coverage=trace-pc` (this gcc build does not accept
`trace-pc-guard`; edges are keyed by instrumentation call site in the
driver's `__sanitizer_cov_trace_pc`). Assertions in the vendored
library were **enabled** for the whole campaign, so an assertion
failure would have aborted the target and been recorded as a crash.
Seed corpus: 18 valid proofs (4 coin seeds × 4 cases + 2 harness
artifacts); mutations: bit/byte edits, interesting values, truncation,
extension, intra- and cross-input splicing; inputs discovering new
edges joined the corpus (18 → 40/45 entries). Two workers in parallel;
see `tests/CompactPQ/standalone/FUZZING.md` for the reproduction
protocol.

Results (2026-11-24): **≥4,789 executions** over ~27 minutes of
fuzzing (a 9-minute phase interrupted by a host restart, then a full
18.3-minute phase; per-worker edge coverage 3,102–3,109 trace-pc
sites, of which ~3,030 are already reached by the seed proofs
themselves — the mutation-driven remainder is the decoder/error-path
surface). **0 crashes, 0 sanitizer reports, 0 assertion aborts, 0
hangs, and 0 mutated inputs accepted** (a non-seed accept would be a
forgery; the driver exits with code 4 and saves the input — it never
fired). This supersedes the earlier 900-case non-coverage-guided
mutation run, which could not close this gate.

**`abort()` reachability audit.**
The vendored library has exactly one `abort()` call site, inside the
`ERR()` macro (`lazer-in2.h`); `ASSERT_ERR` expands to `ERR` because
the generated `lazer.h` defines `ASSERT ASSERT_ENABLED` — verified by
preprocessing the production amalgamation (929 assertion expansions),
so assertions are live in this build and every site below was audited
as a real abort. `blindsig.c`'s `exit()` calls are not in the
amount-only amalgamation (not linked). The package code in
`src/CompactPQ` contains no abort/ASSERT/exit, and the HEXL sources
compiled into the build contain no runtime throw/abort.

| Path | Sites | Proof-byte influence | Verdict |
|---|---|---|---|
| Bounded decoders (`coder_dec_urandom2/3`, `coder_dec_ghint3`, `coder_dec_grandom3`, `_udecode`, `coder_dec_end`, `coder_dec_bytes`) | no `ASSERT_ERR` present | — | All failures set the sticky `failed` flag; `lnp_tbox_decproof` returns 0 → clean rejection. The bounded-mode rewrite removed assertions from the decode path entirely. |
| `lnp_tbox_decproof` framing | `ASSERT_ERR (prooflen % 8 == 0)` ×2 (one is prover-side) | bit offset | Unreachable from verify: a successful `coder_dec_end` forces `bit_off == 0`, so the offset is byte-aligned by construction. |
| Structural invariants (`_lnp_tbox_verify`, `lnp_quad_many_verify`, `lnp-quad*`, `abdlop`, `dcompress`, `poly*`/`int*`) | the large majority of all sites | none | Conditions check ring identity and dimensions of verifier-state objects allocated at `lin_verifier_init` from the pinned parameter set. Proof bytes cannot resize or re-ring them. |
| Encoding-length invariants (`lin-proofs.c` 1074–75, 1197–98, 1578–79, 1889–90; `abdlop.c` hashcomm sites) | `outlen % 8 == 0`, `outlen/8 <= CEIL(...)` | none | Lengths of re-encodings used for hashing are functions of the modulus and parameter set; decoded elements are reduced mod q / redc before re-encoding, so lengths are value-independent. |
| Parameter identities (`lin-proofs.c` 861, 1497, 1847) | `lambda % 2 == 0`, `lext == (loff+1) + (lambda/2+1)` | none | Constants of the four shipped parameter sets. |
| Value-dependent assertions (`lin-proofs.c` 4413, 4456) | l2-bound, binary-coefficient checks | witness values | Both are inside `_lin_prover_prove` — prover path only, unreachable from `xds_cpq_verify`. |
| Direct `ERR` aborts (`memory.c` 45, 57) | malloc/realloc failure | none | Verify-path allocation sizes are fixed at verifier init by the parameter set; the decoder writes into pre-allocated state and never allocates proof-sized memory; proof length is capped at 32,768 before entry. Reachable only via host OOM. |
| Direct `ERR` aborts (`bytes.c` 24, 27) | OS RNG failure | none | No randomness is drawn on the verify path. |
| Sparse decoders (`coder_dec_urandom5/6`; `coder.c` 850–51, 869, 912–13, 931) | dimension/sortedness asserts | — | Not called by `lnp_tbox_decproof` (which uses urandom2/3, ghint3, grandom3), and they refuse bounded mode at entry (`failed = 1`). |

Conclusion: no `abort()`/`exit()` path is reachable from
attacker-controlled proof bytes along the bounded verify path, and the
fuzz campaign above is the empirical leg of the same conclusion (any
reachable assertion would have aborted under it). No vendored-code
change was needed, so this gate adds no new fork drift (F-2). Scope:
the standalone verifier entry point with the four pinned parameter
sets; prover-side paths and host OOM are out of scope.

### Stage 3 (2026-11-24): independent Lattice Estimator confirmation — PREPARED, NOT RUN

**Status: this gate is not closed.** The published Lattice Estimator
(Albrecht et al., github.com/malb/lattice-estimator) has **not** been
run against the regenerated instances. What Stage 3 produced is a
complete, ready-to-run input package plus an internal consistency
check; the independent numbers are still owed, and the F2 levels above
remain internal-model claims until the run happens.

**Prepared inputs** (`tools/paramgen/estimator/`): `compact_pq_estimator.py`
feeds all four sets to the published estimator — MSIS flattened to
plain SIS (`SISParameters(n = kmsis·d, m = (m1+m2)·d, q,
length_bound = 2^b, norm = 2)`, the convention of the estimator's own
Dilithium MSIS schemes) and MLWE as `LWEParameters(n = kmlwe·d, q,
Xs = Uniform(-1,1), Xe = DiscreteGaussian(sqrt(2/3)))` under two
sample regimes (m = ∞, the internal model's own assumption, and
m = samples·d, the header's deployed sample count). `README.md` there
documents the derivation. The instances were extracted from the
shipped headers' own comment blocks:

| set    | q             | MSIS(k, m1+m2, 2^b)        | MLWE(k, samples) |
|--------|---------------|----------------------------|------------------|
| shape1 | 4398046511437 | MSIS(24, 97, 2^32.722036)  | MLWE(41, 37)     |
| shape2 | 4398046511381 | MSIS(24, 110, 2^32.871804) | MLWE(41, 37)     |
| shape3 | 8796093022501 | MSIS(26, 126, 2^34.390008) | MLWE(42, 39)     |
| mixed  | 8796093022501 | MSIS(26, 139, 2^34.511274) | MLWE(42, 39)     |

**Internal consistency check (NOT independent).** Feeding exactly the
extracted instances back into the internal model
(`tools/paramgen/estimator_delta.py` + `lnp_tbox.py`) reproduced every
header root-Hermite factor to all printed digits — MSIS δ:
1.002880251 / 1.002906715 / 1.002868338 / 1.002888632 (headers:
1.0028803 / 1.0029067 / 1.0028683 / 1.0028886); MLWE δ: 1.002891687 /
1.002891687 / 1.00288833 / 1.00288833 (headers: 1.0028917 / 1.0028917 /
1.0028883 / 1.0028883). This validates that the prepared estimator
inputs describe the same instances the internal claims are about. It
says nothing about whether the published estimator agrees — that is
the run that is still owed.

**Why the run did not happen in this environment** (Muse VM,
2026-11-24): (1) no SageMath — the VM has no `sage` binary and Ubuntu
24.04 ships no `sagemath` package (verified via `apt-cache policy`);
the remaining route, a ~2 GB conda-forge environment, cannot unblock
the run by itself because of (2): executing freshly cloned
third-party code was flagged by this environment's execution-risk
policy, so the estimator (cloned at commit
`1d5c3f5c2365ea41c536805626d3f937c4412e55`, 2026-11-20) was used
read-only, as API reference for the input file. Executing it is the
maintainer's explicit decision. With that go-ahead plus a SageMath
install, the prepared script closes this gate in one session.

### Multi-output design spike (2026-11-24): a 32-output target for hidden payments

**Status: design only. No code, caps, `BUILD_COMPACT_PQ` defaults or
activation changed.** Maintainer decision (2026-11-24): the
hidden-payment shape should target **32 outputs** (inputs stay ≤ 2, so
at most 34 active notes), and the consensus caps may be raised to fit.
This section records what that target costs. The shipped code remains
the fixed four-note relation throughout.

**Paramgen scaling (internal model — not independent confirmation).**
The `tools/paramgen/lnp_tbox.py` SETS pattern was extrapolated to
larger note counts (m1 = 13n+6; nbin = n+6; nprime = 3n+2;
n = [12]×notes; B = [49]×notes; alpha and Bprime continued by the laws
that reproduce all four shipped values — alpha =
ceil(sqrt(2401·notes + 64·nbin)) from the witness layout, Bprime
affine in notes) and run at the F2 settings (KAPPA = 192, target
delta_0f(620) ≈ 1.002916). Before any new number was trusted, the same
pipeline regenerated all four shipped sets and reproduced their
headers exactly (q, m1, m2, kmsis, kmlwe, both root-Hermite factors,
codegen proof size). log2q = 43 sufficed at every count tested — no
modulus growth. Results (generator's internal delta model; the
published-estimator confirmation is still owed and now extends to
these sets):

| notes | m1  | m2 | kmsis | δ MSIS    | kmlwe | δ MLWE    | codegen proof |
|-------|-----|----|-------|-----------|-------|-----------|---------------|
| 6     | 84  | 81 | 26    | 1.0028982 | 42    | 1.0028883 | 36,988 B      |
| 10    | 136 | 83 | 28    | 1.0029134 | 42    | 1.0028883 | 48,192 B      |
| 18    | 240 | 84 | 29    | 1.0029050 | 42    | 1.0028883 | 67,538 B      |
| 34    | 448 | 85 | 30    | 1.0029146 | 42    | 1.0028883 | 107,028 B     |

kmlwe depends only on log2q, so it stays 42; kmsis creeps (26 → 30)
and at 34 notes the MSIS factor sits within 1.4e-6 of the target —
the pattern holds, but the margin is thin, and witness-bound growth
(carry correction below) may cost another kmsis step. The codegen
proof sizes run ~3–6% above the measured-size linear fit
(21,032 + 2,451·notes) — the same bias as at notes ≤ 4 — so generator
and fit agree on scaling: ≈2,450–2,500 B per added note. Experiment
script: `tools/paramgen/spike_large_shapes.py`.

**Tiering: a set per count vs tier sets.** A parameter set per
active-note count 5..34 is 30 new sets. Generation is cheap; trust is
not — the published-estimator run, F-5 negative tests, decoder
fuzzing and external review all scale per set, and 30 sets is not a
reviewable surface. Recommended instead: keep the four native sets
(1–4 notes) and add tier sets at **6 / 10 / 18 / 34** notes, padding
inactive slots with dummy (zero) notes up to the nearest tier — the
statement machinery already treats inactive slots as zero commitments
and witnesses. Four new sets, eight total. Padding waste is proof
bytes and verify time only (dummy notes are not envelope outputs):
a 5-note payment pads to tier 6 (+2,451 B ≈ +7%, fit-based); the
worst steps sit just above a tier boundary — 11 notes → tier 18
(+17,157 B ≈ +36%), 19 notes → tier 34 (+36,765 B ≈ +54%). If the
natives were dropped, even the common 4-note payment would pad to
tier 6 (36,988 B vs the 30,835 B measured native proof, ≈ +20%) —
the natives stay. A tier at 26 is additive later if mid-size batches
become common; nothing in the first four tiers precludes it.

**Carry re-derivation — the part that does not scale mechanically.**
The balance row is proven bit-by-bit with a running carry: per bit,
carry' = (carry + fresh)/2 must stay in the carry alphabet, where
fresh = public-bit terms (in [−2, 1]) plus the signed note bits. With
≤ 2 inputs and ≤ 32 outputs, fresh ranges over [−34, 3] (today
[−4, 3]). Closure of the recursion forces an alphabet [lo, hi] with
lo ≤ −34 and hi ≥ 3; honest carries starting from carry_0 = 0 in fact
stay within [−33, 3]. The current encoding family — carry =
sum_{k<K} 2^k·b_k − 2^K·v over K+1 binary polynomials, plus their
X-shifted copies implementing the (X−2)c term — represents exactly
[−2^K, 2^K − 1]: K = 2 gives today's [−4, 3] with 3+3 polynomials.
Covering −34 needs **K = 6**: alphabet [−64, 63], weights
{1, 2, 4, 8, 16, 32, −64}, **7 carry polynomials + 7 shifted copies**
(from 3+3), hence nbin = notes + 14 (48 at 34 notes) and witness
columns 13·notes + 14. The encoding, the (X−2)c identity and the
terminal-row pinning of the final carry go through verbatim at K = 6;
a tighter 6-polynomial alphabet for [−33, 3] does not exist in this
family, and inventing one is a new construction, not a spike item.
Re-running the 34-note generator with the corrected nbin = 48
(alpha 291 → 292) changed none of the headline outputs at printed
precision — the differences are absorbed by the generator's stdev
rounding — but the C-side relation dimensions do change. What must
be **re-proven, not re-parameterized**: the no-wrap headroom
argument. The README's "integer coefficients of the balance row have
absolute value at most 14" is a 4-note constant. At 34 notes the
balance row's carry coefficients reach |−2·(−64)| = 128 (from 8),
the per-bit integer sums reach |n| ≤ 68 (from 8), and the products
the LNP layer forms from this row grow accordingly; the lemma that a
nonzero integer residue cannot hide behind reduction mod 12,289 must
be re-derived with the new constants and its margin against q
recomputed before any large shape is trusted.

**Caps for 2-in/32-out (estimates, arithmetic shown).** Proof:
codegen 107,028 B at 34 notes → `XDS_CPQ_MAX_PROOF` 32,768 →
**131,072** (128 KiB; ~22% headroom over the codegen estimate, which
itself runs ~3–6% above measured sizes at notes ≤ 4). Wire:
107,028 + 2 inputs × 5,329 + 32 outputs × 1,529 + 22 = 166,636 B,
plus the extra field at its 4,096 B cap → 170,732 B worst case →
compact maxWire 65,536 → **196,608** (192 KiB; ~15% headroom over
the worst-case estimate). Both stay under the generic
`MAX_PQ_TX_SIZE` = 262,144 (256 KiB); Core's mirrored
`PQ_COMPACT_MAX_PROOF_SIZE` must move with the module cap. Verify
time is unmeasured at these sizes: the verifier's statement work
scales with rows (3n+2, ×7.4) and columns (13n+6, ×7.7) from the
4-note baseline of 50–117 ms, so a 34-note verify plausibly lands at
~0.25–0.9 s. A per-block compact budget (already owed under F-4)
becomes mandatory at these sizes, and the flat fee chosen for
Stage 2 does not price it; both remain activation-gate items,
unchanged by this spike. Route B (multiple proofs per transaction)
stays dominated even at the raised caps: every sub-proof repays the
~21 KB fixed base, so splitting a payment costs strictly more bytes
and verify time than one tiered proof, besides needing a wire-format
change.

**Still owed for multi-output specifically:** production parameter
sets for the four tiers (the spike ran the pattern; the real sets
take the carry-corrected witness layout as input), the carry
no-wrap re-proof, published-estimator runs for the new sets (they
join the Stage 3 queue), F-5 negative tests and decoder fuzzing per
new shape, and the external-review scope grows by the four sets.

### Multi-output implementation slice 1 (2026-11-24): the 6-note tier proves and verifies

**Status: package + standalone harness only.** Core integration
(`src/CryptoNoteCore`, `src/Wallet`), `BUILD_COMPACT_PQ` defaults and
activation are untouched, and Core's mirrored
`PQ_COMPACT_MAX_PROOF_SIZE` still reads 32,768 — the package cap
below takes effect in Core only when Stage 2 mirrors it.

What landed:

- **Tier-6 parameter set** (`src/CompactPQ/tier6_param.h`; generator
  `tools/paramgen/gen_tier6.py`; tail `tools/paramgen/tails/tier6.tail`).
  Assembled exactly like the shipped headers — the assembly route was
  first validated by regenerating shape1 and shape3 byte-for-byte
  from `lnp_tbox.generate()` plus their extracted tails. The set:
  q = 8,796,093,022,501 (log2q = 43, the same prime as shape3/mixed),
  m1 = 92, m2 = 81, kmsis = 26, kmlwe = 42, nbin = 20, alpha = 126;
  internal-model δ MSIS 1.0029077 / δ MLWE 1.0028883 at KAPPA = 192
  (published-estimator confirmation still owed; the set joins the
  Stage 3 queue). Codegen proof estimate 38,330 B; measured 36,848 B
  below — the usual ~4% codegen bias.
- **The m1 correction (the one genuine blocker hit).** The spike
  table's m1 = 84 continued the shipped sets' "13n+6" as a bare law.
  The invariant the shipped sets actually satisfy is
  m1 = nbin + 12·notes: the lin prover's s1 is the whole caller
  witness and the tail's Ps/Es index into it (with m1 = 84 the prover
  aborts inside `lin_prover_set_witness`, Es indices past the s1
  length). At the tier's carry-corrected nbin = 20 that gives
  m1 = 92. The correction was in the parameter pattern, not in the
  carry generalization; kmsis did not need the extra step the spike
  feared, and δ MSIS moved 1.0028982 → 1.0029077, still under the
  1.002916 target.
- **Generalized `mixed_proof.c/.h`.** API arrays are sized to the
  full target layout (2 inputs / 32 outputs / 34 notes); active
  counts with no shipped set return `XDS_CPQ_UNSUPPORTED` (checked:
  a 7-note statement returns it from both entry points, cleanly).
  `layout_for()` keeps the native sets for ≤ 4 notes on their exact
  baseline path (K = 2 carry, baseline domains, 4-slot F-8 witness
  digest) and selects the tier set for 5–6 active notes, padding the
  relation to the tier capacity with dummy notes (zero commitment /
  amount / mask — the values the API already mandates for inactive
  slots). Tier relations use the spike's K = 6 carry: alphabet
  [−64, 63], weights {1, 2, 4, 8, 16, 32, −64}, 7 carry polys + 7
  shifted, nbin = notes + 14, witness columns 13·notes + 14. Tier
  proofs live under a disjoint domain tag,
  `XDS-COMPACT-PQ-MIXED-B49-3x13-TIER-v1`, binding the full API
  commitment array and the tier parameter-set digest (the F-7
  mechanism); the native tags are untouched, so no tier proof can be
  reinterpreted as a native one or vice versa. Tiers 10/18/34 slot
  into `layout_for()` by the same mechanism as their headers land.
  `XDS_CPQ_MAX_PROOF` is raised 32,768 → **131,072** (package level
  only). The params-digest serialization for the tier set measures
  2,771 B of the 8,192 B buffer (native mixed set: 2,435 B) — the
  growth the feasibility pass flagged is a non-issue at this tier.
- **Harness** (`tests/CompactPQ/standalone/`): case 5 is the 6-note
  tier (2-in/4-out), case 6 is 5 active notes padded into the tier;
  `build.sh` asserts the Stage-1 native sizes and runs the tier
  negatives as part of the suite.

Measured (gcc 13.3, standalone harness, this VM):

- case 5 (2-in/4-out): prove OK, **36,848 B**, verify ACCEPT.
  Whole-process verify ≈ 260–325 ms vs ≈ 190–200 ms for the 4-note
  case under identical conditions (both include lazer init; the
  in-process baseline is the 50–117 ms of the earlier reviews).
- case 6 (2-in/3-out, padded to tier 6): prove OK, **36,833 B**,
  verify ACCEPT — padding costs essentially the full tier proof, as
  the spike's tiering analysis predicted.
- Tier negatives, all REJECT: tamper, fee, trunc, swap, dup,
  wrong-amount; cross-tier replay case5↔case1 and case5↔case6 in
  both directions.
- Regression: the four native cases still prove at exactly
  30,835 / 23,483 / 25,647 / 28,617 B and verify ACCEPT — native
  layout, domains and hedged coins are byte-identical.

Still owed for multi-output: tier 10/18/34 headers (same generator
pattern, m1 = nbin + 12·notes at their carry-corrected nbin); the
**headroom-lemma re-proof for the widened carry** — the K = 6
encoding and terminal pinning are implemented and exercised, but the
no-wrap argument at the new constants (balance-row carry
coefficients to |−2·(−64)| = 128, per-bit integer sums to |n| ≤ 68
at 34 notes, margin against q = 12,289 recomputed) is a proof
obligation this slice explicitly does **not** discharge; published
estimator runs for the tier set; a decoder-fuzzing campaign over the
tier statement (the fuzz target compiles against the generalized
code, but its seeds still cover the native statements); Core cap
mirroring (`PQ_COMPACT_MAX_PROOF_SIZE` → 131,072, compact maxWire
→ 196,608) and the wallet/decoder widening — all Stage 2.

### Multi-output implementation slice 2 (2026-11-24): tiers 10/18/34 and the carry headroom re-proof

**Status: package + standalone harness only** (same scope as slice 1;
Core integration, `BUILD_COMPACT_PQ` defaults and activation
untouched). All four tier sets now ship, and the headroom lemma the
slice-1 section explicitly left open is discharged below.

- **Tier parameter sets** (`src/CompactPQ/tier{10,18,34}_param.h`;
  generator `tools/paramgen/gen_tiers.py`, which generalizes
  `gen_tier6.py` to all four tiers and reproduces the tier-6 header
  and tail **byte-for-byte**; tails in `tools/paramgen/tails/`).
  Same pattern as slice 1 (m1 = nbin + 12·notes at the carry-corrected
  nbin = notes + 14, KAPPA = 192, target δ₀f(620) ≈ 1.002916); all
  three new sets generate at log2q = 43 with the same prime
  q = 8,796,093,022,501 as shape3/mixed/tier6:

  | set   | m1  | m2 | kmsis | δ MSIS    | kmlwe | δ MLWE    | codegen proof |
  |-------|-----|----|-------|-----------|-------|-----------|---------------|
  | tier10 | 144 | 83 | 28   | 1.0029074 | 42    | 1.0028883 | 49,376 B      |
  | tier18 | 248 | 84 | 29   | 1.0029074 | 42    | 1.0028883 | 68,946 B      |
  | tier34 | 456 | 85 | 30   | 1.0029016 | 42    | 1.0028883 | 108,676 B     |

  (Internal delta model, as everywhere in this branch; the three sets
  join the Stage 3 published-estimator queue.) `layout_for()` now
  selects 7–10 → tier10, 11–18 → tier18, 19–34 → tier34; the native
  and tier-6 paths are unchanged. The F-7 params-digest serialization
  measures 3,315 / 4,403 / 6,579 B for tier10/18/34 against the
  8,192 B buffer (tier6: 2,771 B; mixed: 2,435 B) — the growth flagged
  in the feasibility pass stays a non-issue at every tier.

- **Headroom lemma re-derived for the widened carry (the slice-1
  proof obligation).** The argument is the README's, at the new
  constants. Given the binary representation the protocol enforces
  (amount bits and carry bit-polys binary — the premise of the
  original ≤ 14 bound), the balance row's integer polynomial
  B(X) = Σ σ_j a_j(X) + P(X) + Σ_k w_k (X−2) b_k(X) has coefficients
  B_i = fresh_i + c_{i−1} − 2·c_i (indices mod 64, negacyclic), where
  fresh_i = pub_i + Σ_j σ_j·bit_{j,i} with pub_i ∈ [−2, 1] (public
  in/out/fee bits) and σ_j = +1/−1 over ≤ 2 inputs / ≤ O outputs, so
  fresh_i ∈ [−(O+2), 3]; and c_i ranges over the carry alphabet
  [−2^K, 2^K − 1] — K = 6 for the tiers, so c_i ∈ [−64, 63] and the
  (X−2)c term contributes at most |c_{i−1}| ≤ 64 and |−2·c_i| ≤ 128.
  Worst cases: B_i ≤ 3 + 63 + 128 = 194 and
  B_i ≥ −(O+2) − 64 − 126 = −(O + 192), i.e. per tier
  |B_i| ≤ 196 (tier6, O ≤ 4), 200 (tier10, O ≤ 8), 208 (tier18,
  O ≤ 16), **224 (tier34, O ≤ 32)**. The terminal row's integer
  polynomial is the single constant −carry_64 ∈ [−63, 64]. Method
  check: the same derivation at the native constants (K = 2,
  O ≤ 2) gives max(3 + 3 + 8, 4 + 4 + 6) = 14 — the README's bound
  exactly. Since 224 < (q−1)/2 = 6,144 with a ≈ 27× margin (≈ 55×
  against |B_i| < q), reduction mod 12,289 still cannot hide a
  nonzero integer residue at any tier: mod-q vanishing of the
  balance row forces the integer balance. **The lemma holds at all
  four tiers**; the binding case is tier34, and the margin is wide,
  not thin. Scope: this discharges the balance-row no-wrap
  obligation at the widened constants, by the same argument shape as
  the original; it is not a re-proof of the LNP layer's own
  soundness, which is parameter-set business (generator/estimator
  track).

- **Harness** (`tests/CompactPQ/standalone/`): case 7 is tier10
  (2-in/8-out), case 8 tier18 (2-in/16-out), case 9 tier34
  (2-in/32-out, the full target); `build.sh` runs their negatives
  and neighbour cross-tier replays as part of the suite.

Measured (gcc 13.3, standalone harness, this VM):

- case 7 (tier10): prove OK, **47,381 B**, verify ACCEPT, ≈ 475 ms
  whole-process verify. Case 8 (tier18): **65,933 B**, ACCEPT,
  ≈ 1,094 ms. Case 9 (tier34): **103,694 B**, ACCEPT, ≈ 2,938 ms —
  under the 131,072 package cap with 27,378 B to spare. Measured
  sizes run the usual ~4–5% under the codegen estimates. The
  whole-process times include lazer init and statement construction
  (the 4-note case measures ≈ 190–325 ms on the same basis against a
  50–117 ms in-process baseline); even allowing for that, a tier34
  verify is materially slower than the design spike's 0.25–0.9 s
  in-process estimate — the per-block compact budget owed under F-4
  is not optional at these sizes.
- Negatives per new tier, all REJECT: tamper, fee, trunc, swap, dup,
  wrong-amount. Cross-tier replay against the neighbouring tier in
  both directions (7↔5, 8↔7, 9↔8), all REJECT.
- Regression: natives byte-identical (30,835 / 23,483 / 25,647 /
  28,617 B, ACCEPT) and the tier-6 cases unchanged (36,848 /
  36,833 B, ACCEPT) — adding the tiers moved nothing below them.

**Tier fuzz campaign (2026-11-24).** The fuzz target's statement
selector now spans all nine harness cases (native + tier6 + tier10/
18/34 statements); setup identical to the Stage 1 gates campaign
(ASan + UBSan, assertions enabled, trace-pc guidance). Seed corpus:
18 valid proofs (2 coin seeds × 9 cases). Four workers ran a total
of ≈ 22 worker-minutes: **≥ 713 logged executions** (265 + ≥ 103 +
345 across the three workers that logged stats; a fourth exited
inside its first minute), per-worker edge coverage 3,111–3,140
trace-pc sites (Stage 1's native-only figure was 3,102–3,109 — the
decoder path is shared, the tier statements add few sites), corpora
grew 18 → 31–33 entries. **0 crashes, 0 sanitizer reports, 0
assertion aborts, 0 mutated inputs accepted** (no forgery file was
ever written). Three workers exited via the driver's fixed 20 s
per-exec alarm; every offending input was a tier34 (case 9) mutant,
and each was re-run solo to completion: all REJECT in ≈ 14 s of CPU
under ASan. These are slow-verify events, not hangs — a single ASan
tier34 verify costs ≈ 14 s CPU (≈ 5× the 2.9 s non-ASan
whole-process figure), so the 20 s alarm calibrated on native
proofs sits within ~1.4× of one tier34 verification, and two
workers sharing this VM's CPUs crossed it. Recorded here because
it is also the operational point: mutated tier34 inputs cost
seconds of verifier CPU each, which is precisely what the F-4
per-block compact budget has to price.

Still owed for multi-output: published-estimator runs for the three
new sets (Stage 3 queue); Core cap mirroring
(`PQ_COMPACT_MAX_PROOF_SIZE` → 131,072, compact maxWire → 196,608)
and the wallet/decoder widening — all Stage 2.

### Stage-2 prep (2026-11-24): Core cap mirroring, decoder/wallet widening, verify-once — and a shape1 blocker

**Status: prep only.** Every change below is in the tree and pushed;
`BUILD_COMPACT_PQ` still defaults OFF and nothing about activation
changed. The full Core build cannot run in this environment (the
bundled boost tree ships no headers), so Core/Wallet files are
**edited, awaiting the MSI build**; the one piece of new logic that
could be exercised here (the verify-once cache) was extracted
verbatim, compiled against the real package and tested — see §4.
The standalone harness suite was re-run after these edits and is
green (native sizes byte-identical, all tier cases and negatives as
in the slice-2 section).

**1. Cap mirroring.** `PQ_COMPACT_MAX_PROOF_SIZE` 32,768 → **131,072**
— the constant lives in `include/CryptoNote.h:72`, not in
CryptoNoteConfig.h as the prep brief assumed; serialization
(`CryptoNoteSerialization.cpp:263`) follows the constant, no change
needed there. Compact wire cap 65,536 → **196,608** in both places
that enforce it: the package codec (`src/CompactPQ/transaction.cpp`,
`maxWire`) and the Core semantic check
(`CompactPqValidation.cpp`, `checkCompactPqSemantic`'s
`toBinaryArray(tx).size()` bound). The generic
`MAX_PQ_TX_SIZE` = 262,144 stays above the compact cap, unchanged.
Wire accounting, re-derived from the tree's own constants
(`include/CryptoNote.h`: authPub 1,952, signature 3,309, kemCt
1,088): worst case is 2 inputs × 5,329 B + 32 hidden outputs ×
1,529 B + 22 B framing + the 4,096 B extra field + the tier34 proof
at its codegen bound 108,676 B (measured 103,694 B) = **172,380 B**,
under the 196,608 cap with 24,228 B (12.3%) headroom. (The design
spike's 170,732 B used the spike's 107,028 B codegen estimate; the
slice-2 generator's bound is slightly higher, hence the difference.)

**2. Bounds widening** (hidden-payment path: 1–2 inputs, 1–32
outputs, ≤ 34 notes; every pre-existing rejection for out-of-range
counts, malformed statements and cross-version proofs is kept):
`CompactPqValidation.cpp` `shape()` outputs ≤ 2 → ≤ 32;
`src/CompactPQ/transaction.cpp` `shape()`/`decode()` outputs ≤ 32
(inputs stay ≤ 2); `src/CompactPQ/delivery.cpp`
`makeHiddenOutput`/`scanHiddenOutput` output-index bound 2 → 32;
`src/Wallet/CompactPqTransactionBuilder.cpp` `buildCompactPqTransaction`
outputs ≤ 32 and `scanCompactPqOutput` outputs ≤ 32;
`src/Wallet/CompactPqSender.cpp` recipients ≤ 32 and
recipients + change ≤ 32 (so a non-zero change requires ≤ 31
recipients; the dummy zero change note on an exact single-recipient
spend is untouched, as is the two-input selection limit);
`src/Wallet/CompactPqPaymentProof.cpp` entry `outputIndex` ≤ 31 and
the verify-side tx outputs ≤ 32. Deliberate non-changes:
payment-proof entries per proof stay ≤ 2 under the 1,300 B encoded
cap — the sender emits exactly one entry per recipient proof, so
multi-entry proofs are not part of the widened surface; and
`CompactPqRelay.cpp` needed no change (it bounds inputs only).
Tier selection remains the package's (`layout_for` by total note
count); the Core statement builder and `makeCompactPqProof` pass the
widened statements through unchanged.

**3. Codec format revision (the brief's maxWire assumption was
insufficient).** The standalone codec framed the proof length in
**2 bytes** (`encode`/`decode`/`signingDigest` in
`src/CompactPQ/transaction.cpp`) — a hard 65,535 B ceiling that
tier18 (65,933 B) and tier34 (103,694 B) proofs cannot cross at any
maxWire. The field is widened to 4 bytes and the codec magic bumped
`XDSCPQ{1,0}` → `{1,1}`, so pre-revision wires reject cleanly at the
magic check, consistent with this branch's cross-version discipline.
Scope: this codec is the package's qualification wire format; no
Core code consumes it (Core serializes `Transaction` itself, and
Core's own signing digest already framed the proof size in 4 bytes).

**4. Verify-once (F-4), implemented.**
`CompactPqValidation.cpp` gains `compactProofVerifiedOnce()`, and
`checkCompactPqInputs` now calls it instead of `xds_cpq_verify`
directly. Every real verification site funnels through that one
function — mempool admission and block processing both reach it via
`Blockchain::checkCompactPqInputs` (`Blockchain.cpp:2133`; dispatch
at `Blockchain.cpp:1950`, reserve path at `Blockchain.cpp:2931`), and
the wallet builder's self-check (`CompactPqTransactionBuilder.cpp`)
calls the same entry point. Design: cache key = SHA3-256 over a
domain tag and the complete statement serialization (counts, public
aggregates, fee, the Core `prefix_hash` — which binds version,
inputs, outputs and extra — and all 34 commitment slots) plus the
proof length and bytes; the parameter set is a function of the
counts inside the key and the proof's own domain binds the
parameter-set digest. Only successes are cached, so a hit skips
exactly a verification that previously returned `XDS_CPQ_OK` for the
byte-identical (statement, proof) pair; signatures, nullifiers and
the reserve delta are recomputed on every call. Bounded LRU
(1,024 entries), mutex-guarded (the wallet path does not hold
`m_blockchain_lock`). No consensus-visible behaviour change.
Validation here: the function was extracted verbatim from the edited
file, compiled against the real package, and exercised — first call
verifies and returns true, second call hits, tampered proof /
changed fee / changed commitment all return false, original hits
again.

**5. Fixtures — regeneration BLOCKED by a shape1 regression (found
by this prep; RESOLVED the same day — see "Shape1 production-mask
fix" below).** `tests/CompactPQ/mixed_test.cpp` was rebuilt
against the hardened package to regenerate `mixed_vectors.h`; it
fails its **first** case at verify. Evidence, all reproduced in this
environment: the mixed_test (0-in/1-out) statement proves and
verifies under the September package (18,368 B, OK) but the hardened
package proves it (23,695 B) and its own verifier returns
`XDS_CPQ_INVALID_PROOF`. Mapped over shapes with
production-distribution masks (uniform [-2,2] — the distribution
`delivery.cpp`'s sampler produces, accepted at norm² ≤ 2,401): the
1-note native set (shape1: 0-in/1-out and 1-in/0-out) fails **6/6
and 24/24** sampled trials; every 2–4-note native shape passes 6/6.
Shape1 passes with the standalone harness's ternary masks
({-1,0,1}, norm² ≈ 513) and with sparse ±2 masks (norm² ≤ 256);
dense production masks measure norm² ≈ 1,430–1,620. Reading: the
Stage-1-regenerated shape1 parameter set does not admit the
production mask distribution within its witness/response bounds,
and the harness's ternary masks masked the regression through
Stages 1–2 and both multi-output slices. This is a **liveness**
failure of honest proofs, not a soundness break — the verifier
still rejects every tampered proof and negative in the suite.
Consequences: `mixed_vectors.h` is **not** regenerated; its
September constants stay frozen and are relabelled in place as the
v1-era KAT and negative cross-version reference. The fix belongs to
the paramgen track (regenerate shape1 with bounds that accommodate
the production distribution, and add production-mask cases to the
standalone harness so the blind spot cannot recur); it gates
Core-level testing of 1-note shapes at MSI, but not the widening
above (2–34-note shapes are unaffected). **Resolution (2026-11-24,
later the same day): the root cause turned out to be a stale `pinv`
in the hand-carried shape1 tail, not the generated bounds — see the
fix section below. `mixed_vectors.h` is regenerated there and this
blocker is closed; the MSI items in §6 that depended on it are
unblocked.**

**6. What remains for the MSI step (exact list).**
(a) Full Core build with `BUILD_COMPACT_PQ=ON` (default unchanged) —
compiles every file edited here; none could be compiled in this VM.
(b) The Core test files under `tests/CompactPQ` (`core_test`,
`transaction_test`, `chain_test`, `payment_proof_test`,
`shape_contract_test`); `mixed_test` was blocked per §5 — unblocked
by the fix section below (it passes standalone in this environment:
24 cases, 220 checks).
(c) A node-level multi-output end-to-end: build a 2-in/32-out
`TX_COMPACT_PQ` through the wallet path, relay it, admit it to the
mempool, include it in a block; measure the Core-serialized size of
a synthetic worst-case tx against the 196,608 cap (accounting in §1
predicts ≈ 172 KB).
(d) 1-note Core shapes — were blocked on the §5 fix; unblocked
below.
(e) A timing sanity check that reprocessing a repeated tier34 tx
drops from ≈ 2.9 s of verify to cache-hit cost, and confirmation
that no Core test depends on verification running per call (none
can — the cache changes no outcome).

**Brief-vs-tree divergences recorded:** the mirrored cap lives in
`include/CryptoNote.h`, not CryptoNoteConfig.h; raising maxWire
alone could not carry tier proofs (the 2-byte length field, §3);
the deterministic Core fixtures are not regenerable until the
shape1 regression (§5) is fixed; and the widening touched three
files the brief did not list (builder, scanner, payment proof),
with the relay checked and deliberately unchanged.

## Shape1 production-mask fix (2026-11-24)

Resolves the Stage-2 prep §5 blocker. The Stage-1-regenerated shape1
set rejected honest proofs under production masks; the generated
bounds were never the problem.

**Root cause — a stale `pinv` in the hand-carried tail.** The tbox
lift computes the approx-inf witness as `s4 = u + Ds·s1`, where `Ds`
and `u` are the statement matrix and vector converted by
`lin_toisoring` and scaled by `pinv`, which must be
`redc(12289^-1 mod q)` for the parameter set's **own** prime `q`.
The generator model sets `alpha4 = Bprime` as the bound on the
lifted residual `k = (A·w + t)/12289` (so `stdev4 = 5·√337·Bprime`,
`Bz4 = √(2·KAPPA)·stdev4`), i.e. it assumes the lift is
coefficient-faithful. Stage 1 regenerated the tbox **bodies** —
shape1's prime moved 4,398,046,511,269 → 4,398,046,511,437 and
shape2's 4,398,046,511,437 → 4,398,046,511,381 — but the
hand-written `lin_params` tails in `tools/paramgen/tails/` were
carried over from the September package with `pinv` computed for
the September primes. With a stale `pinv`, every `s4` coefficient
is multiplied by `C = redc(pinv_stale · 12289 mod q)`:

| set | q | C | status |
|---|---|---|---|
| shape1 | 4,398,046,511,437 | **−282,575** | broken (this fix) |
| shape2 | 4,398,046,511,381 | **−17,807** | same defect, margin-absorbed (below) |
| shape3 | 8,796,093,022,501 | 1 | correct |
| mixed | 8,796,093,022,501 | 1 | correct |
| tier6/10/18/34 | 8,796,093,022,501 | 1 | correct (tails derive `pinv` programmatically) |

Measured on the prover side, the `s4` coefficients of a failing
shape1 proof are exact multiples of 282,575 times the same residual
quotients (max |k| = 39–40) that the September-prime build produces
unscaled — the quotient vector is bit-identical, only the scale
differs. The arithmetic of the failure: `‖s4‖∞ ≈ 282,575 · 40 ≈
1.1·10^7` against a modeled bound `Bprime = 29,790`; the response
`z4 = y4 + beta4·Rprime·s4` then measures `‖z4‖∞ = 114,786,050`
against the verifier bound `Bz4 = 63,698,208` in
`__lnp_tbox_check_z34`, and honest proofs are rejected. Ternary
masks (max |k| ≈ 21) measure `‖z4‖∞ = 48,363,348 < Bz4` — the
harness's ternary cases passed and hid the defect through Stages
1–2 and both multi-output slices. Shape2's `‖z4‖∞ ≈ 1.3·10^7`
against the same `Bz4` left ≈ 4.9× margin, so it passed
everywhere, including under production masks. This is a liveness
failure, not a soundness break: prover and verifier derive the
same (mis-scaled) lift from the same parameters, the proven
relation is unchanged up to the nonzero factor `C`, and every
negative in the suite rejected throughout. But the shipped set
does not realize the modeled approx-inf bound, so it was not
usable as generated. Exposure of the remaining sets, from the
bounds rather than samples: for shape3/mixed/tiers `C = 1` is an
algebraic identity (their `pinv` is the true inverse for their
prime — audited in the table above), and their modeled margins
are `Bprime / max|k| ≳ 70,555 / 40 ≈ 1,700×`; the residual
quotients themselves are capped by the mask sampler's joint
`norm² ≤ 2,401` rejection, which bounds every commitment-row
inner product that feeds `k`.

**Fix.** `tools/paramgen/gen_natives.py` (the `gen_tier6.py`
pattern) regenerates the native headers: `generate()` at
KAPPA = 192, target `delta_0f(620)` reproduced the in-tree shape1
body **byte-for-byte**, and the tail is now built programmatically
with `pinv = redc(12289^-1 mod q)` for the generated prime. The
shipped header diff is exactly two lines: shape1 `pinv`
`{601962261531, +}` → `{113807371685, −}`. No body, prime, bound,
or proof-format change. New shape1 proof sizes: harness case 2
(ternary) 23,483 → **23,344**; `mixed_test` 0-in/1-out **23,347**
(the September package produced 18,368 for that statement at
KAPPA = 128). The build.sh size pin for case 2 is updated;
shape2/3/mixed pins (25,647 / 28,617 / 30,835) and all tier sizes
are unmoved.

**Shape2 was not re-shipped in the shape1 slice; its correction
landed in a follow-up slice the same day.** In the shape1 slice the
correction was produced and measured with the same script (body
byte-identical; case 3 size 25,647 → 25,659 — the +12 B is the
response-length change from the corrected lift), but that slice's
acceptance criteria froze the other native sets byte-for-byte, and
its stale `pinv` was recorded as a **known defect**: honest shape2
proofs verified with ≈ 4.9× margin on the binding check under
production masks (harness case 12 below), so nothing was blocked,
but the set did not realize its modeled bound. The follow-up slice
ran `python3 gen_natives.py shape2` and shipped it: shape2 `pinv`
`{113807371685, −}` → `{867154910658, −}` — the header diff is that
single line (plus a trailing blank line), body byte-for-byte
identical, same root cause and same fix as shape1 above. The
build.sh case-3 size pin moved 25,647 → **25,659**; shape1/3/mixed
pins (23,344 / 28,617 / 30,835) and all tier sizes are unmoved.
`mixed_vectors.h` was regenerated: only the five 2-note entries
(cases 2, 4, 6, 9, 10) moved; the September v1 block is retained
unchanged as the negative cross-version reference, and
`mixed_test` passes standalone (24 cases, 220 checks). The full
standalone suite passes with the corrected set, including
production-mask case 12.

**Harness hardening (the blind spot itself).** The standalone
harness gains production-distribution cases 10–15 —
`gen_mask_prod` replicates `delivery.cpp`'s sampler structure
(3-bit groups, `v<5 → v−2`, joint `norm² ≤ 2,401` resampling) with
a deterministic stream — twinned with the existing statements:
10 = shape1 0-in/1-out (new; the `mixed_test` first case),
11 = shape1 1-in/0-out, 12 = shape2 0-in/2-out, 13 = shape3
2-in/1-out, 14 = mixed 2-in/2-out, 15 = tier6 2-in/4-out. A
`CPQ_RUN` seed offset lets the suite repeat a case with fresh
masks. `build.sh` now runs 24 fresh-mask runs of each 1-note shape
and 6 of each other production case, plus the full negative set
(tamper/fee/trunc/swap/dup/wamt) on cases 10/11. Full suite
result after the fix: all cases ACCEPT (sizes pinned as above),
all negatives and cross-shape/cross-tier replays REJECT, and the
production section reports 24/24 ACCEPT on both 1-note shapes and
6/6 on cases 12–15.

**Fixtures.** `mixed_vectors.h` is regenerated against the fixed
package (24 vectors; `mixed_test` passes standalone in this
environment: 24 cases, 220 checks, including the boundary
determinism and concurrency blocks and the 4-note KAT assertions).
The frozen September vectors are retained in the same header as
`compactProofVectorsSeptemberV1`, labelled as the v1-era KAT and
negative cross-version reference. The Stage-2 prep §5 blocker is
closed; §6 items (b) and (d) are unblocked. The MSI Core build
remains the real gate for the Core test files.

## Tests run (standalone harness, `tests/CompactPQ/standalone/`)

Raised-parameter build (gcc 13.3, GMP 6.3.0, MPFR 4.2.1, TARGET_AMD64):

- case 1: prove OK (30,861 B), verify ACCEPT
- case 2: prove OK (23,516 B), verify ACCEPT
- case 3: prove OK (25,661 B), verify ACCEPT
- largest-case proof size deterministic: 30,861 B across 6 runs
- tampered proof byte, changed fee, truncated proof: all REJECT
- cross-version: raised-parameter proofs REJECT under the
  shipped-parameter verifier and vice versa

Earlier build (shipped parameters, F1 + F3 fixes only):

- shape 2-in/2-out (5000+3000 -> 7000+900, fee 100): prove OK (25,907 B),
  verify ACCEPT
- shape 1-in/0-out public withdrawal (2000 -> public 1900, fee 100):
  prove OK (18,392 B), verify ACCEPT
- shape 0-in/2-out public funding (public 10000 -> 6000+3900, fee 100):
  prove OK (20,621 B), verify ACCEPT
- tampered proof byte, changed fee, truncated proof: all REJECT
- cross-version: pre-fix prover proofs REJECT under the fixed verifier
  and vice versa (the transcript change is live, not cosmetic)

The September deterministic fixtures (18,513 B KAT etc.) are stale by
design — transcript and matrix both changed — and must be regenerated
before the Core test suite means anything again.

## Still open before any activation (2026-09-30 second opinion, §6)

- Executed forgery PoC — DONE 2026-11-26 for the F1(b) residual: a
  cheating prover forged a 1-in/1-out mint that the stock `496c4c22`
  verifier accepted, and the same forgery is now a permanent negative
  in the harness (see "Schwartz–Zippel domains and N1 forgery
  negative" below). Still owed: a z3 (over-norm mask) variant, a PoC
  for the original F1(a) `h`-before-`mu` ordering, and the
  bad-witness set (non-binary amount, nonzero carry, wrong opening).
- Modular-lift condition for the tier sets — FIXED 2026-11-29 (see "Tier
  regeneration: the modular-lift condition"); enforced in both generators
  and in build.sh, executed forgery kept as a permanent negative.
- Independent published-estimator run — DONE 2026-11-27 (see "Rebase onto
  master, compact-ON build, published estimator, DoS and fees"). Previously:
  Lattice Estimator against the
  regenerated parameter instances. Regeneration itself is done (F2
  above) using the generator's internal delta model, validated against
  the shipped boundary; the independent confirmation is still owed.
  Stage 3 (above) prepared the complete estimator inputs and verified
  the instance extraction against the internal model, but the
  published estimator itself has not run — no SageMath in the build
  environment and third-party code execution awaiting the maintainer's
  go-ahead — so this item stays open.
- External cryptographer review of the hardened fork (it now differs
  from upstream LaZer in the transcript). Upstream disclosure of F1
  was SENT 2026-11-24 (Steuer, cc Lyubashevsky, Seiler); the reply is
  awaited. The F1(b) residual below postdates the letter and must be
  included in a follow-up once the team responds.
- Byte-weighted fees — DONE 2026-11-27 as verification-weighted fees with a
  per-block budget (see the 2026-11-27 section); calibration on the generic
  backend still owed. Wallet exact-amount rule still open. (Calibrated on
  the generic backend and the exact-amount leak fixed, 2026-12-04.) (Verify-once wiring
  landed in the Stage-2 prep section above, awaiting the MSI build.
  Decoder fuzzing and the `abort()` reachability audit are closed —
  see the Stage 1 gates section above.)
- Shape1 (1-note) production-mask failure — FIXED 2026-11-24 (stale
  `pinv` in the hand-carried tail; see "Shape1 production-mask fix"
  above). `mixed_test` regenerated and passing standalone; 1-note
  Core testing unblocked, awaiting the MSI build.
- Shape2 stale-`pinv` defect (C = −17,807) — FIXED 2026-11-24 in
  the follow-up slice (same root cause and fix as shape1:
  `tools/paramgen/gen_natives.py shape2`; `pinv` 113807371685 →
  867154910658, header diff tail-only, body byte-identical; case 3
  proof size 25,647 → 25,659; `mixed_vectors.h` regenerated with
  only the five 2-note entries moved; full standalone suite
  green). No native set now carries a stale `pinv`.
- Multi-output hidden payments (32-output target, maintainer decision
  2026-11-24): design spike done; implementation slices 1–2 landed
  — all four tiers (6/10/18/34) prove and verify in the standalone
  harness with the K = 6 carry, the package cap at 131,072, and the
  carry no-wrap lemma re-proven at the widened constants
  (|B_i| ≤ 224 ≪ 6,144); see the three multi-output sections above.
  Still owed: per-set published estimation for the tier sets and
  per-shape fuzzing beyond the campaign recorded in the slice-2
  section. The Core-side cap mirroring
  (`PQ_COMPACT_MAX_PROOF_SIZE` → 131,072, compact maxWire → 196,608)
  and the wallet/decoder widening landed in the Stage-2 prep section
  above, awaiting the MSI Core build.
- Schwartz–Zippel combiner challenge reuse — FIXED 2026-11-26 in this
  fork (per-repetition seeds in `___schwartz_zippel_accumulate2`, one
  domain per block in `___schwartz_zippel_accumulate_l2`; see below).
  Upstream LaZer has the same behaviour; still to be raised in the F1
  disclosure follow-up.

## F1(b) fix, verifier stack fix, Core serializer and activation-height fixes (2026-11-25)

An independent review of this branch at `496c4c22` (MSI session,
2026-11-25) returned a not-adoptable verdict. Four of its findings are
fixed in this slice; the rest of the review's open items (unpinned
LaZer, no executed PoC, fee policy, estimator) stand as recorded in
"Still open" above.

### F1(b): z3/z4 now bound into the transcript before V

The Stage-1 F1 fix bound `h` before `mu`, and the vendored code
already derived the Schwartz–Zippel combiner `V` from the post-`tg`
hash. But that hash chained only the statement, `tB` (via `cseed`)
and `tg` — never `z3`/`z4` themselves. A cheating prover could
therefore fix `V` first and then solve the few combined SZ equations
for short `z3`/`z4` that the verifier accepts for a false statement.
The review confirmed the residual freedom empirically at the equation
level: with shape1 constants, a lattice search finds an admissible
`z4` at 0.06% of the verifier's bound. (The full forged proof was
still not executed; the executed-PoC item in "Still open" now covers
both F1 halves.)

Fix (`external/compact-pq/lazer/src/lin-proofs.c`): a new static
helper `__lnp_tbox_absorb_z34`, called by both `_lnp_tbox_prove` and
`_lnp_tbox_verify` immediately after `hash0` is saved and before
`tg` is absorbed. It absorbs the canonical encoding of `z3`, then
`z4` (coefficients reduced mod q to the positive representative,
encoded poly by poly with the uniform encoder) into the Fiat–Shamir
state, so the post-`tg` hash — and hence `V` — depends on both
responses. `hash0` deliberately keeps the pre-absorption state: it
seeds the `Rprime` expansion, and `__lnp_tbox_check_z34` /
`__lnp_tbox_compute_z34` (which end by setting `hash = cseed`) are
untouched.

Consequences, all verified in the standalone harness (gcc 13.3,
assertions enabled):

- All nine statement cases (4 native sets, tiers 6/10/18/34, padded
  tier6) prove and verify ACCEPT. Sizes: mixed 30,835; shape1
  23,345 (+1 vs the pinv-fix pin — the transcript change re-rolls
  entropy-coded lengths; pin updated in `build.sh`); shape2 25,659;
  shape3 28,617; tier6 36,848; tier6 padded 36,833; tier10 47,382;
  tier18 65,925; tier34 103,675 (27,397 B under the 131,072 cap).
- Every negative mode (tamper, fee, trunc, swap, dup, wamt) rejects
  on natives, tiers and the production-mask cases; cross-tier replay
  rejects in both directions at every tier boundary.
- Production-distribution mask cases 10–15: all ACCEPT (24 fresh-mask
  runs for each 1-note shape, 6 for the rest); negatives reject.
- Cross-version: all 18 pre-fix fuzz seeds REJECT under the fixed
  verifier (the spot-checked seed ACCEPTed under the pre-fix build).
- `mixed_test` (24 cases, 220 checks): passes standalone against
  regenerated KAT vectors (`tests/CompactPQ/mixed_vectors.h`,
  regenerated 2026-11-25; every entry moved, as expected from a
  transcript change). The September v1 block is retained.
- Fuzzing (ASan/UBSan + trace-pc coverage, assertions on): fresh-seed
  campaign after the fix — no crashes, no sanitizer reports, no
  accepted mutants across the campaign runs.

### Verifier stack: SZ accumulator frames moved to the heap

`___schwartz_zippel_accumulate_z4` carried ~1.6 MB of stack at the
34-note tier (the `svR` fast-path array plus the `INTVEC_T`/`INTMAT_T`
buffers for `u_`, `V`, `vR_`, `vR`), and
`___schwartz_zippel_accumulate_z3` carried ~2.9 MB in its `svR`
array alone (λ × nex × d × 16 B at λ = 6, nex = 490, d = 64). The
daemon's network handlers run on 1 MiB coroutine stacks, so a tier10+
proof would overflow the stack during verification — a remote,
unauthenticated crash once multi-output activates. (The standalone
harness never saw this: its main-thread stack is 8 MiB.)

Fix: in `accumulate_z4`, `u_`, `z4_`, `vRu`, `V`, `vR_`, `vR` are now
heap-allocated (`intvec_alloc`/`intmat_alloc`, freed at function
exit) and `svR` is `_alloc`'d inside the fast path and freed before
it returns — mirroring `accumulate_z3`, whose other buffers upstream
already heap-allocates; `accumulate_z3`'s `svR` got the same
treatment. Remaining stack use in these functions is the fixed-size
`Rprimei`/`Ri` rows (≤ 490 × 64 B) and small temporaries. Audited but
left on the stack: `__lnp_tbox_compute_z34` / `__lnp_tbox_check_z34`
coefficient vectors (~260 KB worst case at tier34) and
`___schwartz_zippel_accumulate2`'s challenge vector (small multiples
of the equation count). A stack-watermark test on the MSI build is
still owed before activation.

### Core serializer: compact outputs widened to 32

`serializeCompactArray` in `src/CryptoNoteCore/CryptoNoteSerialization.cpp`
hard-capped BOTH compact inputs and outputs at 2, while the semantic
checks (`checkCompactPqSemantic`, package `shape()`) already allowed
1–2 inputs / 1–32 outputs. Any multi-output compact transaction
threw at first serialization/hash — the 32-output widening was dead
in Core. The template now takes the bound as a parameter: inputs 2,
outputs 32, matching the semantic shape. Edit-only here (no Core
build in this environment); the MSI build remains the gate.

### Activation height: judged at the carrying height everywhere

Two sites judged compact activation at the local tip height
(`getCurrentBlockchainHeight()`, i.e. the next block's height)
instead of the height of the block carrying the transaction:

- `Core::check_tx_semantic` applied the tip check also to
  block-carried transactions (`keeped_by_block`), so the
  activation-boundary block's validity depended on the node's sync
  state. The tip check now applies only to pool admission; a pooled
  transaction is carried by the next block, so the tip height is the
  carrying height there.
- `Blockchain::getPqTransactionFee` is called from block validation
  (fee accounting) and gated compact transactions the same way. It
  now takes an optional `validationHeight` (default `AT_TIP`, so
  pool/RPC callers keep tip semantics); the block-validation caller
  passes `block.height`.

Block-carried compact transactions remain fully gated:
`Blockchain::checkCompactPqInputs` already enforces
`compactPqActive(block.height)` on both the validation path
(block.height passed explicitly) and the reserve path in
`pushTransaction`. Edit-only here, same MSI-build caveat.

### What this slice does NOT change

Activation stays OFF (`BUILD_COMPACT_PQ` default off, activation
height unset). The branch is still not adoptable until: the MSI Core
build compiles these Core edits and the Core test files pass; the
published-estimator run happens; an external cryptographer reviews
the fork; byte/verify-weighted fees and a per-block compact budget
land (activation gates, per the maintainer's flat-fee-for-now
decision). The conflicts with master / PR #56 / PR #57 noted by the
review are untouched by this slice.

## Schwartz–Zippel domains and N1 forgery negative (2026-11-26)

Follow-up to the 2026-11-25 slice, porting the parts of the MSI
review's local fix branch that slice did not carry.

### Executed F1(b) forgery against `496c4c22`

`tests/CompactPQ/standalone/forgery/` holds a cheating prover:
`apply_cheat.py` patches a copy of `lin-proofs.c` and `mixed_proof.c`
with hooks that do nothing unless `CPQ_CHEAT` is set. The tree itself is
never modified. The forger works in two passes:

1. It builds a 1-in/1-out statement with honest commitments to hidden
   amounts of 1,000 in and 100,000,000,000 out (fee 100). Only the
   balance row of `A·w + t` is false.
2. Pass 1 skips z4 rejection sampling and dumps `V` together with the
   huge honest `z4` (‖z4‖∞ ≈ 6.9×10¹²).
3. `solve_z4.py` runs exact LLL on 14 coordinates and finds `z4'` with
   `V·z4' ≡ V·z4 (mod q)`, at about 2–3×10⁻³ of `Bz4`.
4. Pass 2 uses the same coins and swaps in `z4'`.

On `496c4c22`, `V` is byte-identical in both passes and the prover's own
assertions pass. The stock, unmodified `xds_cpq_verify` **accepts** the
25,622-byte proof, which mints about 10⁹ XDS. On `1e356d8c` and later,
`V` changes after the swap and the stock verifier rejects the proof.

`forgery.sh` runs this at the end of `build.sh` and fails the suite if
`V` is unchanged after the swap or if the stock verifier accepts. Run
against `496c4c22` objects it fails with "V unchanged … (N1
regression)", as it should. It needs `python3`. The z3 half is the same
algebra and is not run separately.

### Per-repetition and per-block Schwartz–Zippel domains (transcript change)

- `___schwartz_zippel_accumulate2` now draws each of its λ/2
  repetitions from `__sz_rep_seed(seed, dom, i)` =
  SHAKE128("XDS-LAZER-SZ-REP-v1" ‖ seed ‖ LE32(dom) ‖ LE32(i)).
  Before, every repetition reused one challenge vector, so the
  repetitions added no soundness.
- `___schwartz_zippel_accumulate_l2` passes `dom + i` per exact-l2
  block, which stays inside the λ·Z range its callers reserve. Before,
  every block got the same challenges, so only the sum of the block
  equations was enforced.

The transcript changes again, so `mixed_vectors.h` was regenerated. The
2026-11-25 set is kept as `compactProofVectorsHardenedNov25`. Sizes:
30,835 / 23,345 / 25,659 / **28,616** (case 4 pin, was 28,617) /
36,848 / 36,832 / 47,381 / 65,924 / 103,676. All 48 negatives reject,
production-mask runs accept, and `mixed_test` passes (24 cases, 220
checks).

### Tests added

- `build.sh` verifies cases 1–9 under `ulimit -s 1024`. This is the
  daemon's coroutine stack size, and it is the regression test for the
  heap move in the slice above. Measured on `1e356d8c`: every case
  needs about 127 KiB.
- `PQ_COMPACT_MAX_INPUTS` (2) and `PQ_COMPACT_MAX_OUTPUTS` (32) in
  `include/CryptoNote.h` are used by the serializer and by `shape()`.
- Three `PqSerializationBoundsTests`: a 32-output round trip, a
  3-output round trip, and 33 outputs / 3 inputs / 0 outputs rejected
  on both write and read. All three fail with the old cap of 2.

### Core build

This branch builds under MSVC Release (VS 2022, `BUILD_COMPACT_PQ`
OFF) with 0 errors. That includes the 2026-11-25 Core edits
(`Blockchain.cpp/.h`, `Core.cpp`, serializer), which until now were
edit-only. The Pq gate passes 30/30. `BUILD_COMPACT_PQ=ON` is still not
built: it needs clang-cl and GMP/MPFR.

## Rebase onto master, compact-ON build, published estimator, DoS and fees (2026-11-27)

### Rebase

Rebased onto discretecoin/discrete master `95271fc6`, as local branch
`review/compact-pq-rebased`. The 15 commits replayed in order. Conflicts were
in 13 files on the first commit and in the serializer on two later ones. Almost
all of it was master's swap removal (`8cfad9ad`) colliding with this branch's
swap-aware edits, so `SwapInput`/`SwapOutput`, `TX_SWAP_*` and the swap legs of
the mixed chain test are gone. The serializer now orders compact parsing around
master's grouped-auth key-reference resolution: inputs, resolve, outputs,
extra. It also includes `PqTxType.h` itself, which the swap PR had provided.
Every rebased commit compiles.

Grouped authorization (input tag 0x13) is excluded from this family. `shape()`
rejects any compact input with `keyRef != PQ_NO_KEY_REF`, so every compact input
carries its own key and signature, as before. Tested in `CompactCore.RealWireProofAndContext`.

Master's pool-delivery dedup (`06a8f4ef`) keeps a mined tx in the ledger's
pool set until the synchronizer reports it deleted. The deposit chain test now
sends that deletion after confirmation, as a real synchronizer does. Before
the fix, the later re-add after a detach was ignored.

### `BUILD_COMPACT_PQ=ON` build

The first full Core build with compact support was done on Linux: WSL Ubuntu
24.04, gcc 13.3, Boost 1.83 with `DISCRETE_BOOST_PREFER_MODULE=ON` (the apt
Boost config package mis-links, as `CMakeLists.txt` already notes), GMP/MPFR
6.3/4.2 from the Ubuntu .debs unpacked into a user prefix. `ctest -R
"compact-pq|Pq"` gives **39/39**: the seven compact targets
(`compact-pq-native`, `-shape-contract`, `-bounded-encoder`, `-transaction`,
`-payment-proof`, `-core`, `-chain`) and the 32 Pq tests. Windows still needs
clang-cl for the compact module; MSVC Release with `BUILD_COMPACT_PQ` OFF builds
with 0 errors and passes the Pq gate 32/32.

### Published Lattice Estimator (Stage 3 gate: run)

`tools/paramgen/estimator/` runs malb/lattice-estimator at commit `1d5c3f5c`
under SageMath 10.7 on all eight parameter sets and on the amount commitment.
The README there has the instance mapping and the full table. Results, as the
log2 of the cheapest attack:

- Proof MSIS (knowledge soundness): 181.9–185.1 core-SVP (β 623–634), 206.7–209.8 MATZOV.
- Proof MLWE (zero knowledge): 179.4–179.8 core-SVP (β 614–615), 204.6–205.0 MATZOV.
- Commitment binding: B=49 180.7 / B=45 190.4 / B=43 195.6 core-SVP.
- Commitment hiding: 168.8 core-SVP (153 quantum), 186.3 MATZOV.

The published estimator confirms the generator's internal δ model for every
set, which closes the Stage 3 gate. Two findings:

1. **Mask bound.** At the shipped B = 49 the amount-commitment binding is the
   weakest soundness term, about a bit below the weakest proof MSIS. B = 43
   moves the minimum to the proof MSIS (+1.2 bits on the minimum, +15 on
   binding). The l2 bound is part of the proof statement, so changing it means
   regenerating all eight sets. Recommendation: take B = 43 on the next
   regeneration; it is not worth one on its own.
2. **Hiding is the weakest term overall** (2^169 core-SVP). It bounds amount
   privacy, not inflation, and B does not change it. If hiding at the ML-DSA-65
   tier is a requirement, the commitment needs more mask polynomials or a
   larger modulus. That is a format change.

Not covered: QROM soundness, and attack variants beyond the estimator's
defaults. End-to-end soundness stays ≈128-bit (F-6).

### Node-side DoS and fees

Consensus (pre-activation, so no fork cost):

- `compactPqVerifyWeight(inputs, outputs)` in `CryptoNoteConfig.h`: one unit
  per native proof, then 2/4/10/34 for tiers 6/10/18/34, following measured
  verify time. Fixed by the wire shape.
- Fee floor `compactPqFeeFloor` = `MINIMUM_FEE` × weight + the tx_extra
  surcharge. This replaces the flat floor, under which a 196 KB tier-34 tx paid
  the same as a native one. The wallet prices the largest shape a request can
  take (2 inputs, recipients + change).
- Per-block budget `PQ_COMPACT_BLOCK_VERIFY_BUDGET` = 40 units, checked in
  `pushBlock` before any verification. It admits one tier-34 tx (static_assert).
  The miner template respects it.

Node-local:

- Admission verifies signatures and the proof in
  `Blockchain::precheckCompactPq`, before `add_new_tx` takes the pool and chain
  locks, the same split as TX_FREE_REG. Phase two hits the verify-once cache.
- Byte-identical failures are cached (`COMPACT_PQ_BAD_PROOF_CACHE_SIZE`).
- A proof that fails behind valid signatures can only come from the input
  owner, since the signatures cover the proof. Those outpoints are refused at
  admission for `COMPACT_PQ_FAILED_SPEND_COOLDOWN` = 40 blocks. Blocks are not
  judged by the cool-down. A bad signature never reaches the proof and never
  triggers the cool-down, so a third party cannot lock someone else's coins.
- Per-peer metering: wasted verification weight past
  `COMPACT_PQ_PEER_WORK_BUDGET` = 68 drops the peer.
- A block's attached transactions are verified kept-by-block before the block
  itself (NOTIFY_NEW_BLOCK, lite blocks, `addChain`). That was a pre-existing
  path for unbounded compact work behind a block with no valid PoW. All three
  now sum the attached compact weight first and refuse an over-budget block
  before verifying anything.

Calibration gate: the weights and budgets are pinned against the AVX2 backend
timings. Core builds the generic backend by default, so re-measure before any
activation height is set.

Tests: `CompactCore.VerifyWeightFeeFloorAndFailedProofReplay` covers the table,
the floor, a failed proof costing one verification and its replay none, and a
bad signature not counting as owner evidence.
`CompactChain.BlockVerifyBudgetTemplateAndAdmissionCooldown` uses a test budget
of 1. It covers: the template takes one of two pooled compact txs; a block with
both is invalid; phase one runs at admission; a re-signed bad proof costs one
verification and cools the outpoint; the honest tx for that outpoint is refused
at admission at no cost; the same tx still enters a block kept-by-block.

## Tier regeneration: the modular-lift condition (2026-11-29)

### The defect (independent review F1, 2026-11-27, reproduced)

The relation `A·w + t = 0` holds mod p = 12289. LaZer proves it mod q.
The approximate-infinity (z4) proof shows that `s4 = pinv·(A·w + t) mod q`
is short. That implies the mod-p relation only if `A·w + t ≡ p·s4 (mod q)`
lifts to an integer equality, i.e. if

    p·‖s4‖∞ + max|A·w + t| < q

for every extractable s4. Nothing checked this. The tier generator
extrapolated Bprime (the l2 bound on s4 that sizes stdev4 and Bz4) "affine
in notes" from shape1/shape2, which made it about 6× too large at tier34
(702,407). With q = 8,796,093,022,501 for every tier, the left side came to
1.51 q at tier10/18 and 3.01 q at tier34.

Executed: a cheating prover (z4 rejection and the `A·w+t ≡ 0 (mod p)`
pre-check skipped, binary/carry and mask checks on) shifted one coefficient
of one output commitment by q mod p = 2564 and proved with the original
opening. The **stock verifier accepted** the 2-in/32-out proof, although
the commitment is not `commit(amount, mask)`. The same shift at tier10/18
was rejected, since `Bz4·p < q` there. Their soundness term was still only
about 2^-106 per attempt, not the stated 2^-127.

No inflation path was found. The balance and terminal rows are small
enough to hold over ℤ regardless, and wallets and payment proofs
recompute openings exactly. What failed was the commitment-opening
relation, and with it the stated knowledge error for the tiers. Natives
and tier6 always passed.

### The fix

- **`tools/paramgen/lift_check.py`.** This is the condition, with the
  extracted ‖s4‖∞ taken as the larger of `2·Bz4 + 1` (the review's
  coordinate argument) and `psi·Bprime` (the generator's own l2 statement).
  The bound is `max|A·w+t| ≤ M = (p−1)(64 + 49·√768 + 1)`, using
  representatives below p, a binary amount, and mask l2 ≤ 49.
- **Bprime derived from the relation.** Honest s4 is nonzero only on the 3
  commitment rows per note (the balance and terminal rows hold exactly over
  ℤ), each coefficient at most M/p. So `Bprime = ⌈(M/p)·√(192·notes)⌉`,
  which `gen_tiers.py` now uses.
- **Enforcement.** Both `gen_tiers.py` and `gen_natives.py` refuse to emit
  a set that fails the check. `build.sh` runs the check over every shipped
  header.
- **Regenerated all four tiers.** Tier6 also passed before; it is
  regenerated for consistency with the new law. Only the z4 side moves:
  Bprime, psi, stdev4 (log2 25→23 at tier34), Bz4, M4 and the proof-length
  bound.
  - q, the MSIS and MLWE instances and every other field are byte-identical,
    so the published-estimator results stand unchanged.
  - Tails and pinv are unchanged.
  - The parameter-set digest changes, so pre-regeneration tier proofs no
    longer verify.

| set | Bprime old → new | Bz4 old → new | lift ratio old → new |
|---|---|---|---|
| tier6 | 131,702 → 48,292 | 254,792,834 → 63,698,208 | 0.753 → 0.188 |
| tier10 | 213,231 → 62,345 | 509,585,669 → 127,396,417 | 1.506 → 0.377 |
| tier18 | 376,290 → 83,644 | 509,585,669 → 127,396,417 | 1.506 → 0.377 |
| tier34 | 702,407 → 114,958 | 1,019,171,338 → 254,792,834 | 3.012 → 0.753 |

Natives are unchanged at 0.377. Proof sizes shrink by 64 B and are now
pinned in `build.sh`: case 5 36,780, case 6 36,789, case 7 47,317,
case 8 65,860, case 9 103,631.

### Permanent negative

`tests/CompactPQ/standalone/forgery/lift_forge.c` is run by `forgery.sh`.
It uses the existing `CPQ_CHEAT` prover copy and checks three things:
- the honest tier34 control must ACCEPT;
- ±2564 on an output commitment must be REJECTED at tier34, tier18 and
  tier10.

Run against the pre-regeneration headers (with the build.sh lift check
disabled for the experiment), it fails as intended:

    FAIL: stock verifier ACCEPTED a wrong opening (2-in/32-out, delta 2564)

`lift_check.py` fails on those headers too (tier10: 1.506 q).

Still owed for the lift: a written proof of the extraction bound for
LaZer's approximate-infinity proof, which the external reviewer should
confirm. The check covers both candidate bounds, but the bound itself
has not been proved here.

## Remaining review findings fixed; weights calibrated (2026-12-04)

Fixes for the open items from the 2026-11-27 independent review (F2–F5) and
the older test-gap items. Activation stays unset on every network.

### F3: native shapes whose carry cannot close now use tier6

The native sets encode the balance-row carry with K = 2 (alphabet [−4, 3]).
Enumerating every native public shape (hidden inputs, hidden outputs, and
whether public in, public out and fee are nonzero) against that alphabet,
with parity, finds one failure: 0 hidden inputs, 4 hidden outputs, a public
output and a fee. The per-bit sum reaches −6 there, and honest proving
returned `XDS_CPQ_WITNESS`.

`layout_for` now runs the same closure check (`native_carry_closes`, public
statement data only) and sends a non-closing native statement to the tier6
set, whose K = 6 closes every shape. Prover and verifier pick the same
layout. Consensus pricing already matches: such a transaction has at least
6 wire records, so it carries tier6 weight.

Harness case 16 is the reviewer's failing statement. It now proves on tier6
(36,762 B, pinned), and tamper, fee and cross-shape replay all reject.

### F2: a block that carries compact work proves its PoW first

A peer block's transactions are admitted kept-by-block, and so verified,
before the block itself. For a block that carries compact transactions and
extends our tip, `CryptoNoteProtocolHandler::compactBlockPowFirst` now
checks its proof of work first: one signature check and one memory-hard
hash, against the tip difficulty. It covers both NOTIFY_NEW_BLOCK and lite
blocks. A failing block drops the peer before any compact proof is
verified.

Blocks that do not extend the tip have no known target at that point. They
stay bounded by the per-block weight pre-pass (below). Junk compact txs left
in the pool from such a block are not re-verified at any real cost: the
bad-proof cache answers byte-identical replays.

### F4: a node that cannot validate compact proofs refuses to start

`xds_cpq_environment_ok()` (thread-safe MPFR, backend initialised) is now
part of the API. `compactPqNodeReady()` adds the build check. When the
network has a compact activation height, `Core::init` refuses to start a
node that is not ready, with the reason. Previously such a node would have
rejected every compact block and forked off. With activation unset (every
network today) the check never runs. The verdict cache already holds only
`XDS_CPQ_INVALID_PROOF`, since 2026-11-27.

### F5: no amount leaks from hidden spends; change position is random

- A hidden input spent only to public outputs now always keeps a hidden
  (possibly zero) change note. Before, an exact withdrawal revealed the
  note's amount, and with it the payment that created it.
- The change note is inserted at a uniformly random output position
  (`CompactPqSendResult::changeIndex`), so it is no longer marked by being
  last. Payment-proof records follow the moved indices.

Tests: `CompactPaymentProof.HiddenSpendToPublicKeepsHiddenChange` and
`.ChangePositionIsNotFixed`. The existing proof tests now read
`changeIndex` instead of assuming positions.

### New permanent negatives (`tests/CompactPQ/standalone/forgery/`)

- **z3 variant of N1.** The cheat prover perturbs z3 after computing it. The
  combiner V must change and the stock verifier must reject. Run against the
  pre-fix `496c4c22` objects it fails as intended: "V unchanged after a z3
  change — z3 is not bound into the transcript".
- **Bad witnesses.** `bad_witness.c` uses the `CPQ_CHEAT` prover with its
  witness checks skipped. The cheat copy also fills the whole witness past an
  over-norm mask, so the norm proof itself is what has to fail. It proves:
  - unbalanced amounts;
  - an over-norm mask (l2² = 3072 > 2401), committed correctly;
  - a commitment opened to amount + 1;

  at 2-in/2-out (native) and 2-in/4-out (tier6). Every proof produced is
  rejected, and the honest controls accept. Results: the unbalanced and
  wrong-opening provers produce nothing (`XDS_CPQ_CAPACITY`); the over-norm
  prover produces a proof and the verifier rejects it.
- Not covered: non-binary amount bits, which the witness API cannot express,
  and an executed forgery of the original F1(a) `h`-ordering. The latter
  would need the pre-hardening September code, which is not in this tree.
  The transcript change that fixed it is covered by the tamper modes and by
  the z3/z4 negatives.

### Weight calibration on the default backend

Verify time per case, best of 3 (WSL, x86_64), on the generic LaZer backend
Core builds by default (liboqs AES, no AVX2) and on AVX2:

| set | generic | AVX2 | generic ÷ native | old weight | new weight |
|---|---|---|---|---|---|
| native (4 notes) | 191 ms | 104 ms | 1 | 1 | 1 |
| tier6 | 291 | 168 | 1.5 | 2 | 2 |
| tier10 | 456 | 306 | 2.4 | 4 | 3 |
| tier18 | 942 | 704 | 4.9 | 10 | 7 |
| tier34 | 2,293 | 1,896 | 12.0 | 34 | 18 |

New weights take the larger of the two backends' ratios (AVX2: 1.6 / 2.9 /
6.8 / 18.2), rounded up. The earlier "~80 ms per unit" was wrong for native
proofs: a native proof is the most expensive per unit. The worst block under
the old budget of 40 was 40 native proofs, about 7.6 s generic, not the
3.2 s stated.

- `PQ_COMPACT_BLOCK_VERIFY_BUDGET` 40 → **24** (about 4.6 s generic in the
  worst case; still admits one tier34 transaction, per the static_assert).
- `COMPACT_PQ_PEER_WORK_BUDGET` 68 → **48**.
- The fee floor follows the weights: a tier34 transaction now pays 18×
  `MINIMUM_FEE`, down from 34×.

These are consensus constants. Activation is unset, so changing them costs
nothing yet.

### Live two-node run (2026-12-04)

This is a local testnet run of HEAD (`d4deb47a`) built with compact support
on Linux. The only change was a scratch patch, not committed, setting testnet
compact activation to height 20. Two nodes ran as exclusive peers; node A
mined to alice. Both nodes stayed in sync throughout.

| height | tx | what | result |
|---|---|---|---|
| 22 | `f678bd15…` | alice → bob 100.00, public coinbase input → hidden | mined; bob's wallet shows "received 100.00" |
| 33 | `0de199fd…` | bob → alice 30.00, hidden → hidden | mined; two confidential outputs; bob −30.01, alice +30.00 |
| ≤38 | `f2cfff0a…` | bob → alice 69.98 public, an exact spend of his last hidden note | mined; output 0 confidential (the F5 zero change, not last), output 1 public 69.98 |

All three paid the native fee floor of 0.01 and carried amount and
spend-authority proofs.

### Still owed

- A written proof of the approximate-infinity extraction bound behind the
  lift check (both candidate bounds are enforced).
- The external cryptographer review.
- The LaZer disclosure follow-up (F1(b), the SZ reuse and the lift
  condition).
- Commitment hiding is the weakest term (2^169 core-SVP). Raising it means a
  format change.
- The verifier still uses MPFR and a float CRT step, and builds only with
  clang-cl on Windows.

## Testnet activation and compact-capable Linux builds (2026-12-05)

- `PQ_COMPACT_ACTIVATION_HEIGHT_TESTNET = 6000`. The public testnet tip was
  2792 at the time, at about 960 blocks a day. Every testnet `Currency`
  defaults to it unless a height is configured, so tests and private nets keep
  their own. Mainnet stays unscheduled.
- The startup check changed. A node that cannot validate compact proofs
  (no backend, or MPFR not thread-safe) now refuses to start only once its
  chain is at or past activation. Before that it runs and logs a warning that
  it will stop following the chain there. This matches how the earlier
  testnet upgrades treated old nodes, and it keeps today's Windows and macOS
  testnet nodes running until 6000.
- CI (`check.yml`): a new "Compact PQ (Linux)" job builds with
  `BUILD_COMPACT_PQ=ON` against Ubuntu's GMP/MPFR. It runs the `compact-pq-*`
  CTest suite and the standalone harness: the lift check, size pins, tamper,
  cross-shape and production-mask modes, 1 MiB-stack verification, and the
  four forgery negatives.
- Release (`release.yml`): the Ubuntu 24.04 and 26.04 archives are built with
  `BUILD_COMPACT_PQ=ON`. The static Linux, Windows and macOS artifacts are not
  yet: they need a static GMP/MPFR, clang-cl, and Homebrew GMP/MPFR
  respectively.
- `docs/TESTNET.md` documents the height, the build requirement and the
  simplewallet commands.

