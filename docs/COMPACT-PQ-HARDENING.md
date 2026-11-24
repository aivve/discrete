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

- Executed forgery PoC against the pre-fix code (the F1 fix above rests
  on code-level confirmation of the ordering flaw plus the 124-vs-64
  dimension count; nobody has run the cheating prover yet).
- Independent published-estimator run (Lattice Estimator) against the
  regenerated parameter instances. Regeneration itself is done (F2
  above) using the generator's internal delta model, validated against
  the shipped boundary; the independent confirmation is still owed.
- External cryptographer review of the hardened fork (it now differs
  from upstream LaZer in the transcript; upstream disclosure of F1 is
  also still owed).
- Byte-weighted fees, verify-once wiring, wallet exact-amount rule.
  (Decoder fuzzing and the `abort()` reachability audit are closed —
  see the Stage 1 gates section above.)
- Schwartz–Zippel combiner challenge reuse: the vendored
  `___schwartz_zippel_accumulate2` reuses one challenge vector across
  all λ/2 repetitions — the same behaviour as upstream LaZer. Not a
  demonstrated break; recorded as an open question to bundle with the
  F1 upstream disclosure.
