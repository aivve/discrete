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

## Tests run (standalone harness, `tests/CompactPQ/standalone/`)

Built with gcc 13.3, GMP 6.3.0, MPFR 4.2.1, `TARGET_AMD64` route.
Statement/witness level via `xds_cpq_commit/prove/verify`:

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
- Parameter regeneration at an ML-DSA-65-comparable level with a
  published estimator run. As shipped, the sets state knowledge soundness
  under MSIS at root Hermite 1.004365–1.0043903, i.e. roughly
  2^101 classical / 2^89 quantum core-SVP — the hidden tier would be the
  chain's weakest link by ~80 bits.
- External cryptographer review of the hardened fork (it now differs
  from upstream LaZer in the transcript; upstream disclosure of F1 is
  also still owed).
- Decoder fuzzing (Core side), `abort()` reachability audit in the
  vendored library, byte-weighted fees, verify-once wiring, wallet
  exact-amount rule.
