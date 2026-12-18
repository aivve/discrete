# ξ-proof, FAEST-EM-192f core: constant-time, security estimate, independent verifier

Date: 2026-12-18. Base: faest-ref 8ec7ba8 (FAEST spec v3.0, MIT). Local work only: nothing pushed.

## 1. Constant-time check of the prover (valgrind memcheck)

Method (the same one faest-ref uses in tests/api_test.c): ξ and the prover's 32 bytes of fresh
randomness are marked undefined with `VALGRIND_MAKE_MEM_UNDEFINED`; memcheck then reports every
branch or memory index that depends on them. Values that are public by construction are
declassified, exactly like faest-ref declassifies chall_3.

- Build: faest-ref rebuilt with `-Dfields=avx2 -Dmarch-native=disabled` (valgrind cannot run
  AVX-512), our sources at -O2 and -O3 with `-mavx2 -mpclmul -maes -DWITH_VALGRIND`. Harness:
  `ct_prove.c`.
- First run: 1 finding, the prover's self-check `if (bad)` in xi_qs.c, i.e. "does the witness
  satisfy the constraints". For every ξ that passed the public ρ check this is always 0, so it
  reveals nothing; annotated with `faest_declassify` plus a comment. A second declassify marks the
  result of SHAKE256(ξ‖06‖05) only for the comparison with the public ρ_key.
- After that: **0 errors at -O2 and at -O3** (results/ct_xi_O2.txt, ct_xi_O3.txt). That covers
  our Keccak trace, the degree-7 prover arithmetic, the root-key derivation, GGM/VOLE commitment,
  AES (AES-NI), SHAKE and the opening.
- Baseline, unmodified FAEST-EM-192F signing in the same build (`ct_faest_base.c`): the only
  findings are in bavc_open indexing by chall_3, because the library itself is built without the
  valgrind annotation; that index is public and faest-ref declassifies it.

Limits: valgrind checks this compiled binary only; it does not catch variable-latency
instructions (none used: no division, no secret table lookups were flagged); the -march=native
AVX-512 build was not checked; the verifier handles no secrets and was not checked.

## 2. Security estimate for ell = 13,056 and C = 26,112

Constraint count, measured by wrapping the verifier's zk_hash update: 26,112
(13,056 bit constraints + 7×1600 + 1600 + 256 Keccak/output constraints). Standard FAEST-EM-192F
has ell = 1,152 and C = 1,297.

Exactness: χ is a bijection, so `L(R_{i+1}(R_i(s_i))) = χ⁻¹(s_{i+3} ⊕ RC_{i+2})` holds iff
`s_{i+3} = R_{i+2}(R_{i+1}(R_i(s_i)))`; with s0 fixed by ξ and the SHAKE padding constants and the
output constraint on R_23(R_22(s22)), all constraints hold iff ρ_key = SHAKE256(ξ‖06‖05)[0..32].
The relation is encoded with no slack. The χ⁻¹ formula is checked on all 32 rows (anf.py and in
the Python verifier).

The FAEST v3.0 spec states its hash lemmas with size preconditions that **our sizes exceed**:
- Lemma 4.6 VOLEHash: ε_v = 2^(−4λ)(1 + 2^(−4)) provided ℓ' = ℓ + d_zk − 1 ≤ 2^12. Ours: ℓ' = 13,062.
- Lemma 4.7 ZKHash: ε_zk = 2^(−λ)(1 + 2^(−38)) provided C' = C + 1 ≤ 2^13. Ours: C' = 26,113.

The general bounds from the lemmas' proofs are ε_v ≤ 2^(−4λ) + (ℓ'−1)^5 / 2^(4λ+64) and
ε_zk ≤ 2^(−λ) + (C'−1)^2 / 2^(λ+64). For λ = 192:

| | ℓ' | C' | log2 ε_v | ε_zk |
|---|---|---|---|---|
| FAEST-EM-192F | 1,158 | 1,298 | −768.0 | 2^−192 (1 + 2^−43.3) |
| ξ-proof 192f | 13,062 | 26,113 | −763.6 | 2^−192 (1 + 2^−34.7) |

So the preconditions fail, but the bounds they protect stay at the same level: ε_zk is still
2^−192 to within a factor 1 + 2^−35, and ε_v moves from 2^−768 to 2^−764, far below anything that
matters. The QuickSilver term (1 + d_zk)·2^−λ = 2^−189 does not depend on ℓ or C (degree 7, as in
FAEST v3 itself). Grinding (w_grind = 8), τ, the GGM/BAVC opening and the CRT masks (n_mult) do not
depend on ℓ. Conclusion: the ℓ- and C-dependent terms cost well under one bit; the security level
of the 192f core is set by the same terms as in FAEST-EM-192F.

Not done: the spec's EUF-CMA/QROM theorems (sections 10.10–10.11) were not read. The PDF could not
be downloaded from this machine (faest.info is not reachable through this environment's proxy)
and the text tool read only the first part of it; the lemma formulas above come from that partial
read and should be checked against the PDF. The QROM argument for this relation is still open, as
is a formal knowledge-soundness statement for using FAEST as a NIZK of a different relation.

## 3. Independent verifier (Python)

`pyverify/xi_verify.py`, ~330 lines, written from the relation and transcript spec rather than
from xi_qs.c / xi_impl.c: own GF(2^192) arithmetic, own Keccak-f (round constants and rotation
offsets generated from FIPS 202 formulas, self-tested against hashlib SHAKE256), own state
indexing, own homogenized constraint evaluation, own proof parsing.

It recomputes μ, chall_1, the VOLE consistency hash, chall_2, all 26,112 constraints, the ZK hash,
a0, chall_3 and the grinding check. The one thing it takes from C is the output of faest-ref's
**unchanged** vole_reconstruct (hcom, Δ, the VOLE rows), which `xi_dump` (built with
`-DXI_DUMP_HOOK`) writes to a file. That part (GGM/BAVC reconstruction, CRT masks) is faest-ref
code that we did not modify and that passes its own test vectors.

Results (results/cross_check.txt, results/cheat_check.txt):
- 39 proofs, C and Python agree on all 39: 4 honest proofs accepted; wrong ρ, wrong ctx and 27 byte
  flips (3 in each of the 9 proof sections) rejected; 6 cheating-prover proofs (flipped bit in ξ,
  s3, s12, s21, s22, or the trace of another ξ) rejected.
- Mutation check: changing one round constant or one rotation offset in the Python verifier makes
  it reject an honest proof, so its checks are not vacuous.
- Time: about 1.6 s per proof in pure Python (a cross-check tool, not for nodes).

Still open: a fully independent reimplementation of vole_reconstruct (BAVC/GGM, CRT masks) from the
spec text, which would make the second verifier independent end to end.
