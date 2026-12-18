# ξ-proof on the faest-ref core: build and measurements, 2026-12-18

## What was built

- **Relation.** ρ_key = SHAKE256(ξ ‖ 06 ‖ 05)[0..32]. The bound context goes into μ.
- **Core.** faest-ref @ 8ec7ba8 (MIT), linked unmodified as `libfaest_no_random.a`. The VOLE commitment, BAVC, CRT, vole_hash, QuickSilver hashers and Fiat–Shamir come from there.
- **New code** (MIT, about 1,600 lines including tests and the CLI):
  - `src/xi_qs.c`: the degree-7 Keccak constraints, prover and verifier.
  - `src/xi_impl.c`: a fork of `faest_impl.c` with our own μ, our own root key and the xi_qs constraints in place of AES.
  - `src/xi_proof.c`: the API, parameters and witness builder.
  - `src/keccak_ref.c`: a plain Keccak used to build the witness.
- **Constraints.**
  - One constraint covers 3 Keccak rounds: L(R(R(s_i))) = χ⁻¹(s_{i+3} ⊕ RC). The left side has degree 4. χ⁻¹ has degree 3 and is homogenized to degree 4.
  - Committed states: s3, s6, …, s21 and s22 (8 states).
  - The output check R(R(s22))[lanes 0..3] = ρ_key has degree 4.
  - All constraints are raised to degree 7 for faest-ref's degree-7 hasher. Every witness bit also gets a bit constraint.
  - ell = 256 + 8·1600 = 13,056.
- **Parameters.** FAEST-EM-192f with the same tables, tau, grinding and BAVC, and the new ell. sig_size is recomputed. A 192s variant uses the EM-192s set the same way.
- **Root key.** H3(ξ ‖ μ ‖ 32 fresh random bytes). μ = H2(domain tag ‖ ρ_key ‖ LE64(len) ‖ context).

## Results (same host, one pinned core, shared harness `bench_xi_proof.py`, fixture SHA3 unchanged)

Host: 4-vCPU Xeon VM. The SHAKE256 yardstick is 0.124 s per 200k calls, against 0.12–0.15 on Dado's host.

| Candidate | Proof | Verify, in-process median | Verify RSS | Prove | Block of 16 | Block of 64 |
|---|---|---|---|---|---|---|
| faest-ref core, degree 7, EM-192f | 47,018 B | 4.7 ms | 12 MiB | 11 ms | 74 ms, 16 MiB | 293 ms, 27 MiB, 3.01 MB |
| faest-ref core, degree 7, EM-192s | 31,682 B | 26.4 ms | 12 MiB | 34 ms | 386 ms, 14 MiB | 1,533 ms, 21 MiB, 2.03 MB |
| libtalos_voleith em_192f_v3 + Dado's patch (rebuilt here) | 27,899 B | 18.6 ms | 12 MiB | 57 ms | 282 ms, 14 MiB | 1,138 ms, 19 MiB, 1.79 MB |
| Target (spec 8.3 rule 4) | ≤ 131,072 B | ≤ 50 ms | ≤ 64 MiB | | | |

- All six harness runs report `all_pass: true` with no contract failures. That covers valid proofs, the four no-proof cases, the six transcript mutations, malformed proofs and the well-formed invalid proof.
- Block-64 RSS for our CLI includes holding the whole 6 MB hex request in memory. It is an adapter figure, not a library figure.

## Root-seed recovery test (port of Dado's seedtest), `results/test_attack.txt`

- **Positive control.** With the prover's real root key, rebuilding the VOLE masks and XORing them with d recovers ξ. This shows the attack code works.
- **Public-only root keys.** Four candidates were tried: H3(0^32‖μ), H3(ρ_key‖μ), and both again with the true 32 random bytes. None recovers ξ.
- **Repeated and related proofs.** In each case below the common prefix is 0 bytes:
  - proving twice with fresh randomness;
  - two different ξ under one context with the same randomness;
  - one ξ under two contexts with the same randomness.
- **Equal bytes.** The bytes that match between proofs are at chance level, plus the zero padding of unused opening slots in decom and the counter's zero bytes.
- **Cheating prover.** A prover was run with the internal check disabled. It produced proofs from broken witnesses: a flipped bit in ξ, s3, s12, s21 or s22, and a valid trace of another ξ claiming this ρ_key. All were rejected. The same path with an untampered witness is accepted.

## Status of the open items

- Soundness count for this system: done, see CHECKS-192f.md section 2. 26,112 constraints; the
  FAEST v3 hash lemmas' size preconditions are exceeded, but the general bounds stay at 2^-192
  (ZK hash) and 2^-764 (VOLE hash).
- Constant-time review of the prover: done with valgrind memcheck, see CHECKS-192f.md section 1.
- Independent verifier: Python verifier in `pyverify/`, agrees with the C verifier on 39 of 39
  proofs; it still takes faest-ref's unchanged vole_reconstruct output (CHECKS-192f.md section 3).
- Still open: the QROM argument for the multi-proof transcript, and a spec-level reimplementation
  of vole_reconstruct for a fully independent second verifier.
- EM-192f tables independent of ell: code reading says so (n_mult, W_* and the CRT tables are
  tied to λ and tau); not yet confirmed from the written analysis.

192f was chosen as the parameter set to carry forward.
