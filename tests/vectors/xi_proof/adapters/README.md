# ξ-proof candidate adapters

Three candidates wired to the harness contract in `../README.md`. Both prove the exact
relation ρ_key = SHAKE256(ξ ‖ 06 ‖ 05)[0..32] and bind the 8.2 context. Both pass every
harness row, including the run-contract checks.

## Limbo (commit-and-open MPC-in-the-head), KULeuven-COSIC/Limbo @ 29eb7ae

```
git clone https://github.com/KULeuven-COSIC/Limbo && cd Limbo && git checkout 29eb7ae
git apply ../limbo-29eb7ae-xi-proof.patch
mkdir build && cd build && cmake .. && make xi_limbo
python3 -I ../../gen_keccak_bristol.py xi_relation.bristol   # asserts against hashlib
./xi_limbo xi_relation.bristol fast|small                     # JSON on stdin
```

- **Circuit:** `gen_keccak_bristol.py` emits one Keccak-f[1600] with the SHAKE256 padding
  folded in as constants: 37 056 AND, 109 824 XOR, 37 194 INV. SHA3-256 of the generated
  file is `c737ee89…df078ed`.
- **Parameters:** Limbo's own SEC=128 rows for 65 536 AND gates. `fast` is N = 16
  parties, compression 16, T = 42 repetitions; `small` is N = 64, compression 16, T = 32.
  These are classical random-oracle bounds from the Limbo paper, not a QROM argument.
- **Patch:**
  1. **Security fix.** Upstream derives the salt and every seed from the witness alone.
     Two proofs of the same ξ under different contexts would reuse all seeds and open
     different parties, which reveals ξ. The patch derives them from
     H(witness ‖ context ‖ 32 fresh random bytes).
  2. **Context binding.** The bound context is absorbed into h_1 after the public output,
     so every later challenge depends on it.
  3. **Wire format.** A canonical encoding with deltas packed 8 bits per byte (upstream
     keeps one bit per byte in memory). Exact shape checks reject malformed proofs at
     `decode`.
  4. **Housekeeping.** Library diagnostics go to stderr; `rand_bytes` gets C linkage.

## Binius64 ZK ("Iron Spartan": BaseFold inner proof, Spartan ZK wrapper), binius-zk/binius64 @ 487127b

```
git clone https://github.com/binius-zk/binius64 && cd binius64 && git checkout 487127b
git apply ../binius64-487127b-xi-proof.patch
RUSTFLAGS="-C target-cpu=native" cargo build --release -p binius-examples --bin xi_binius
env RAYON_NUM_THREADS=1 target/release/xi_binius <log_inv_rate>   # JSON on stdin
```

- **Circuit:** ξ as 4 private 64-bit words. Lanes 4 and 16 are constants for the SHAKE256
  padding. One `keccak_f1600` gadget, then `assert_eq` of lanes 0..3 against 4 public
  words of ρ_key.
- **Signature of knowledge:** `prove_sig` / `verify_sig` with the bound context as the
  message. The ZK config uses Sha256HashSuite.
- **Security:** upstream `SECURITY_BITS` is **96**. The patch raises it to 128 for this
  benchmark. The query count uses the provable unique-decoding bound ((1+ρ)/2 per query).
  No QROM argument is stated upstream.
- The repo pins Rust 1.98.1. The adapter was built with 1.97.0 and builds cleanly.

## libtalos_voleith (VOLE-in-the-head, FAEST v3 CRT prover), TalosLogic/libtalos_voleith @ f5cd17b

```
git clone https://github.com/TalosLogic/libtalos_voleith && cd libtalos_voleith && git checkout f5cd17b
git submodule update --init --recursive
git apply ../libtalos_voleith-f5cd17b-xi-proof.patch
mkdir build && cd build && cmake .. -DVOLEITH_BUILD_TESTS=OFF && make xi_voleith
./examples/xi_voleith 128f|128s|192f|192s          # JSON on stdin
./examples/xi_voleith seedtest 192f                # root-seed dependence check
```

- **Circuit:** the library's own FIPS 202 sponge (`voleith_keccak_sponge_circuit`,
  SHAKE256), degree-16 round matching with 4 committed states. Message = 256 private bits
  of ξ plus 16 private bits pinned to `06 05` with `assert_equal` to constant wires. The
  256 digest bits are public instance wires. The bound context is the Fiat–Shamir seed.
- **Parameters:** FAEST-EM v3 sets `em_128{s,f}_v3` and `em_192{s,f}_v3`, with the
  library's soundness claims (the FAEST v3 analysis). A QROM argument for this exact
  transcript is still open.
- **Security fix (required).** Upstream derives the prover's root seed as
  H3(header ‖ fs_seed). The verifier knows both, so it can rebuild every GGM leaf, the
  VOLE masks and the witness. Measured upstream: two different witnesses under one
  context share the first 14 133 bytes of a 17 531-byte proof, and proving twice gives
  byte-identical proofs. The patch absorbs the witness and 32 fresh `getrandom` bytes
  into the root seed. After it, only the 48-byte public header matches. The library's own
  ring signatures derive fs_seed from public data, so they appear to share the flaw;
  that was not tested.
- **License:** AGPL-3.0. Discrete is LGPL-3.0. Linking this library into the node would
  make the combined binary AGPL. That is a project decision; an independent
  implementation from the FAEST spec would avoid it.

## faest-ref core with a degree-7 Keccak encoding (FAEST v3 EM-192f parameters), faest-ref @ 8ec7ba8

Lives in the tree, not as a patch: `external/xi_faest` (MIT) on top of the vendored, unmodified
`external/faest-ref`. Build with `external/xi_faest/build.sh`; the adapter is
`external/xi_faest/xi_cli prove|verify`. Proof 47,018 B, in-process verify median 4.7 ms on the
2026-12-18 host (results in `../results/2026-12-18/`, write-up in `external/xi_faest/RESULTS.md`
and `CHECKS-192f.md`). The root key is H3(ξ ‖ μ ‖ 32 fresh random bytes), so the seed-reuse issue
fixed in the patches above does not arise; `test_attack.c` ports the root-seed recovery test.
