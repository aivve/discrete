# ξ-proof candidate adapters

Two candidates wired to the harness contract in `../README.md`. Both prove the exact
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
