# xi_faest: the Discrete ξ-proof on the faest-ref core

Proves knowledge of a 32-byte ξ with ρ_key = SHAKE256(ξ ‖ 06 ‖ 05)[0..32], bound to a context,
using VOLE-in-the-head from faest-ref (FAEST v3.0, parameter set EM-192f) with a degree-7
QuickSilver encoding of Keccak-f[1600]. Proof size 47,018 bytes, verification about 4.7 ms on one
core. The node builds `src/` and faest-ref from `src/CMakeLists.txt` (`DISCRETE_XI_PROOF_FAEST`).

- `src/`: the library. `xi_proof.h` is the API (prove, prove with caller randomness, verify).
- `../faest-ref/`: faest-ref @ 8ec7ba8, vendored unmodified (MIT, see its `UPSTREAM.md`).
- `xi_cli.c`: adapter for the shared harness in `tests/vectors/xi_proof/` (JSON on stdin).
- `test_xi.c`, `test_attack.c`: functional tests, root-seed recovery test, cheating provers.
- `ct_prove.c`, `ct_faest_base.c`: valgrind constant-time check of the prover, and the same check
  on unmodified FAEST-EM-192F signing as a baseline.
- `pyverify/`: independent Python verifier and the C/Python cross-check.
- `anf.py`: brute-force check of the χ⁻¹ formula.
- `RESULTS.md`: design, measurements, comparison with libtalos_voleith.
- `CHECKS-192f.md`: constant-time check, security estimate for ell = 13,056, independent verifier.
- `results/`: logs of the runs described there. Harness JSON is in
  `tests/vectors/xi_proof/results/2026-12-18/`.

## Build and test (x86-64 with AVX2, Linux)

Needs meson ≥ 1.1, ninja, a C11 compiler, OpenSSL's libcrypto, Python 3; valgrind for `ct`.

```sh
cd external/xi_faest
./build.sh            # faest-ref + test_xi, xi_cli, test_attack, xi_dump
make check            # functional, attack, C/Python cross-check, cheating-prover checks
./build.sh ct         # optional: valgrind constant-time check (non-native build)
```

Harness run, from `tests/vectors/xi_proof/`:

```sh
A=../../../external/xi_faest/xi_cli
python3 -I bench_xi_proof.py --core 1 --prover "$A prove" --verifier "$A verify" \
  --block-proofs 64 --out res.json
```

## Licence

MIT, see `LICENSE`. `src/xi_impl.c` is a fork of faest-ref's `faest_impl.c` and keeps its notice.
