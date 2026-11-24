# Verifier fuzzing (standalone)

`cpq_fuzz.c` is a coverage-guided fuzz target for the Compact PQ
verifier. It feeds mutated proof bytes to `xds_cpq_verify()` for the
nine deterministic harness statements (cases 1–4: mixed 4-note layout
and the three shaped layouts; cases 5–6: the 6-note tier; cases 7–9:
the 10/18/34-note tiers), i.e. it attacks exactly the
proof-decoding path a remote peer controls
(`lin_verifier_verify_bounded` and the bounded coder beneath it).

Build and run (gcc; the DEPS prefix is the GMP/MPFR prefix used by
`build.sh`):

```sh
DEPS=/path/to/gmp-mpfr-prefix ./build_fuzz.sh            # -> ./fuzz-build/cpq_fuzz
# seed corpus: selector byte (case-1) prepended to valid proofs
./fuzz-build/cpq_fuzz run <seed-dir> <corpus-dir> <work-dir> <seconds>
./fuzz-build/cpq_fuzz one <file>                          # single input verdict
```

Instrumentation: ASan + UBSan (`-fno-sanitize-recover=all`) plus
coverage guidance. This environment's gcc 13.3 accepts
`-fsanitize-coverage=trace-pc` but not `trace-pc-guard`, so edges are
keyed by instrumentation call-site return address in
`__sanitizer_cov_trace_pc` (implemented in the driver). With a clang
toolchain the same driver source works unchanged under libFuzzer-style
guard coverage if the callback is swapped; as shipped it is a
self-contained evolutionary loop (bit/byte mutations, truncation,
extension, cross-input splicing; inputs that discover new edges join
the corpus).

Findings protocol:

- A mutated input that verifies but is not byte-identical to a seed is
  a forgery: the driver writes `<work>/forgery.bin` and exits with
  code 4. This must be treated as a critical soundness finding.
- Any crash (sanitizer report, assertion abort, per-exec 20 s timeout)
  leaves the offending input in `<work>/current.bin`.
- The vendored library is built with assertions **enabled**
  (`ASSERT == ASSERT_ENABLED` in the generated `lazer.h`), so an
  assertion failure on this path is a crash the campaign would catch;
  see the `abort()` reachability audit in
  `docs/COMPACT-PQ-HARDENING.md`.

Note the driver translation unit is deliberately compiled without
coverage instrumentation: `__sanitizer_cov_trace_pc` lives there and
would otherwise recurse into itself.
