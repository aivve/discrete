# First-pass results, 2026-12-17

Neither candidate meets the qualification targets of spec 8.3 rule 4 (128 KiB, 50 ms,
64 MiB). Binius64 ZK is the closest: about 2.5× too big, 3× too slow and 3× too much
memory. Limbo is smaller but 10–27× too slow, with 7–19× the memory.

Separate-host first pass, not the qualifying run. Host: 2-vCPU cloud VM, Intel Xeon
@ 2.10 GHz, one pinned core, `RAYON_NUM_THREADS=1`. SHAKE256 yardstick 0.12–0.15 s per
200k calls. Fixture: SHA3-256 values recorded in each JSON file (fixture unchanged since
`c0ab767`). Harness `fbd599c`, `--repeat 3 --block-proofs 16`. All four runs: `all_pass`
true, no contract failures.

| Candidate | Security | Proof | Verify, valid (in-process) | Verify RSS | Prove | Block of 16 (in-process) |
|---|---|---|---|---|---|---|
| Binius64 ZK, log_inv_rate 3 | 128-bit, provable FRI query bound (patched from 96) | 314 144 B | 144 ms | 174 MiB | 0.67 s | 2.12 s (133 ms/proof), 183 MiB |
| Binius64 ZK, log_inv_rate 2 | same | 330 112 B | 152 ms | 174 MiB | 0.58 s | 2.03 s (127 ms/proof), 183 MiB |
| Limbo `fast` (N 16, T 42) | 128-bit classical ROM (paper) | 240 102 B | 505 ms | 458 MiB | 0.70 s | 7.34 s (459 ms/proof), 472 MiB |
| Limbo `small` (N 64, T 32) | same | 184 006 B | 1 352 ms | 1 225 MiB | 1.78 s | 21.1 s (1 322 ms/proof), 1 235 MiB |
| **Target (8.3 rule 4)** | QROM, category ≥ 1 | ≤ 131 072 B | ≤ 50 ms | ≤ 64 MiB | — | — |

- **Rejects.** Full-verification rejects cost about 50 ms for Binius (it fails early in
  the transcript) and the full verify time for Limbo. Decode and precheck rejects cost
  under 5 ms for both.
- **CLI wall time.** Binius CLI time (about 0.4 s) includes building the circuit and the
  verifier set-up, about 0.25 s; the block replay amortizes it. Limbo CLI time includes
  parsing the 4.7 MB Bristol file.
- **Memory.** Both implementations keep whole proofs and all party or codeword state in
  memory. Peak RSS is an implementation figure, not a lower bound.
- **Not established:** the QROM argument for either candidate at these parameters, and an
  independent verifier.

## What the numbers say

- The relation costs 37 056 AND gates. MPCitH proofs grow linearly with that count times
  the repetitions, so Limbo cannot reach 128 KiB without far more parties, and its
  verifier would get slower still.
- Binius verification time is probably dominated by the ZK wrapper, the Spartan proof over
  the inner verifier; this was not profiled. Its non-ZK path does not hide ξ, so it is no
  option.
- A third family, VOLE-in-the-head (FAEST style), sends roughly 1 bit per AND gate per
  repetition. A back-of-the-envelope estimate gives tens of KB for this relation, not yet
  measured. It is worth adding as a candidate. OneVec is one instance, but its published
  verifier is far slower.

Raw rows: `res_binius-r2.json`, `res_binius-r3.json`, `res_limbo-fast.json`,
`res_limbo-small.json`.
