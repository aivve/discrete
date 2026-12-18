# First-pass results, 2026-12-17

VOLE-in-the-head (libtalos_voleith, FAEST v3 CRT prover, patched) meets all three
performance targets of spec 8.3 rule 4 (128 KiB, 50 ms, 64 MiB) at category 1 and at
category 3: `em_192f_v3` gives 27.9 KB, 22.5 ms and 12 MiB. Binius64 ZK misses by about
3× on each, and Limbo misses badly. The QROM and independent-verifier gates are still
open for every candidate.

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
| **VOLEitH `em_192f_v3`** (category 3) | 192-bit, FAEST v3 analysis | **27 899 B** | **22.5 ms** | **12 MiB** | 0.07 s | 0.39 s (24 ms/proof), 15 MiB |
| VOLEitH `em_128f_v3` | 128-bit, FAEST v3 analysis | 17 531 B | 14.7 ms | 12 MiB | 0.05 s | 0.17 s (11 ms/proof), 14 MiB |
| VOLEitH `em_128s_v3` | same | 12 303 B | 33.2 ms | 12 MiB | 0.06 s | 0.64 s (40 ms/proof), 13 MiB |
| VOLEitH `em_192s_v3` | 192-bit | 19 745 B | 93.1 ms | 20 MiB | 0.14 s | 1.36 s (85 ms/proof), 21 MiB |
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
- VOLE-in-the-head with degree-16 Keccak round matching commits only 4 intermediate
  states (6 424 VOLE slots instead of ~37 000 AND gates), which is why it is an order of
  magnitude smaller and faster than the other two. VOLEitH runs used `--repeat 5`; all
  rows pass.
- VOLEitH caveats: the upstream root-seed flaw must stay patched (adapters/README.md);
  the library is new, single-author and AGPL-3.0; the QROM argument and an independent
  verifier are still open.

Raw rows: `res_voleith-{128f,128s,192f,192s}.json`, `res_binius-r2.json`, `res_binius-r3.json`, `res_limbo-fast.json`,
`res_limbo-small.json`.
