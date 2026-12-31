# Auth-resilience Phase 1: implementation notes

Branch `auth-resilience/phase-1`, built on `phase0/no-fork`. It implements the dormant
hard fork of DISCRETE-AUTH-SPEC-001 v0.6, section 8: the RECOVERY path, where legacy
outputs are spent with a ξ-proof instead of an ML-DSA signature. Mainnet and testnet stay
unscheduled. Gate 2 (spec 8.3) is only partly passed: the VOLE-in-the-head backend meets
the measured performance targets, but the QROM argument and an independent verifier are
still open. The code was written ahead of those two items at the lead developer's request.

## What the fork does

| Rule | Where |
|---|---|
| `TX_PQ_RECOVERY = 0x07`: a transfer (same inputs, outputs, nullifiers, balance and fee rules) whose key groups carry one ξ-proof each instead of an ML-DSA signature. `0x05` and `0x06` stay reserved for the commit-reveal fallback. | `include/PqTxType.h`, `include/CryptoNote.h` (`Transaction::pqXiProofs`) |
| Wire form: one length-prefixed proof per key-carrying input, bounded to `MAX_XI_PROOF_SIZE` (64 KiB) before any allocation. The transaction hash covers the proofs, so a block commits to its proof bytes. | `CryptoNoteSerialization.cpp` |
| Activation: `PqUpgradeHeights::recoveryOnly` (`PQ_RECOVERY_ONLY_HEIGHT`, unscheduled). From that height TX_PQ and TX_PQ_V2 (the ML-DSA normal path) are refused. TX_PQ_RECOVERY is valid from `recoveryOnly + PQ_RECOVERY_ACTIVATION_DEPTH` (K = 20). Currency refuses a recovery height below grouped authorization or v2 delivery. | `Currency::isPqTransferTypeAllowedAt`, `Currency::isPqRecoveryActiveAt`, `Currency::init` |
| NUMS canary (spec 9.1): from `PQ_CANARY_HEIGHT` (unscheduled; arming is a hard fork) a spend under the canary key `pk_c` switches the chain to RECOVERY_ONLY from the next height, without a schedule. The first such block is kept in the `pq_canary` table (written on apply, removed on pop, so reorg-safe). The canary has a payable address whose view secret is public, so anyone can donate and audit (`CANARY.md`). `getinfo` reports `recovery_only_height`, `canary_height`, `canary_trigger_height` and `canary_drill`. | `crypto_pq/PqCanary.*`, `Blockchain::pushTransaction`, `LMDBBlockchainDB`, `Currency::pqRecoveryOnlyHeight` |
| Pool and chain decide through the same function, so the pool drops normal-path spends at activation and admits recovery spends exactly when blocks may carry them. | `Blockchain.cpp`, `TransactionPool.cpp` |
| Semantic: no ML-DSA signatures on a recovery transaction; proofs equal to key groups; at most `MAX_XI_PROOFS_PER_TX` (4) key groups; each proof 1..64 KiB; no proofs on normal transfers. | `checkPqTransactionSemantic` |
| Inputs, in order: structure and key references; every input's `spend_commit` opened under the exact key; nullifiers; balance; fee; only then the ξ-proofs. Each proof's bound context is `discrete-pq-xi-proof-v1 ‖ LE16(0x0102) ‖ chainId ‖ SHA3-256(spend_pub) ‖ LE32(keyRef) ‖ digest`, where the digest is the group's transcript-v2 signing digest (it binds txType, every input, every output, the fee, the chain and the input index). | `checkPqTransactionInputs`, `crypto_pq/PqXiProof.*` |
| Block ceiling: at most `MAX_XI_PROOFS_PER_BLOCK` (20) proofs per block, checked before the block's transactions are verified; the block template respects it. 20 proofs (~940 KB) fit the full-reward block zone, and a full block verifies in about 1.4 s on NEON and 2 s on the portable code. | `Blockchain::pushBlock`, `TransactionPool` template filter |
| Backend: `external/xi_faest`, VOLE-in-the-head on the vendored faest-ref (FAEST v3, EM-192f, degree-7 QuickSilver for Keccak-f, MIT). Proofs are exactly 47,018 bytes. Every build carries it: CMake compiles the faest-ref sources directly, on every platform, with no meson or Python, and there is no option to leave it out. The field code is picked at run time: AVX2 when the CPU has AVX2 and PCLMUL, else SSE2; NEON on aarch64; portable C elsewhere. All field codes produce the same proof bytes and the same verdicts (`XiProofTests`, run on every CI platform). The daemon logs the one in use, and refuses to start when RECOVERY_ONLY is scheduled unless a prove/verify/reject self-test passes. | `external/xi_faest/CMakeLists.txt`, `crypto_pq/PqXiProof.cpp`, `Daemon.cpp` |
| Fee: a recovery transaction pays `pqTxFeeFloor` plus `XI_PROOF_FEE_UNITS` (5) × minFee per proof (spec 8.2 rule 5). Consensus, in the same fee check as every PQ transfer; the wallet's rescue pays it. | `pqRecoveryFeeFloor`, `checkPqTransactionInputs`, `buildPqRescue` |
| Relay (node-local): a rejected proof is remembered by SHA3-256(context ‖ proof) in a 4096-entry FIFO, so a replay costs one hash. Each full verification is counted per thread; a peer whose recovery transactions cost more than `XI_PROOF_PEER_WORK_BUDGET` (8) full verifications without landing in the pool is dropped. | `crypto_pq/PqXiProof.cpp`, `CryptoNoteProtocolHandler.cpp` |

## Wallet

- `buildPqRecoveryTransaction`: the transfer builder with ξ-proofs in place of
  signatures. It shares one assembly path with the ML-DSA builder, so grouping, outputs
  and digests cannot drift between them.
- `buildPqRescue`: sweeps spendable outputs, up to 4 key groups and 256 inputs per
  transaction, to the wallet's own primary address or a given one.
- `WalletLegacy::rescuePqOutputs` and the simplewallet `rescue [<address>]` command.
- Ordinary payments keep working: once recovery is K deep, `buildPqSend` (simplewallet
  `transfer`, walletd `sendTransaction`) builds a TX_PQ_RECOVERY by itself, with up to 4
  key groups and the recovery fee. Between the activation and K it refuses with "spending
  is paused" (walletd error `RECOVERY_MODE`). Consolidation is refused in recovery mode;
  `rescue` takes its place.
- Wallets take the lower of their own schedule and the node's `recovery_only_height`, so
  they follow a canary activation without an update. A lying node can only make their
  payments fail.
- simplewallet `canary`: the canary address (computed locally from the genesis block),
  its audit key, and the network state.
- `AccountBase::pqSpendXi()`.
- The wallet scans recovery outputs as v2 delivery.

Rescued value can go back to the wallet's own legacy address. ξ never leaves the wallet,
so the key is not burned and later spends use another ξ-proof. On the rescue-fork branch
the default destination is the wallet's own SINGLE policy address instead
(`RESCUE-FORK.md`).

## Deviations from spec v0.6

1. **Transaction type, not an input `path` flag.** Spec 7.1 has a per-input `path`
   field. The branch puts the whole transaction on the RECOVERY path with its own
   subtype: same inputs, no new input form, and a recovery spend cannot mix
   authorization kinds.
2. **Digest.** Digest v3 (spec 7.2) is not defined yet. The bound context uses the
   transcript-v2 per-input digest, which already binds txType, inputs, outputs, fee,
   chain and index.
3. **Not built yet:** (SINGLE policy outputs on `0x0101` and digest v3 now exist on the
   rescue-fork branch, see `RESCUE-FORK.md`.) The suite registry entry for
   `0x0102` (activation is by height or by the canary), and a separate H_wire gate (the
   wire form ships with the software). The canary's own deviations are listed under spec
   9.1.
4. **Verification speed off AVX2.** Measured on one core, GCC on Linux / MSVC on Windows:
   AVX2 5.6 / 6.4 ms to verify, SSE2 45 / 52 ms, portable C 100 / 90 ms. Spec 8.3 targets
   50 ms, so the portable code (32-bit and unusual CPUs) misses it, and so does NEON on
   the CI's ARM runner (68 ms). A full block of `MAX_XI_PROOFS_PER_BLOCK` (20) proofs takes
   about 0.13 s to verify on AVX2, 1 s on SSE2 and 1.4-2 s on NEON or the portable code.
5. **Reorgs and restart.** The canary drill removes the canary block and verifies
   that the normal path reopens. Its canary state is checked after database reopens
   with the trigger active, removed and reapplied, and after a confirmed recovery
   transfer. The scheduled-recovery drill replaces branches
   across RECOVERY_ONLY and the first recovery height, reconfirms the removed
   recovery spend, and reopens the database with its tip, schedule and confirmation
   intact. These are synthetic-chain tests through live Core objects.

## License

faest-ref is MIT, vendored unmodified (`external/faest-ref/UPSTREAM.md`). The earlier
libtalos_voleith backend (AGPL-3.0) is no longer built into the node; its harness adapter
is kept under `tests/vectors/xi_proof/adapters/voleith` as a record.

## Tests

| Test | Coverage |
|---|---|
| `PqXiRecoveryTests` (25) | schedule and gating, including K−1/K; Currency ordering rules; wire round trip; parser bounds; hash covers the proofs; semantic rules and the 4-group cap; the v2/grouping requirement; honest acceptance; wrong seed; other network; changed outputs or fee; a proof moved to another transaction; swapped key groups; a second full key with the same prefix; an output that does not open is refused before any proof; corrupted and truncated proofs; proof randomization; wallet rescue selection and its fee; the per-proof consensus fee floor; the bad-proof cache and the verification counter; the self-test. |
| `XiProofTests` (6) | the xi-proof library on its own: two frozen proofs (digests from the original meson/GCC/AVX2 build) reproduced byte for byte by every field code; the same verdicts from each on valid, foreign and corrupted proofs; concurrent verification. |
| `PqChainTests`, canary drill | a live Core with the drill canary armed at 18: donations to the canary address are found with the public audit key; a canary spend below the arming height changes nothing; the armed spend at T switches the chain from T + 1 (normal spend refused in the pool and in a block); a longer branch without it removes the switch and reopens the normal path; re-applied, a recovery spend is refused at K−1 and mined at K; the wallet's ordinary `buildPqSend` then produces a TX_PQ_RECOVERY that is admitted and mined. |
| `PqSenderTests`, recovery | the pause with its own error code, the recovery transaction from an ordinary send (one proof, recovery fee, change), consolidation refused. |
| `PqRescueTests`, canary | NUMS key, fund view key and drill seed against independent Python vectors. |
| `PqChainTests`, recovery drill | a live Core with forced activation: a normal spend before RECOVERY_ONLY is admitted and mined; from activation the normal path is refused in the pool and in a block; a recovery spend is refused at activation and at K−1, then admitted and mined at K; a double spend is refused; a moved proof is refused. |

Build and run:

```
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build --target XiProofTests PqXiRecoveryTests PqChainTests
```

Live canary drill, 2026-12-20: two Windows nodes on the saved testnet chain (height 115),
`--testnet-canary-height 121 --testnet-canary-drill`, mining on one.

- walletd donated 100.00 to the drill canary address (block 123); simplewallet restored
  the printed mnemonic and its `canary` command showed the drill address and audit key.
- The canary wallet spent 99.98 in block 127. Both nodes logged `CANARY SPENT in block
  127` and reported `canary_trigger_height 127`, `recovery_only_height 128`.
- At 128..147 simplewallet `transfer` refused with "spending is paused ... payments resume
  at height 148", and walletd `sendTransaction` returned `RECOVERY_MODE`.
- After 148: simplewallet `transfer` of 10.00 back to the canary built a TX_PQ_RECOVERY
  (1 input, 1 ξ-proof, 51,406 B, fee 0.06), mined at 153. walletd `sendTransaction`
  (fee 0.01 requested, raised to 0.06) built one with 13 inputs under one key and one
  proof (52,210 B), mined at 158. `rescue` swept 3 outputs with one proof, mined at 162.
  Both nodes stayed on the same tip.

Isolated testnet drills: start every node of an isolated network with
`--testnet --testnet-recovery-only-height <H>`, and from H + 20 a wallet runs `rescue` or
`transfer`. For the canary, use `--testnet --testnet-canary-height <H>
--testnet-canary-drill` instead (see `CANARY.md`).
