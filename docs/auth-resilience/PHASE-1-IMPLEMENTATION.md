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
| Pool and chain decide through the same function, so the pool drops normal-path spends at activation and admits recovery spends exactly when blocks may carry them. | `Blockchain.cpp`, `TransactionPool.cpp` |
| Semantic: no ML-DSA signatures on a recovery transaction; proofs equal to key groups; at most `MAX_XI_PROOFS_PER_TX` (4) key groups; each proof 1..64 KiB; no proofs on normal transfers. | `checkPqTransactionSemantic` |
| Inputs, in order: structure and key references; every input's `spend_commit` opened under the exact key; nullifiers; balance; fee; only then the ξ-proofs. Each proof's bound context is `discrete-pq-xi-proof-v1 ‖ LE16(0x0102) ‖ chainId ‖ SHA3-256(spend_pub) ‖ LE32(keyRef) ‖ digest`, where the digest is the group's transcript-v2 signing digest (it binds txType, every input, every output, the fee, the chain and the input index). | `checkPqTransactionInputs`, `crypto_pq/PqXiProof.*` |
| Block ceiling: at most `MAX_XI_PROOFS_PER_BLOCK` (64) proofs per block, checked before the block's transactions are verified; the block template respects it. | `Blockchain::pushBlock`, `TransactionPool` template filter |
| Backend: suite 0x0102 is pluggable. The backend is `external/xi_faest`: VOLE-in-the-head on the vendored faest-ref (FAEST v3, EM-192f, degree-7 QuickSilver for Keccak-f, MIT). Proofs are exactly 47,018 bytes. It is built by default (`DISCRETE_XI_PROOF_FAEST=ON`) when meson and ninja are found; `DISCRETE_XI_FAEST_FIELDS` picks the field code (`avx2` on x86-64, `neon` on aarch64, else `u64`). An AVX2 build checks the CPU at run time and reports the backend unusable on a CPU without AVX2 and PCLMUL. Without a usable backend, every recovery spend is refused and building one throws. The daemon logs the backend, and refuses to start when RECOVERY_ONLY is scheduled unless the backend is usable and a prove/verify/reject self-test passes. | `src/CMakeLists.txt`, `crypto_pq/PqXiProof.cpp`, `Daemon.cpp` |
| Fee: a recovery transaction pays `pqTxFeeFloor` plus `XI_PROOF_FEE_UNITS` (5) × minFee per proof (spec 8.2 rule 5). Consensus, in the same fee check as every PQ transfer; the wallet's rescue pays it. | `pqRecoveryFeeFloor`, `checkPqTransactionInputs`, `buildPqRescue` |
| Relay (node-local): a rejected proof is remembered by SHA3-256(context ‖ proof) in a 4096-entry FIFO, so a replay costs one hash. Each full verification is counted per thread; a peer whose recovery transactions cost more than `XI_PROOF_PEER_WORK_BUDGET` (8) full verifications without landing in the pool is dropped. | `crypto_pq/PqXiProof.cpp`, `CryptoNoteProtocolHandler.cpp` |

## Wallet

- `buildPqRecoveryTransaction`: the transfer builder with ξ-proofs in place of
  signatures. It shares one assembly path with the ML-DSA builder, so grouping, outputs
  and digests cannot drift between them.
- `buildPqRescue`: sweeps spendable outputs, up to 4 key groups and 256 inputs per
  transaction, to the wallet's own primary address or a given one.
- `WalletLegacy::rescuePqOutputs` and the simplewallet `rescue [<address>]` command.
- `AccountBase::pqSpendXi()`.
- The wallet scans recovery outputs as v2 delivery.

Rescued value can go back to the wallet's own legacy address. ξ never leaves the wallet,
so the key is not burned and later spends use another ξ-proof. SINGLE policy addresses
on SLH-DSA are not needed for recovery to work.

## Deviations from spec v0.6

1. **Transaction type, not an input `path` flag.** Spec 7.1 has a per-input `path`
   field. The branch puts the whole transaction on the RECOVERY path with its own
   subtype: same inputs, no new input form, and a recovery spend cannot mix
   authorization kinds.
2. **Digest.** Digest v3 (spec 7.2) is not defined yet. The bound context uses the
   transcript-v2 per-input digest, which already binds txType, inputs, outputs, fee,
   chain and index.
3. **Not built yet:** policy outputs and SINGLE on `0x0101`, the suite registry entry for
   `0x0102` (activation is by height only), NUMS canary auto-activation (manual height
   only), and a separate H_wire gate (the wire form ships with the software).
4. **Verification speed off AVX2.** Measured on one core: AVX2 build 6.6 ms to verify
   (4.6 ms with `-march=native`), SSE2 build 67 ms, portable `u64` build 93 ms. Spec 8.3
   targets 50 ms, so nodes on CPUs without AVX2 miss it by 1.3–1.9×. `xi_qs.c` calls the
   field functions directly, so faest-ref's runtime dispatch (`fields=auto`) cannot be
   used yet; a node picks one field backend at build time. **Add runtime dispatch, or
   budget block verification for the portable speed, before any activation.** A full
   block of `MAX_XI_PROOFS_PER_BLOCK` (64) proofs takes about 0.4 s to verify on AVX2
   and about 6 s on the portable build.
5. **Reorgs across the activation height** are not yet covered by a test.

## License

faest-ref is MIT, vendored unmodified (`external/faest-ref/UPSTREAM.md`). The earlier
libtalos_voleith backend (AGPL-3.0) is no longer built into the node; its harness adapter
is kept under `tests/vectors/xi_proof/adapters/voleith` as a record.

## Tests

| Test | Coverage |
|---|---|
| `PqXiRecoveryTests` (24) | schedule and gating, including K−1/K; Currency ordering rules; wire round trip; parser bounds; hash covers the proofs; semantic rules and the 4-group cap; the v2/grouping requirement; with a backend: honest acceptance; wrong seed; other network; changed outputs or fee; a proof moved to another transaction; swapped key groups; a second full key with the same prefix; an output that does not open is refused before any proof; corrupted and truncated proofs; proof randomization; wallet rescue selection and its fee; the per-proof consensus fee floor; the bad-proof cache and the verification counter; the self-test. Without a backend the proof tests skip and a recovery spend must be refused. |
| `PqChainTests`, recovery drill | a live Core with forced activation: a normal spend before RECOVERY_ONLY is admitted and mined; from activation the normal path is refused in the pool and in a block; a recovery spend is refused at activation and at K−1, then admitted and mined at K; a double spend is refused; a moved proof is refused. |

Build with the backend:

```
# needs meson >= 1.1 and ninja on PATH; the backend is on by default
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build --target PqXiRecoveryTests PqChainTests
```

Isolated testnet drill: start every node of an isolated network with
`--testnet --testnet-recovery-only-height <H>`. From H + 20 a wallet runs `rescue`.
