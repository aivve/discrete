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
| Backend: suite 0x0102 is pluggable. The only backend is VOLE-in-the-head (libtalos_voleith, FAEST v3 CRT prover, `em_192f_v3`), compiled when CMake gets `DISCRETE_XI_PROOF_VOLEITH_DIR`. Without it, every recovery spend is refused and building one throws. The daemon logs which backend it has. | `src/CMakeLists.txt`, `crypto_pq/backend/xi_voleith_shim.c` |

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
4. **Relay budgets.** An invalid proof costs about 22 ms to reject and pays no fee. The
   pool's existing rules apply, but per-peer verification budgets (spec 8.2 rule 7) are
   still to do. **Do this before any activation.**
5. **Reorgs across the activation height** are not yet covered by a test.

## License

libtalos_voleith is AGPL-3.0. A binary built with the backend is subject to the AGPL.
Before mainnet: accept that, or replace the backend with an implementation written from
the FAEST specification. The backend also needs the root-seed patch in
`tests/vectors/xi_proof/adapters/voleith`; without it a verifier can read ξ.

## Tests

| Test | Coverage |
|---|---|
| `PqXiRecoveryTests` (20) | schedule and gating, including K−1/K; Currency ordering rules; wire round trip; parser bounds; hash covers the proofs; semantic rules and the 4-group cap; the v2/grouping requirement; with a backend: honest acceptance; wrong seed; other network; changed outputs or fee; a proof moved to another transaction; swapped key groups; a second full key with the same prefix; an output that does not open is refused before any proof; corrupted and truncated proofs; proof randomization; wallet rescue selection. Without a backend the proof tests skip and a recovery spend must be refused. |
| `PqChainTests`, recovery drill | a live Core with forced activation: a normal spend before RECOVERY_ONLY is admitted and mined; from activation the normal path is refused in the pool and in a block; a recovery spend is refused at activation and at K−1, then admitted and mined at K; a double spend is refused; a moved proof is refused. |

Build with the backend:

```
# libtalos_voleith at f5cd17b, submodules initialised, Discrete patch applied, built in build/
cmake -S . -B build -DBUILD_TESTS=ON -DDISCRETE_XI_PROOF_VOLEITH_DIR=/path/to/libtalos_voleith
cmake --build build --target PqXiRecoveryTests PqChainTests
```

Isolated testnet drill: start every node of an isolated network with
`--testnet --testnet-recovery-only-height <H>`. From H + 20 a wallet runs `rescue`.
