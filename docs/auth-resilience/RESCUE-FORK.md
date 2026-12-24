# Rescue fork: implementation notes

Branch `xi-proof/rescue-fork-pr`, built on `xi-proof/release-candidate`. It completes the
dormant rescue fork of DISCRETE-AUTH-SPEC-001 v0.6: the RECOVERY path of
`PHASE-1-IMPLEMENTATION.md`, plus the migration destination it was missing, SINGLE policy
outputs on SLH-DSA-SHAKE-192s (suite `0x0101`). Mainnet and testnet stay unscheduled.

## Activation: one constant per network

Everything the fork changes is switched on by one height per network, in
`src/CryptoNoteConfig.h`:

```cpp
const uint32_t PQ_RESCUE_FORK_HEIGHT         = UINT32_MAX;  // TODO(release): set mainnet height
const uint32_t PQ_RESCUE_FORK_HEIGHT_TESTNET = UINT32_MAX;  // TODO(release): set testnet height
```

| Derived constant | Value |
|---|---|
| `PQ_TRANSCRIPT_V2_HEIGHT`, `PQ_GROUPED_AUTH_HEIGHT`, `PQ_DELIVERY_V2_HEIGHT` | `PQ_RESCUE_FORK_HEIGHT` |
| `PQ_CANARY_HEIGHT(_TESTNET)` (arming the NUMS canary) | `PQ_RESCUE_FORK_HEIGHT(_TESTNET)` |
| `PQ_SINGLE_HEIGHT(_TESTNET)` (policy inputs and outputs) | `PQ_RESCUE_FORK_HEIGHT(_TESTNET)` |
| `PQ_RECOVERY_ONLY_HEIGHT(_TESTNET)` | stays unscheduled: a separate decision, taken when ML-DSA-65 is judged broken, or by the canary |

Testnet already runs transcript v2, grouped authorization and v2 delivery from height 100,
so on testnet the constant moves only the canary and SINGLE. `static_assert`s refuse a
SINGLE height below transcript v2, and `Currency::init` refuses a schedule where SINGLE
comes before grouped authorization. A testnet node can override the height with
`--testnet-rescue-fork-height <H>` for drills; `getinfo` reports `single_height`, and
wallets take the lower of their own schedule and the node's.

## What the fork does

| Rule | Where |
|---|---|
| Policy (spec 6.1): 70 bytes, `version ‖ template ‖ LE16 primarySuite ‖ primaryKeyHash ‖ LE16 recoverySuite ‖ recoveryKeyHash`. Only `SINGLE` is accepted: template `0x04`, primary suite `0x0101`, no recovery slot. `policyHash` and `policyKeyHash` as in the spec. | `crypto_pq/PqPolicy.*` |
| Policy output: an ordinary `PqOutput` whose `spend_commit = policySpendCommit(policyHash, rho)` (domain `discrete-pq-policy-commit-v1`). Nothing on the chain tells a policy output from a legacy one until it is spent. | `crypto_pq/PqRescue.h`, `crypto_pq/PqOutputBuilder.*` |
| Policy input, wire tag `0x14`: `prevTxid ‖ LE32 prevOutIndex ‖ policy(70) ‖ SLH-DSA public key(48) ‖ rho(32)`. A key-reference input (`0x13`) to a policy input copies its policy. | `CryptoNoteSerialization.cpp`, `include/CryptoNote.h` |
| Signatures: one SLH-DSA-SHAKE-192s signature (16,224 bytes) per key-carrying policy input, in `Transaction::pqPolicySignatures`, serialized after the legacy authorizations. A transaction with no policy input encodes exactly as before. At most `MAX_SLH_SIGNATURES_PER_TX` (4) per transaction. | `CryptoNoteSerialization.cpp`, `checkPqTransactionSemantic` |
| Transcript v3 (spec 7.2): when any input is a policy input, every signer, legacy ones included, signs the v3 digest. It lists per input `form` (`0x01` legacy, `0x02` policy), `path` (`0x01` for a legacy input of TX_PQ_RECOVERY, else `0x00`), `keyHash`, `policyHash` (zero for legacy) and `rho`. Transactions with legacy inputs only keep transcript v2, so nothing changes for them. | `crypto_pq/PqPolicy.h` (`txSigningDigestsV3`), `PqValidation.cpp` |
| Nullifier v2: `SHA3-256("discrete-pq-nullifier-v2" ‖ policyHash ‖ rho ‖ prevTxid ‖ LE32 prevOutIndex)` for policy inputs. Chain, pool and wallet compute it through one function, `pqNullifier(const PqInput&)`. | `PqValidation.cpp`, `Blockchain.cpp`, `WalletLedger.cpp` |
| Input checks: policy inputs are refused before `PQ_SINGLE_HEIGHT`, on TX_PQ, with an unsupported policy, or when `policyKeyHash(key)` differs from the policy's primary key hash. A legacy key cannot open a policy commitment and a policy cannot open a legacy one. SLH-DSA signatures are checked after commitments, nullifiers, balance and fee. | `checkPqTransactionInputs` |
| RECOVERY_ONLY (decided 2026-12-23): it refuses only spends of an ML-DSA-65 key. A TX_PQ_V2 whose inputs are all policy inputs stays valid in the pause and after it, carries no xi-proof and does not count toward `MAX_XI_PROOFS_PER_BLOCK`. Chain and pool decide through `isPqTransferTypeAllowedAt(…, pqTransactionSpendsLegacyKey(tx))`. | `Currency.h`, `Blockchain.cpp`, `TransactionPool.cpp` |
| No xi-proof for a policy input, no SLH-DSA key for a legacy input (spec 6.5 rule 3): a TX_PQ_RECOVERY may mix the two, with one xi-proof per legacy key group and one SLH-DSA signature per policy. | `checkPqTransactionSemantic`, `checkPqTransactionInputs` |
| Fee: `pqAuthFeeFloor = pqRecoveryFeeFloor + SLH_DSA_SIG_FEE_UNITS (2) × minFee` per SLH-DSA signature. | `CryptoNoteConfig.h`, `checkPqTransactionInputs` |

## Wallet

- Recovery key (spec 6.4): `deriveSingleKeys(seedMaster)`, HKDF-SHA3-256 with domain
  `discrete-pq-recovery-root-v1`, then SHAKE256 into the three SLH-DSA seeds. Every wallet
  that holds its seed has exactly one SINGLE policy; its `policyHash` is cached per process
  because keygen costs about 0.2 s.
- Address v2 (spec 6.3): `version 0x02 ‖ varint networkPrefix ‖ ML-KEM view key ‖
  policyHash ‖ checksum`, bech32m with the v1 prefixes. The v1 decoder never accepts it.
  Every front-end that pays an address (simplewallet `transfer` and `rescue`, greenwallet,
  walletd `sendTransaction`, payment-proof import) accepts it; message verification, which
  needs an ML-DSA key, refuses it with its own message.
- Own address v2: simplewallet `single_address`, greenwallet's address command, walletd
  `getAddress` (`single_address`). Tracking wallets have none.
- Scanning recognizes outputs paid to the wallet's policy; the ledger records them with
  nullifier v2 (scan cache format v9, older caches load with the flag clear and rescan).
- Spending: `buildPqAuthorizedTransaction` takes ML-DSA, xi-proof and SINGLE inputs in one
  transaction. `buildPqSend` spends SINGLE outputs first in recovery mode, and during the
  pause (RECOVERY_ONLY up to K blocks later) it spends SINGLE outputs only, as an ordinary
  TX_PQ_V2.
- Where value goes (spec 12.3): from recovery mode, payments to a legacy address are
  refused (`RECOVERY_MODE`) and change goes to the wallet's own SINGLE. `rescue` pays the
  wallet's own SINGLE by default. Before recovery, change stays on the legacy key, which is
  cheaper to spend.
- An owned change bucket stays attributed after migration to SINGLE: its existing
  encrypted routing field is T=0 for primary, T=deposit index for SingleKeyIndex,
  and T=deposit index+1 for AggregatedMultikey. Prepare and relay use the same rule;
  the sender rejects a positive recovery change override outside the wallet's own
  SINGLE policy. The wire and scan-cache layouts are unchanged.
- `rescue` given one of the wallet's own legacy addresses pays the wallet's SINGLE
  (primary bucket); given anyone else's legacy address it is refused (`RECOVERY_MODE`),
  as a recovery-mode payment is. It reports how many legacy outputs are left for another
  rescue, counted past the 256-input cap.
- Payment proofs to an address v2 bind its `policyHash`: greenwallet and simplewallet
  record them when they pay one (labelled with the address v2 when no label is given),
  and the daemon's `check_transaction_proof` accepts an address v2.
- A coinbase never pays a SINGLE policy, so a SINGLE output read back from a saved ledger
  is spendable at once and not held to coinbase maturity.
- Consolidation and `rescue` leave SINGLE outputs alone.

## Defaults chosen in this branch

These need a decision before activation; each is a single constant or a short function.

1. `SLH_DSA_SIG_FEE_UNITS = 2`: an SLH-DSA signature is about a third of an xi-proof's
   bytes and verifies in a few milliseconds.
2. `MAX_SLH_SIGNATURES_PER_TX = 4`, matching `MAX_XI_PROOFS_PER_TX`. There is no per-block
   SLH-DSA ceiling yet: 16 KB signatures are bounded by the block size.
3. Change goes to SINGLE only in recovery mode, and there always, on the bucket it came from.
4. Tracking (view-only) wallets have no seed, so they cannot see SINGLE outputs. They need
   the policyHash added to the tracking key; left for a follow-up.

## Not built here

- A combined byte-and-work block budget and digest v3 for legacy-only transactions: later
  steps with Dado.
- Templates other than SINGLE, and the recovery slot of a policy.

## Tests

| Test | Coverage |
|---|---|
| `PqSlhDsaTests` | SLH-DSA-SHAKE-192s keygen, sign and verify against ACVP vectors; sizes. |
| `PqPolicyTests` | policy bytes, `policyHash`, recovery-key derivation, policy commitment and nullifier v2 against pinned vectors. |
| `PqSingleTests` (29) | one activation height; RECOVERY_ONLY refusing legacy but not SINGLE spends; wire round trip with key references; acceptance with nullifier v2; mixed legacy and SINGLE inputs on transcript v3; tampered signature; before the fork; wrong key; legacy key against a policy commitment and the reverse; TX_PQ refused; signature count; the per-transaction cap; recovery spend with xi-proofs for legacy inputs only; policy outputs found by their owner only; address v2 round trip and network binding; rescue paying the wallet's own SINGLE; recovery-mode sends; SINGLE spends during the pause without proofs; change before recovery; legacy and foreign recovery change overrides refused; SINGLE change kept on its deposit through reload, retry and rollback; policy routes that never truncate into another bucket; rescue to the wallet's own legacy address and refusal of a foreign one; outputs left past the 256-input cap; the ledger from receipt to spend across a save and load, and a reloaded SINGLE output not held to coinbase maturity. |
| `UnitTests` (`PqWalletIntegration.Recovery*`) | walletd and greenwallet in recovery mode, both deposit schemes, explicit and automatic change, legacy and SINGLE funding: change on SINGLE on the deposit it came from, on prepare and relay, through a failed relay, reopen, confirmation and rescan; a direct greenwallet send labels its address v2 payee, and a reopened wallet spends the change as SINGLE at once. |

Build and run:

```
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build --target PqSlhDsaTests PqPolicyTests PqSingleTests
ctest --test-dir build -R '^(PqSlhDsaTests|PqPolicyTests|PqSingleTests)$'
```

## Review against the FAEST signer rules

On 2026-12-23 the xi-proof was checked against the signer rules in Anthropic's
crypto-notes (note 000006, "Recommendations for signers", and note 000011, chapter 17).

| Rule | Verdict | Where |
|---|---|---|
| One key per parameter set, or randomness bound to the set | Holds. Only the EM-192f layout is used, xi signs nothing else under FAEST, and every proof draws fresh randomness. | `external/xi_faest/src/xi_proof.c` (`xi_proof_prove`) |
| Public input computed from the secret, never taken on trust | Holds. The prover recomputes `SHAKE256(xi ‖ 06 ‖ 05)[0..32]` and returns `XI_PROOF_BAD_WITNESS` with no proof when it differs from `rho_key`; the wallet checks the same before calling it. | `xi_proof_prove_rand`, `CryptoPQ::xiProofProve` (`xiMatchesKey`) |
| Smallest admissible counter, no racing threads | Holds. One thread counts from 0 and stops at the first counter whose challenge decodes and opens. | `external/xi_faest/src/xi_impl.c` (`xi_faest_sign`, counter loop) |
| No all-zero deterministic randomness | Holds. 32 fresh bytes from the OS generator per proof go into H3 with xi and mu; a generator failure aborts the proof. | `xi_proof_prove`, `hash_r_iv` |
| Leading witness bits unguessable when the proof system is reused | Holds. The witness starts with the 32 bytes of xi, the uniformly random ML-DSA seed; the Keccak trace follows. | `build_witness` in `xi_proof.c` |

SLH-DSA-SHAKE-192s also reproduces the note 000014 vectors for this set (CIRCL keygen and
deterministic signature, two `slh_keygen_internal` samples), in addition to the ACVP
vectors in `PqSlhDsaTests`.

## License

`external/slh_dsa` is pq-code-package/slhdsa-c at `4d41884` (ISC; upstream also offers Apache-2.0 and MIT),
vendored unmodified apart from the build file (`external/slh_dsa/UPSTREAM.md`).
