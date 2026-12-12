# Compact-PQ pre-fork review and test results

This series targets `aivve/discrete:compact-pq-hardened` at `27b85e2ba17536441dc5fb4bf109c702767e9d2a`. It includes the block admission and wallet reservation changes in [PR #2](https://github.com/aivve/discrete/pull/2) and incorporates the pending/confirmed balance changes in [PR #3](https://github.com/aivve/discrete/pull/3). The five subsequent commits were tested together at `92f07dbc51ea5b9dca9c2e6700bbb4a8592995a0`, Git tree `f37df6a5adf5e51e5ba274142f3d3db6683fc208`.

## Changes an operator will notice

- Before upgrading an unattended wallet, move secrets out of process arguments into an owner-protected configuration. Walletd requires RPC credentials even on loopback. Simplewallet requires authentication and TLS for a remote RPC listener. The [wallet configuration notes](../../../README.md) cover the affected commands.
- Sending to a short account number requires explicitly trusting the daemon used to resolve it. Full recipient addresses continue to work. Export operations require a new filename and preserve existing wallets and backups.
- An ordinary mining reward must satisfy the maturity window when Compact-PQ is active. Core and the wallet apply the floor, including to historical rewards, and preserve the genesis treasury schedule. If an old wallet cache cannot identify an output's origin, its availability can wait until maturity or a rescan.
- Initial sync verifies intermediate blocks between checkpoints. This can increase historical sync time. The implementation schedules their proof of work on the available workers.

## Review map

The numbers correspond to the 19 observations on the upstream revision.

| # | Area | Change and evidence |
| --- | --- | --- |
| 1 | P2P receive buffers | Bound aggregate reserved bytes, including growth, incoming connections and frame lifetime. Consecutive ordinary frames exercised buffer reuse. |
| 2 | Walletd authentication | Require credentials in server mode. Local wallet generation and address listing still work. An authenticated status call returned 200 and an anonymous call returned 401. |
| 3 | Portable-storage depth | Enforce nesting limits for the binary storage parser. Covered by KV boundary tests. |
| 4 | JSON depth | Enforce object and array nesting limits in the reader. Covered by JSON boundary tests. |
| 5 | Secret exports | Create seed and key exports with private permissions. Checked POSIX mode and native Windows file access. |
| 6 | Account-number resolution | Require an explicit trust decision before using the daemon's resolved recipient. Covered by daemon-trust and wallet tests. |
| 7 | Block admission | Couple incoming block validation to temporary pool changes. Roll back temporary entries on failure and release the pool lock before notifying observers. Covered by chain and duplicate-delivery tests. |
| 8 | Checkpoints | Match the trusted height and hash before skipping proof of work. Checkpoint and chain tests cover intermediate heights and worker selection. |
| 9 | Mining | Check the worker count before conversion and on immediate and deferred start. Refresh the block template on restart so its payout follows the current wallet. |
| 10 | Simplewallet RPC | Require TLS and credentials for remote service. The isolated service test exercised both refusal of plaintext and authenticated TLS. |
| 11 | Credentials in process arguments | Accept owner-protected secret configuration and reject the affected secret arguments. Tested on actual wallet executables. |
| 12 | Historical RPC ranges | Validate the requested range before allocating, cap its length and retain an exclusive end. Empty and one-height ranges were checked on a daemon. |
| 13 | P2P decoder allocations | Limit portable-storage allocations by available input and a per-message budget. Tested ordinary collections and truncation handling. |
| 14 | TLS handshake lifetime | Release the connection slot after the handshake deadline. In a focused run an idle connection closed at 60.01 seconds and a subsequent TLS request returned HTTP 200. |
| 15 | Sync readiness | Derive readiness from validated local progress and peer confirmation of the tip. Tested ordinary block arrival, differing peer heights, disconnect and reconnect. |
| 16 | PQ transaction identifiers | Use the existing input-bound V2 signing transcript. Bind the pool validation cache to the current tip so a pending V1 transfer cannot carry its previous eligibility past activation. |
| 17 | DNS TXT records | Validate resolver results and individual segment bounds while accepting valid multi-segment records. DNS and signed-checkpoint tests passed. |
| 18 | HTTP headers | Enforce per-line, total header-byte and header-count limits while reading. Tested HTTP framing and ordinary chunked bodies. |
| 19 | Wallet export destinations | Constrain service exports to a single filename in the operator-controlled directory. A successful export reopened and a repeated request preserved the existing bytes. |

## Other changes in the series

- Wallet state reads and updates hold the ledger consumer lock. Restore the scan cursor and ledger together. A partial cache or height mismatch triggers a rescan. Older cache pairs at the same height do not record a shared tip hash.
- Bound concurrent proof-verification work at the RPC entry point. Concurrent checks of an identical proof share one verification. Independent proofs can proceed concurrently, and a local verifier failure permits retry. The focused Core suite passed 9/9 and the concurrent-deposit test passed eight repetitions.
- Open a confidential deposit once per view key before matching issued spend keys. In a focused benchmark of one valid foreign output with 256 deposit-key entries, the median fell from 5,474.10 to 20.55 microseconds of CPU time. With zero entries it rose from 20.18 to 21.53 microseconds. This measures the foreign-output path, across five series of 40 scans, on `27b85e2b` and `ad3db8bd`. The relevant scan source matches the tested tip. End-to-end wallet sync throughput remains unmeasured.
- Resolve two Clang construction errors in the wallet ledger, fix an iterator return lifetime and initialize four partially initialized objects. Clang 18.1.3 compiled the wallet ledger translation unit. GCC linked the full Linux build.
- Pin the checkout action in the check and release workflows. Three wallet integration tests now use the recipient position recorded in the payment proof and verify change, including when output order varies. All three passed four consecutive runs.

## Validation

Linux x86-64 Release used GCC 13.3.0, CMake 3.28.3, `BUILD_COMPACT_PQ=ON` and `BUILD_TESTS=ON`. All 47 registered CTest suites passed in an isolated network namespace, including all 698 tests in the monolithic unit binary. Windows MinGW-w64 Release built five executables with Compact-PQ disabled. Five native wallet file tests passed. [Linux test results](linux-ctest.txt) · [Windows file tests](windows-wallet-files.txt) · [Linux binary hashes](linux-release.sha256) · [Windows binary hashes](windows-release.sha256)

Two daemons and two CLI wallets used copies of valid testnet histories. Both nodes agreed on the tip and reserve at every stage. Amounts are atomic units. [Stage results and binary hashes](two-node-wallets.json)

| Stage | Height | Reserve on each node | Available per wallet | Pending per wallet |
| --- | ---: | ---: | ---: | ---: |
| Activation | 6000 | 7560 | 3780 | 0 |
| Reorganization | 6003 | 0 | 0 | 3780 |
| Restart | 6003 | 0 | 0 | 3780 |
| Reconfirmation | 6004 | 7560 | 3780 | 0 |

Separate wallet service runs covered authenticated RPC, private backup creation, export, reopening and repeated export. The recorded executable hashes match the Linux build above. [Wallet service results](wallet-rpc.json)

## Patch and remaining decisions

To recreate the five-commit mailbox patch from a clone containing the PR head, run the following command. Its SHA-256 is `ec121817397e33a2bc00e8871e3b83a3fc90cdf0d94af1617daa2a1f8d90b357`. Applying it to `591d8126`, the combined PR #2/#3 parent, reproduced the tested tree.

```sh
git format-patch --no-signature --no-stat --stdout 591d81269981106691b3da9ab396e11e1c520170..92f07dbc51ea5b9dca9c2e6700bbb4a8592995a0 > compact-pq-prefork.patch
```

Before selecting a mainnet activation height, the remaining work includes full historical mainnet replay, representative peak-load measurements and independent cryptographic review. Open cryptographic questions include the extraction bound, LaZer follow-up and MPFR/float-CRT behavior. The hidden reserve is still capped at `moneySupply()`. Maintainers should decide whether that ceiling is intentional before changing the consensus rule.
