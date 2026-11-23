# Compact confidential-amount implementation

The native API is `mixed_proof.h`. It constructs and verifies a single fixed
four-note amount relation in process. Note slots are `[in0,in1,out0,out1]`;
public counts select active notes. Inactive commitments and witnesses are zero.
Amounts are 64-bit integers. Public incoming value, outgoing value and fee are
separate checked aggregates, so their arithmetic is not performed modulo 2^64.

The fixed matrix has three rows and thirteen columns over
`Z_12289[X]/(X^64+1)`. Commitments have 192 canonical 14-bit coefficients and
occupy 336 bytes. The parameter generator and resulting header are included.
Each of four mask vectors contains twelve polynomials with joint squared norm
at most 2401. The honest sampler's coefficients are in `[-2,2]`.

The balance row is

```
hidden_inputs + public_in - hidden_outputs - public_out - fee + (X-2)c = 0
c = u + 2w - 4v
X(u+2w+4v) = U+2W+4V
```

The ten amount/carry polynomials are binary. The last equality pins the terminal
carry to zero. Integer coefficients of the balance row have absolute value at
most 14, preventing reduction modulo 12289 from hiding a nonzero integer residue.
The resulting statement has 14 rows and 58 witness columns.

The proof domain hashes the profile label, complete caller-supplied transaction
prefix hash, counts, public totals, fee and ordered commitments using Core SHA3.
The caller must resolve input commitments from real outpoints and compute the
network-bound transaction prefix. A proof does not establish input ownership,
unspent status, maturity or pool solvency. Those checks belong in Core.

The API performs no file I/O, subprocess invocation, entropy acquisition or node
operation. Supply fresh CSPRNG coins for each proof and erase the caller-owned
witness. Proving and verification use per-call state and explicit buffer sizes.
The backend requires LP64, GMP and MPFR 4+ with thread-local storage. Its default
AES path uses the pinned Core liboqs portable C functions, without changing
liboqs global callbacks. The optional accelerated backend requires AES-NI/AVX2.

From a normal Core checkout on Linux:

```
cmake -S . -B build -G Ninja -DARCH=default -DBUILD_TESTS=ON -DBUILD_COMPACT_PQ=ON -DDISCRETE_BOOST_PREFER_MODULE=ON
cmake --build build --target compact-pq-tests compact-pq-coder-tests compact-pq-transaction-tests CompactPqCoreTests CompactPqChainTests -j8
ctest --test-dir build -R '^compact-pq-' --no-tests=error --output-on-failure
```

Also build `compact-pq-transaction-tests` to exercise native envelope encoding,
input resolution, signing, recipient recovery, successive spending and the
independent public reserve calculation. `transaction.h` reuses Core `PqInput`
and the existing long-term ML-DSA ownership/nullifier derivations.

The module's bounded envelope binds every outpoint, public key, revealed rho,
output, lock, extra byte and explicit fee. The proof domain includes the chain
identity and complete prefix. Each ML-DSA signature additionally binds the proof
and input position. Input commitments/amounts are read exclusively from matching
trusted resolution records. Missing, duplicate, mismatched and unspendable inputs
reject. The resolver must calculate maturity and spent status from chain state.

`delivery.h` uses fresh normal ML-KEM encapsulation and a random rho. Two separate
HKDF domains derive the AEAD key and commitment-mask seed from the shared secret
and public output context. The seed is never transmitted. A hidden output carries
64 encrypted bytes: rho(32), T(8), amount(8), tag(16). The receiver decrypts once,
regenerates the mask, checks the commitment and checks long-term spend ownership.
T and amount are not required before decryption. Temporary secret buffers are
erased; rejection sampling is not claimed constant-time. This remains the B49 U5
sampler from suite 3, with the same outstanding structured/XOF security argument.

For two hidden outputs and no extra bytes, the full envelope adds 8409 bytes to
the proof with one input, or 13738 bytes with two. Typical measured proofs near
25.9 kB therefore yield approximately 34.3 / 39.6 kB full transactions. The proof
capacity is 32768 bytes; this is a capacity limit, not the measured proof size.
The extra field adds exactly its length, at most 4096 bytes. The module fee-floor
argument must be computed from the active Core policy; fees are not proportional
to hidden amounts. Public deposits/withdrawals still reveal their public values.

`nextPoolReserve` computes pool + public_in - public_out - fee without overflowing
intermediate arithmetic, and rejects underflow. The caller must atomically commit
that result with spent markers and outputs, and record the old reserve for undo.

Core integration uses `TX_COMPACT_PQ` (0x20), the real version-1 Core serializer,
`PqInput` outpoints and `PqCompactOutput`. Its bounded decoder accepts 1-2 inputs,
1-2 outputs, at most 4096 extra bytes and at most 32768 proof bytes. Hidden outputs
have a zero wire amount. Core signs and proves a domain-separated hash of its
actual prefix, including explicit fee and chain identity; it does not use the
independent laboratory envelope as a network transaction.

`CompactPqValidation` resolves commitment/amount/spend authority from blockchain
records. Blockchain admission also checks activation, output maturity, nullifiers,
the existing fee floor and the global reserve. The proof runs in checkpoint paths
too. LMDB writes reserve/undo in the same transaction as outputs and spent markers;
reverse-order removal restores them atomically. Failed-block cache entries cannot
prevent a new check after activation or a change in reserve/maturity.

`Wallet/CompactPqTransactionBuilder.h` builds and signs a real Core transaction and
recovers a hidden output. `CompactPqSender` selects at most two inputs, emits one
output per recipient and hidden change, and uses a fee independent of
the amount. `WalletLedger` recognizes hidden outputs through the normal prefix
consumer, supports primary/deposit/tracking scans, stores commitment openings in
version-9 caches, and retains byte-identical version-8 caches when no confidential
records exist. Older caches remain readable. Truncated version-9 caches are
discarded atomically. Hidden inputs are supplied only to `compactSpendableInputs`;
the established TX_PQ builder continues to receive public inputs only.

WalletGreen and WalletLegacy expose gated prepare and send methods. A shared
relay path rechecks and reserves selected inputs under the normal wallet lock,
performs node I/O outside that lock, and releases unconfirmed state on callback
or synchronous dispatch failure. A stale/concurrent selection cannot release an
existing reservation. Simplewallet exposes `confidential_transfer <address> <amount>`;
an optional `public` argument explicitly selects a public withdrawal. The existing
`transfer` command retains its existing public transaction behavior. A single hidden
recipient always receives a transaction with a second hidden change output, including
zero-valued change on an exact spend, so the one-output shape does not reveal the
payment by subtraction from public inputs. Zero-valued user payments remain rejected.

`CompactPqPaymentProof` exports a voluntary opening of selected payment amounts
bound to the complete transaction, network and recipient spending authority. It
does not reveal the KEM shared secret, mask seed or change opening. It is distinct
from the existing public-transaction proof and does not prove deposit routing,
delivery, inclusion or confirmations. Both wallet engines persist/import/export
these receipts through the existing encrypted wallet store and DPPR archive; the
RPC checker verifies them against the actual chain transaction. WalletLegacy also
provides prepare/send bridges for the companion GUI, including detached-seed use.
Explorer data marks compact totals as public-only and renders
hidden values as confidential. Browser rendering has not been exercised here.

`CompactPqChainTests` exercises actual Core/LMDB admission, activation retry,
deposit, receive, two-input respending, database reopen, public withdrawal,
ordinary TX_PQ respending, reverse rollback and reinclusion. It also exercises
consumer pool/confirmation/detach/drop, cache persistence, all cache truncations,
recovered-input spending, fee history and explorer data/serialization.

`BUILD_COMPACT_PQ` is off by default. No network activation height is selected;
the `CurrencyBuilder::compactPqActivationHeight` override is used by isolated
tests. Native x64 Windows with clang-cl's MSVC ABI and Linux x64 have matching
fixed proof vectors; see `external/compact-pq/README_WINDOWS.md` for the exact
Windows toolchain and dependency requirements. The integration tests are not a
certificate of quantum security. `CompactPqCoreTests` also checks committed and
uncommitted reserve/spent-marker recovery after abrupt child-process exit on both
platforms; this does not simulate loss of power or a whole daemon crash.
The exact structured-commitment and noninteractive quantum-knowledge argument
remain qualification obligations. No activation height is selected here.
