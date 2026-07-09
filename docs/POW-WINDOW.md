# Discrete Proof-of-Work: windowed sequential full-block sampling

Status: implemented on branch `dev/pow-window`, pre-launch. Discrete is not
launched, so this **replaces** the previous PoW outright — there is no version
gate and no back-compat path. It applies to every block (v1+). Authoritative
code: `Blockchain::getBlockLongHash` and the PoW-record helpers in
`src/CryptoNoteCore/Blockchain.cpp`; constants in `src/CryptoNoteConfig.h`.

## Why it changed

The previous Discrete PoW was the "v6-draft" signed-PoW sampler: 128 rounds ×
8 pseudo-random previous-block *hashing blobs*, chained through a `seq` state
that folded only the **first 4 bytes** of each fetched blob. Two weaknesses:

1. **Cache-resident shortcut.** A side table of "first 4 bytes per height" is
   `4 B × chain_len` (single-digit MB) — it fits in L3, so the whole per-round
   address schedule can be precomputed and the intended latency chain collapses
   into parallel lookups.
2. **Compute-bound, not possession-bound.** Hashing blobs are ~80 bytes; the
   whole set sits in RAM, so the cost was dominated by keccak + yespower and
   throughput scaled linearly with cores.

The signed-blob layer (the block's hashing blob is signed with the coinbase's
ML-DSA spend key, so every nonce attempt requires re-signing with the
reward-controlling key — killing anonymous/rentable/custodial-pool hashpower) is
**kept verbatim**. Only the sampling layer is replaced.

## The algorithm (`getBlockLongHash`)

A single sequential walk of `POW_FETCHES` reads over fixed-size records expanded
from the **full bytes** (block blob + transaction blobs) of the last
`POW_SAMPLE_WINDOW` blocks (below the coinbase-unlock reorg-exclusion zone):

```
pot   = signedHashingBlob(B)              // covers nonce + ML-DSA miner signature
s     = fold64(keccak(pot))
hi    = height(B) - 1 - unlockWindow      // exclusive top of window
lo    = max(0, hi - POW_SAMPLE_WINDOW)
span  = hi - lo

repeat POW_FETCHES times:
    s      = splitmix64(s)
    height = lo + ( (s>>32) · span ) >> 32                 // which block
    s      = splitmix64(s)
    off    = ( (s>>32) · (R - 64 + 1) ) >> 32              // where in its record
    slice  = record(height)[off .. off+64)
    s     ^= fold of all 64 slice bytes                    // full-slice fold
    pot   = pot || slice

pot = pot || s
PoW = yespower( keccak(pot), pot )
```

Young chains (`height ≤ unlockWindow + 1`) have no window to sample and hash the
signed blob directly with yespower.

Each block's PoW bytes are stretched to a `POW_RECORD_SIZE` record of 32-byte
chunks, each re-absorbing a sliding 64-byte window of the raw block bytes
(`c_0 = keccak(bytes)`, `c_i = keccak(c_{i-1} || bytes[64(i-1) mod L .. +64))`),
so a record can't be regenerated without the raw block and keeping the expanded
window resident is the only rational miner setup.

Key properties:

- **No cache-resident shortcut.** The next address depends on all 64 bytes of
  the previous slice at a uniformly random offset; no table smaller than the
  record set answers arbitrary-offset queries.
- **Sequential + possession-bound.** Fetch *k+1*'s address is unknown until
  fetch *k*'s bytes are in hand; the walk needs the full recent window.
- **No early-exit.** Every fetched slice feeds `pot` → keccak → yespower.
- **Windowed.** Only the last `POW_SAMPLE_WINDOW` blocks are eligible, bounding
  the working set forever and turning "possession of history" into "possession
  of the *current* chain" — a stale snapshot stops being minable within the
  window.

## Constants (`CryptoNoteConfig.h`)

| Constant | Value | Meaning |
|---|---|---|
| `POW_SAMPLE_WINDOW` | 10800 | Trailing blocks sampled (~11 days at 90 s). |
| `POW_RECORD_SIZE` | 16384 | Bytes per per-block record. |
| `POW_SLICE_SIZE` | 64 | Bytes read per fetch. |
| `POW_FETCHES` | 4096 | Sequential fetches per hash attempt. |

Resident record set ≈ `POW_SAMPLE_WINDOW × POW_RECORD_SIZE` ≈ **170 MiB**.

## Record cache & consistency

A full node keeps the window's records in RAM (`m_powRecords` deque based at
`m_powRecordsBase`): built at startup for the trailing window, appended per
block in the inner `pushBlock` (where the `BlockEntry` already holds coinbase +
all tx bodies), trimmed on `removeLastBlock`/batch-abort, cleared on genesis
reset. Maintained for every block (Discrete has no version gate); `--no-blobs`
skips it and rebuilds from the DB on demand. The cache is optimization-only —
byte-identical to `buildPowRecordFromDb`, so it can never change a PoW value.

"PoW bytes" are a pure function of block content (`toBinaryArray(Block)` + the
non-coinbase tx blobs in header order), so the main-chain live path, the DB
rebuild path, and the alternative-chain path (`buildPowRecordFromEntry`, fed by
`resolveAltBlockTransactions`) all produce identical records → identical PoW. An
alt block whose sampling reaches heights above the fork resolves them to that
fork's own blocks, exactly as its miner did.

## Validation cost

Synced full node: ~1 yespower + ~0.5 ms per block (the walk is cache memcpys) —
the same order as the previous PoW. Checkpoints skip PoW below the last
checkpoint, so IBD is not slowed. Heavy only for `--no-blobs` nodes and
deep-reorg validation, which rebuild records from the DB.

## Threat model

Solved/strengthened: outsourcing/rental (signed-blob layer), SPV/blob-light
mining (full block bytes now required), intra-attempt parallelization (the
4-byte shortcut is closed), and current-chain possession (bounded window).
**Not** solved: botnets — any dataset small enough for a casual CPU miner
(~170 MiB) is small enough for a botnet; hardware scarcity or a stake
requirement is a separate layer, not something this PoW claims to provide.

## Regression gate

`tests/test_pow_window.cpp` (CTest `PowWindowTests`): grows a testnet chain past
the unlock window at difficulty 1, forces a reorg deeper than the unlock window
(exercising `buildPowRecordFromEntry`), asserts the switch, and replays the
reorged chain into a fresh node (proving cache == DB rebuild). The fork sits
above the difficulty window (`DIFFICULTY_WINDOW = 60`) so the alt-phase
difficulty window excludes genesis (whose timestamp 0 underflows
`nextDifficulty`'s `timestamps[0] - T` and would inflate difficulty above 1).
