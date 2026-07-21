// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// Discrete is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Discrete is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Discrete.  If not, see <http://www.gnu.org/licenses/>.

#pragma once

// Phase 2 hidden-amount (confidential-transaction) output crypto.
//
// *** DRAFT — TRANSACTION_VERSION_2 is not frozen. *** The wire layout and
// every derivation here follow docs/PQ-PHASE2-CONFIDENTIAL.md §"Draft wire
// design"; parameters remain provisional per the gating list in
// docs/PQ-PHASE2-CRYPTO-GROUNDWORK.md.
//
// Model: one hidden output commits to exactly ONE canonical denomination
// (include/Denominations.h, count cemented at 64) with a BDLOP lattice
// commitment; a log-N Groth-Kohlweiss one-out-of-many proof shows the
// committed value is in the table without revealing which entry; one
// zero-opening proof per transaction shows the homomorphic balance residual
// (hidden ins + public ins - hidden outs - public outs - fee) commits to zero.
// q > total supply, so mod-q balance implies integer balance (CRT-large-Q):
// no range proof and no carry machinery.
//
// The commitment randomness is DERIVED, never transmitted:
//   blindSeed = SHA3-256(kReservedCtMask || ss || outContext)
// (the reserved "discrete-pq-ct-mask-v1" tag, activated by this module).
// Sender and recipient both derive it from the ML-KEM shared secret; the
// spender re-derives it at spend time by decapsulating its own output. The
// hidden output therefore carries only ONE extra encrypted byte (the
// denomination index) on top of the Phase-1 payload.
//
// Like PqOutputBuilder/PqScan, this layer has no dependency on the CryptoNote
// wire types; the transaction/validation layers map fields 1:1.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "PqDerive.h"
#include "PqDsa.h"
#include "PqHash.h"
#include "PqKem.h"
#include "PqScan.h"
#include "lattice/LatticeCommit.h"
#include "lattice/LatticeLogOneOutOfMany.h"
#include "lattice/LatticeZk.h"

namespace CryptoPQ {

// --- Wire sizes (consensus for v2 once frozen) -------------------------------
// Serialized BDLOP commitment: (kMu + 1) polys x kD coeffs x 48 bits.
constexpr std::size_t PQ_CT_COMMIT_SIZE =
    ((Lattice::kMu + 1) * Lattice::kD * 48) / 8;  // 7680
// Hidden-output payload: ChaCha20-Poly1305(rho(32) || LE64(T) || denomIdx(1)).
constexpr std::size_t PQ_ENC_PAYLOAD_CT_SIZE = 41 + 16;  // 57

// --- Domain-separation tags (draft; join the no-collision set when frozen) ---
constexpr char kDomainCtCommitRoot[]  = "discrete-pq-ct-commit-root-v1";
constexpr char kDomainCtSpendCommit[] = "discrete-pq-ct-spend-commit-v1";
constexpr char kDomainCtTxSign[]      = "discrete-pq-ct-tx-sign-v1";
// Preimage of the pinned nothing-up-my-sleeve commitment-key seed.
constexpr char kCtCommitKeySeedTag[]  = "discrete-pq-ct-commit-key-seed-v1";

// --- Pinned commitment keys ---------------------------------------------------
// Both expand from ctCommitKeySeed() = SHA3-256(kCtCommitKeySeedTag); the
// scalar and vector expansions are domain-separated inside the lattice module.
std::array<uint8_t, 32> ctCommitKeySeed();
const Lattice::CommitKey& ctCommitKey();
// Vector key for the k-level membership proof (k = log2 of the padded
// denomination-set size; the canonical 64-entry table uses k = 6). k must be
// in [1, PQ_CT_MAX_MEMBERSHIP_LEVELS] — the same envelope the lattice
// verifier enforces (kKappa^k bound arithmetic stays exact).
constexpr std::size_t PQ_CT_MAX_MEMBERSHIP_LEVELS = 8;
const Lattice::VecCommitKey& ctVecCommitKey(std::size_t k);

// Membership levels for a denomination set of size n (ceil(log2), min 1).
std::size_t ctMembershipLevels(std::size_t n);

// --- Commitment serialization (canonical: parse rejects coeffs >= q) ---------
std::vector<uint8_t> serializeCtCommitment(const Lattice::Commitment& c);
bool parseCtCommitment(const std::vector<uint8_t>& bytes,
                       Lattice::Commitment& out);

// --- Per-output derivations ---------------------------------------------------
// blindSeed = SHA3-256(kReservedCtMask || ss || outContext).
Hash256 ctBlindSeed(const KemShared& ss, const Hash256& outContext) noexcept;
// r = ternary randomness expanded from the blind seed (nonce 0).
Lattice::Randomness ctRandomness(const Hash256& blindSeed) noexcept;
// valueCommitRoot = SHA3-256(kDomainCtCommitRoot || serializedCommitment).
Hash256 ctValueCommitRoot(const std::vector<uint8_t>& serializedCommit) noexcept;
// spendCommit = SHA3-256(kDomainCtSpendCommit || spendPub || rho || root):
// the Phase-1 ownership idiom extended so ownership and committed value
// cannot drift apart. The nullifier derivation is UNCHANGED from Phase 1.
Hash256 ctSpendCommit(const DsaPublicKey& spendPub, const Rho& rho,
                      const Hash256& valueCommitRoot) noexcept;

// --- Sender: build one hidden output -----------------------------------------
struct PqBuiltHiddenOutput {
  // Wire fields (-> CryptoNote::PqHiddenOutput).
  KemCiphertext        kemCt;        // 1088
  std::vector<uint8_t> encPayload;   // 57
  Hash256              spendCommit;  // 32
  std::vector<uint8_t> valueCommit;  // 7680

  // Sender hints (never serialized): change-spend + proof construction.
  Hash256 outContext;
  Rho     rho;
  Hash256 blindSeed;   // ctRandomness(blindSeed) opens valueCommit
  uint8_t denomIdx = 0;
  uint64_t value = 0;
};

// Deterministic core: caller supplies the KEM result and rho (tests/KAT).
// `value` must equal denominations[denomIdx] of the set the membership proof
// will be built against; the builder commits to `value` as given.
PqBuiltHiddenOutput buildPqHiddenOutput(const KemCiphertext& kemCt,
                                        const KemShared& ss,
                                        const DsaPublicKey& recipientSpendPub,
                                        const Hash256& inputsHash,
                                        uint32_t outputIndex,
                                        uint8_t denomIdx,
                                        uint64_t value,
                                        const Rho& rho,
                                        uint64_t subaddrIndexT = 0);

// Full path: encapsulates to the recipient and draws rho from the CSPRNG.
PqBuiltHiddenOutput buildPqHiddenOutput(const KemPublicKey& recipientViewPub,
                                        const DsaPublicKey& recipientSpendPub,
                                        const Hash256& inputsHash,
                                        uint32_t outputIndex,
                                        uint8_t denomIdx,
                                        uint64_t value,
                                        uint64_t subaddrIndexT = 0);

// --- Receiver: scan one hidden output ----------------------------------------
struct PqCtScanOutput {
  uint32_t             outputIndex = 0;
  KemCiphertext        kemCt{};
  std::vector<uint8_t> encPayload;   // 57
  Hash256              spendCommit{};
  std::vector<uint8_t> valueCommit;  // 7680
};

// What a wallet records for an owned hidden output. Contains no secret key;
// blindSeed re-derives the commitment opening for spend-time balance proofs
// (and is itself re-derivable from the chain by decapsulating kemCt).
struct PqOwnedHiddenOutput {
  uint32_t outputIndex = 0;
  uint64_t amount = 0;         // = denominations[denomIdx]
  uint8_t  denomIdx = 0;
  uint64_t subaddrIndexT = 0;
  Rho      rho{};
  Hash256  outContext{};
  Hash256  blindSeed{};
};

// Same garbage-output discipline as scanPqOutput: "not mine" and "tampered"
// are both nullopt with no distinguishing side effect. The scan re-derives the
// commitment from the decrypted denomination index and REJECTS the output if
// the on-chain commitment differs — a recipient can never be paid with a
// commitment that does not open to a table denomination it knows.
std::optional<PqOwnedHiddenOutput> scanPqHiddenOutput(
    const PqScanKeys& keys, const Hash256& inputsHash,
    const PqCtScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t subaddrIndexT = 0);

// T-window scan (deposit wallets): decapsulates once, tries T in [0, maxT).
std::optional<PqOwnedHiddenOutput> scanPqHiddenOutputTWindow(
    const PqScanKeys& keys, const Hash256& inputsHash,
    const PqCtScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t maxT);

// Aggregated scan (exchange / AggregatedMultikey deposit wallets): many
// deposit addresses share ONE view key with distinct ML-DSA spend keys.
// Decapsulates once; iterates T = 0..spendPubs.size()-1 checking
// spend binding against spendPubs[T] — the hidden-output mirror of
// scanPqOutputAggregate (PqScan.h), same silent-failure discipline.
struct PqCtAggregateOwned {
  PqOwnedHiddenOutput record;
  std::size_t         spendPubIndex = 0;
};
std::optional<PqCtAggregateOwned> scanPqHiddenOutputAggregate(
    const KemSecretKey& viewSk, const std::vector<DsaPublicKey>& spendPubs,
    const Hash256& inputsHash, const PqCtScanOutput& out,
    const std::vector<uint64_t>& denominations);

// --- Denomination-membership proof (per hidden output) -----------------------
// Serialized log-N Groth-Kohlweiss proof that `valueCommit` commits to some
// entry of `denominations`. `context` MUST bind the surrounding transaction
// (v2 signing digest || LE32(outputIndex)) so proofs cannot be replayed.
// Returns empty on malformed inputs.
std::vector<uint8_t> proveCtMembership(const std::vector<uint8_t>& valueCommit,
                                       const std::vector<uint64_t>& denominations,
                                       std::size_t denomIdx,
                                       const Lattice::Randomness& r,
                                       const std::vector<uint8_t>& context,
                                       const std::array<uint8_t, 32>& rngSeed);

// Parse (exact size, canonical bytes) + verify. False on any failure.
bool verifyCtMembership(const std::vector<uint8_t>& valueCommit,
                        const std::vector<uint64_t>& denominations,
                        const std::vector<uint8_t>& proofBytes,
                        const std::vector<uint8_t>& context);

// --- Balance proof (per transaction) -----------------------------------------
// Statement: sum(hidden in commits) + publicValue(plainInSum)
//          - sum(hidden out commits) - publicValue(plainOutSum + fee)
// commits to zero. Plain (transparent) amounts and the explicit public fee
// fold in as zero-randomness public-value terms — this is what shield,
// unshield, and the plain coinbase ride on.
struct CtBalanceStatement {
  std::vector<std::vector<uint8_t>> hiddenInCommits;   // serialized, 7680 each
  std::vector<std::vector<uint8_t>> hiddenOutCommits;  // serialized, 7680 each
  uint64_t plainInSum = 0;
  uint64_t plainOutSum = 0;
  uint64_t fee = 0;
};

// rIns/rOuts: openings of the hidden in/out commitments, same order. Witness
// norm bound (statement parameter) = kEta * (hiddenIns + hiddenOuts).
// `context` MUST bind the v2 signing digest. Returns empty on malformed input.
std::vector<uint8_t> proveCtBalance(const CtBalanceStatement& st,
                                    const std::vector<Lattice::Randomness>& rIns,
                                    const std::vector<Lattice::Randomness>& rOuts,
                                    const std::vector<uint8_t>& context,
                                    const std::array<uint8_t, 32>& rngSeed);

bool verifyCtBalance(const CtBalanceStatement& st,
                     const std::vector<uint8_t>& proofBytes,
                     const std::vector<uint8_t>& context);

// --- v2 signing digest --------------------------------------------------------
// Extends the Phase-1 digest (PqDerive.h txSigningDigest) with typed outputs,
// the value-commitment ROOT for hidden outputs (statement binding — proofs are
// witness data bound to this digest via their Fiat-Shamir context, not signed),
// and the EXPLICIT public fee, under a new domain tag.
struct CtDigestOutput {
  // Signing-digest discriminator (NOT the wire variant tag). This is an internal
  // constant of the v2 signing-digest domain: 0x10 plain, 0x11 hidden. It is
  // deliberately independent of the on-wire output tag (PqOutput 0x10,
  // CoinbaseOutput 0x11, PqHiddenOutput 0x12) — the digest only needs plain vs
  // hidden to be distinct, and both the builder and verifier set it by hand.
  uint8_t                 type = 0x10;  // digest domain: 0x10 plain | 0x11 hidden
  uint64_t                amount = 0;   // plain value; MUST be 0 for hidden
  uint64_t                unlockHeight = 0;
  KemCiphertext           kemCt{};
  std::vector<uint8_t>    encPayload;   // 56 (plain) or 57 (hidden)
  Hash256                 spendCommit{};
  Hash256                 valueCommitRoot{};  // hashed only for hidden (digest type 0x11)
};

struct UnsignedTxV2 {
  uint8_t                     version = 2;  // TRANSACTION_VERSION_2
  uint8_t                     txType = 1;   // TX_PQ
  uint64_t                    unlockHeight = 0;
  std::vector<DigestInput>    inputs;
  std::vector<CtDigestOutput> outputs;
  std::vector<uint8_t>        extra;
  uint64_t                    fee = 0;
};

Hash256 ctTxSigningDigest(const UnsignedTxV2& tx) noexcept;

// Fiat-Shamir contexts for the transaction proofs, derived from the digest.
std::vector<uint8_t> ctBalanceContext(const Hash256& signingDigest);
std::vector<uint8_t> ctMembershipContext(const Hash256& signingDigest,
                                         uint32_t outputIndex);

}  // namespace CryptoPQ
