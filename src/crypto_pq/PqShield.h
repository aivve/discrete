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

// Phase 3 shielded-coin (untraceable-spend) crypto.
//
// *** DRAFT — no transaction version carries these objects yet. *** Design
// contract: docs/PQ-PHASE3-UNTRACEABILITY.md. Parameters remain provisional
// per the gating list in docs/PQ-PHASE2-CRYPTO-GROUNDWORK.md.
//
// Model: a shielded coin is a PAIR of commitments stored by consensus in
// append order:
//   leaf  = Com(poly(s); rLeaf)   — s the coin's 32-byte serial secret
//   value = Com(v; rValue)        — one canonical denomination, as in Phase 2
// A spend names NO outpoint. It reveals s, presents a fresh pseudo-commitment
// cPseudo = Com(v; rPseudo), and proves with ONE pair one-out-of-many proof
// (LatticeLogOneOutOfMany::proveLogPair) that for some hidden index j in the
// pool window:
//   leaf_j − publicPolyCommitment(poly(s))  opens to zero   (serial leg), and
//   value_j − cPseudo                       opens to zero   (value leg).
// The revealed serial is the opened leaf message itself, so serial-to-coin
// binding is structural (no separate image equation to get wrong — the BTX
// C-002 forgeable-nullifier class cannot be expressed). cPseudo then feeds the
// UNCHANGED Phase 2 balance proof as one more hidden input, and the spent
// marker serialFromSecret(s) joins the unified spent_keys set under the
// reserved "discrete-pq-serial-v1" domain.
//
// SELF-SHIELD LAUNCH SCOPE (consequence of the ownership-fix lesson,
// docs/PQ-OWNERSHIP-FIX.md): every per-coin secret here derives from the KEM
// shared secret, so the CREATOR of a shielded output knows the full opening —
// and in a signature-less tier, knowing the opening IS spend authority. A
// shielded output is therefore safe only when creator == owner: wallets shield
// their OWN coins (the fungibility mixer flow: shield → in-pool hops →
// unshield). Third-party in-pool payments need a recipient-supplied fresh
// shield key (out-of-band invoice flow) — deferred; the doc records the
// analysis. Nothing in consensus distinguishes the cases: creating a leaf for
// someone else is exactly as unsafe as handing them your spend key, and
// exactly as unenforceable.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "PqCt.h"
#include "lattice/ShieldedSerial.h"

namespace CryptoPQ {

// --- Parameters ----------------------------------------------------------------
// Launch pool-window bound N = 64 (k = 6). Sized by the aggregate-leg norm
// envelope maskGamma < q/4: at k = 6 the value leg's witness bound 2 gives
// B* = kKappa^6·2 + Σ kKappa^i ≈ 2^28.5, maskGamma ≈ 2^45.1 < 2^45.86 — in;
// k = 7 is out for ANY witness bound. Larger windows ride the β-ary
// generalization documented in LatticeLogOneOutOfMany.h, not this constant.
constexpr std::size_t PQ_SHIELD_MAX_WINDOW = 64;

// Witness norm bounds of the two proof legs (statement parameters).
constexpr uint64_t PQ_SHIELD_LEAF_WITNESS_BOUND  = Lattice::kEta;      // rLeaf
constexpr uint64_t PQ_SHIELD_VALUE_WITNESS_BOUND = 2 * Lattice::kEta;  // rValue − rPseudo

// --- Domain-separation tags (draft; join the no-collision set when frozen) ------
// s = SHA3-256(tag ‖ ss ‖ outContext) — per-coin serial secret. ss-derived like
// rho/blindSeed so a seed-restored wallet recovers it by decapsulation; safe
// under the self-shield scope above.
constexpr char kDomainShieldSerialSecret[] = "discrete-pq-shield-serial-secret-v1";
// leafSeed = SHA3-256(tag ‖ ss ‖ outContext); rLeaf expands from it.
constexpr char kDomainShieldLeafMask[]     = "discrete-pq-shield-leaf-mask-v1";
// AEAD aad root binding BOTH on-chain commitments to the payload.
constexpr char kDomainShieldCommitRoot[]   = "discrete-pq-shield-commit-root-v1";

// --- Per-output derivations ------------------------------------------------------
Lattice::SerialSecret shieldSerialSecret(const KemShared& ss,
                                         const Hash256& outContext) noexcept;
Hash256 shieldLeafSeed(const KemShared& ss, const Hash256& outContext) noexcept;
Lattice::Randomness shieldLeafRandomness(const Hash256& leafSeed) noexcept;
// SHA3-256(kDomainShieldCommitRoot ‖ leafCommit ‖ valueCommit).
Hash256 shieldCommitRoot(const std::vector<uint8_t>& leafCommit,
                         const std::vector<uint8_t>& valueCommit) noexcept;

// --- Sender == owner: build one shielded output -----------------------------------
struct PqBuiltShieldedOutput {
  // Wire fields.
  KemCiphertext        kemCt;        // 1088
  std::vector<uint8_t> encPayload;   // 57 (same layout as the hidden tier)
  std::vector<uint8_t> leafCommit;   // 6144
  std::vector<uint8_t> valueCommit;  // 6144

  // Owner hints (never serialized).
  Hash256               outContext;
  Rho                   rho;
  Hash256               blindSeed;  // opens valueCommit via ctRandomness
  Hash256               leafSeed;   // opens leafCommit via shieldLeafRandomness
  Lattice::SerialSecret serial{};
  uint8_t               denomIdx = 0;
  uint64_t              value = 0;
};

// Deterministic core (tests/KAT); `value` must equal denominations[denomIdx]
// of the table the creation membership proof runs against.
PqBuiltShieldedOutput buildPqShieldedOutput(const KemCiphertext& kemCt,
                                            const KemShared& ss,
                                            const Hash256& inputsHash,
                                            uint32_t outputIndex,
                                            uint8_t denomIdx,
                                            uint64_t value,
                                            const Rho& rho,
                                            uint64_t subaddrIndexT = 0);

// Full path: encapsulate to the OWN view key and draw rho from the CSPRNG.
PqBuiltShieldedOutput buildPqShieldedOutput(const KemPublicKey& ownViewPub,
                                            const Hash256& inputsHash,
                                            uint32_t outputIndex,
                                            uint8_t denomIdx,
                                            uint64_t value,
                                            uint64_t subaddrIndexT = 0);

// --- Owner: scan one shielded output ----------------------------------------------
struct PqShieldScanOutput {
  uint32_t             outputIndex = 0;
  KemCiphertext        kemCt{};
  std::vector<uint8_t> encPayload;   // 57
  std::vector<uint8_t> leafCommit;   // 6144
  std::vector<uint8_t> valueCommit;  // 6144
};

struct PqOwnedShieldedCoin {
  uint32_t outputIndex = 0;
  uint64_t amount = 0;
  uint8_t  denomIdx = 0;
  uint64_t subaddrIndexT = 0;
  Rho      rho{};
  Hash256  outContext{};
  Hash256  blindSeed{};
  Hash256  leafSeed{};
  Lattice::SerialSecret serial{};  // spent marker = serialFromSecret(serial)
};

// Garbage-output discipline as everywhere: "not mine" and "tampered" are both
// nullopt. The scan re-derives BOTH commitments and rejects on any mismatch —
// an owner never records a coin it could not later spend.
std::optional<PqOwnedShieldedCoin> scanPqShieldedOutput(
    const KemSecretKey& viewSk, const Hash256& inputsHash,
    const PqShieldScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t subaddrIndexT = 0);

// T-window scan (deposit wallets): decapsulates once, tries T in [0, maxT).
std::optional<PqOwnedShieldedCoin> scanPqShieldedOutputTWindow(
    const KemSecretKey& viewSk, const Hash256& inputsHash,
    const PqShieldScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t maxT);

// --- Spend --------------------------------------------------------------------------
// The pool window: consensus-ordered coin records, leaves[i] paired with
// values[i]. The pairing is part of consensus state, which is what binds a
// coin's value to its serial leaf (both legs of the proof run over the SAME
// hidden index).
struct PqShieldWindow {
  std::vector<std::vector<uint8_t>> leaves;
  std::vector<std::vector<uint8_t>> values;
};

struct PqShieldSpendProof {
  Lattice::SerialSecret serial{};   // revealed (32 B); spent marker derives from it
  std::vector<uint8_t>  cPseudo;    // 6144; feeds the balance statement as a hidden input
  std::vector<uint8_t>  proof;      // serialized pair proof (layout fixed by window k)
  Lattice::Randomness   rPseudo{};  // NEVER serialized: the balance-proof opening
};

// Prove a spend of window position `windowIndex`. `context` MUST bind the
// surrounding transaction (v3 signing digest ‖ input index) plus the consensus
// window identifier; serial and cPseudo are appended to it internally, and the
// full statement set is Fiat-Shamir-bound by the proof itself. Nullopt on
// malformed input (bad window shapes, opening mismatch, window over cap).
// `rngSeed` MUST be fresh/secret per proof in production.
std::optional<PqShieldSpendProof> provePqShieldSpend(
    const PqShieldWindow& window, std::size_t windowIndex,
    const PqOwnedShieldedCoin& coin, const std::vector<uint8_t>& context,
    const std::array<uint8_t, 32>& rngSeed);

bool verifyPqShieldSpend(const PqShieldWindow& window,
                         const Lattice::SerialSecret& serial,
                         const std::vector<uint8_t>& cPseudo,
                         const std::vector<uint8_t>& proofBytes,
                         const std::vector<uint8_t>& context);

// Exact serialized spend-proof size for a window of `windowCount` coins
// (consensus size caps; parse enforces it exactly).
std::size_t pqShieldSpendProofSize(std::size_t windowCount);

// Levels k for a window of n coins (ceil(log2), min 1) — mirrors
// ctMembershipLevels; exposed for tests and the consensus layer.
std::size_t shieldWindowLevels(std::size_t n);

}  // namespace CryptoPQ
