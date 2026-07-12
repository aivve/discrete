// Copyright (c) 2026, The Karbo developers
//
// This file is part of Karbo.
//
// Karbo is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Karbo is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Karbo.  If not, see <http://www.gnu.org/licenses/>.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "PqHash.h"    // Hash256, hkdf_sha3_256
#include "PqKem.h"     // KemPublicKey, KemSecretKey, KemCiphertext, KemShared
#include "PqDsa.h"     // DsaPublicKey
#include "PqDerive.h"  // Rho, spendCommit, outContext
#include "PqSeed.h"    // SeedMaster

// Post-transaction proofs for the Discrete PQ transaction family (TX_PQ, Phase 1
// transparent outputs). Reproduces Karbo's "prove payment" tool: a payer can prove
// a tx paid an address (tx secret key / payment proof), a payee can prove receipt
// (view key / payment proof), without moving funds. Full rationale, soundness, and
// privacy analysis: docs/PQ-TX-PROOFS.md.
//
// WALLET/TOOLING ONLY. None of these derivations change an on-chain byte and none is
// consensus-critical — but independent verifiers (the block explorer) must reproduce
// them exactly, so they are KAT-pinned like the consensus derivations. Do NOT change
// a domain string, byte order, or the serialized proof layout once shipped.
//
// LAYERING: this unit knows nothing about the transaction wire types. Callers adapt
// a CryptoNote::Transaction into ProofOutput and a PqAddress into (viewPub, spendPub)
// in the wallet/front-end layer.

namespace CryptoPQ {

// --- Domain-separation tags (proof layer; distinct from every PqDerive tag) ----
constexpr char kDomainTxKeyRoot[] = "discrete-pq-txkey-root-v1";  // r     <- seed_master ‖ inputs_hash
constexpr char kDomainTxKeyKem[]  = "discrete-pq-txkey-kem-v1";   // m_j   <- r ‖ LE32(j)
constexpr char kDomainTxKeyRho[]  = "discrete-pq-txkey-rho-v1";   // rho_j <- r ‖ LE32(j)

// The per-transaction secret key ("r"), analogous to a CryptoNote deterministic tx
// key. Revealing it proves authorship of the whole tx and lets a verifier compute
// each output's recipient + amount. One-way HKDF leaf: it discloses neither the
// master seed nor any other tx's key.
using TxSecretKey = std::array<uint8_t, 32>;

// The 32-byte ML-KEM encapsulation seed ("m_j") handed to kem_encaps_derand for one
// output. (kem_encaps_derand expands it through a SHA3 stream, so this is the "seed",
// not FIPS 203 raw coins — build and verify both go through kem_encaps_derand, so it
// is self-consistent and KAT-pinned.)
using KemMessage = std::array<uint8_t, 32>;

// ---------------------------------------------------------------------------
// §4 Foundational deterministic derivations. The send path uses these so every
// output this wallet builds is later provable with ZERO persisted state.
// ---------------------------------------------------------------------------

// r = HKDF-SHA3-256(seed_master, "discrete-pq-txkey-root-v1" ‖ inputs_hash).
// inputs_hash is pqTransactionInputsHash(tx); it is 1:1 with a confirmed tx, so r is
// recoverable for any past send from (seed_master, on-chain tx) alone.
TxSecretKey deriveTxSecretKey(const SeedMaster& seedMaster,
                             const Hash256& inputsHash) noexcept;

// m_j = HKDF-SHA3-256(r, "discrete-pq-txkey-kem-v1" ‖ LE32(outputIndex)).
// Feed to kem_encaps_derand(view_pub, m_j) on the send path.
KemMessage txOutputKemMessage(const TxSecretKey& r, uint32_t outputIndex) noexcept;

// rho_j = HKDF-SHA3-256(r, "discrete-pq-txkey-rho-v1" ‖ LE32(outputIndex)).
// Replaces the CSPRNG rho in PqOutputBuilder; delivered on-chain in enc_payload.
Rho txOutputRho(const TxSecretKey& r, uint32_t outputIndex) noexcept;

// ---------------------------------------------------------------------------
// Verifier-facing view of one on-chain PqOutput (the fields a proof consumes).
// The amount is the plaintext TransactionOutput.amount (transparent in Phase 1).
// outputIndex is the output's position within tx.outputs (the derivation index).
// ---------------------------------------------------------------------------
struct ProofOutput {
  uint32_t      outputIndex = 0;
  uint64_t      amount = 0;
  KemCiphertext kemCt{};        // 1088
  Hash256       spendCommit{};  // 32
};

// ---------------------------------------------------------------------------
// §5.B Transaction secret key — payer proves the whole tx to a target address.
// ---------------------------------------------------------------------------
struct AddressReceipt {
  uint64_t total = 0;                                  // sum of matched output amounts
  std::vector<std::pair<uint32_t, uint64_t>> outputs;  // (outputIndex, amount) per match
};

// For each output: recompute (ct',ss') = kem_encaps_derand(viewPub, m_j(r)) and check
// ct' == kemCt_j (addressed to X's view key) AND spendCommit_j == SHA3(spendPub,
// rho_j(r)) (pays X's spend key). Both checks are subaddress-index independent.
// Returns the matched outputs and their summed amount. Soundness: forging a match
// requires an ML-KEM ciphertext collision AND a SHA3 preimage (docs §5.B).
// (inputs_hash is not a parameter: it is already folded into r, and the verifier is
// GIVEN r rather than deriving it, so re-supplying it would be inert.)
AddressReceipt checkTxKey(const TxSecretKey& r,
                         const std::vector<ProofOutput>& outputs,
                         const KemPublicKey& addrViewPub,
                         const DsaPublicKey& addrSpendPub);

// ---------------------------------------------------------------------------
// §5.C Payment proof — minimal single-output proof. Reveals only rho_j.
// ---------------------------------------------------------------------------
struct PaymentProof {
  uint32_t outputIndex = 0;
  Rho      rho{};
};

// Payer builds the proof for output j by re-deriving rho_j from the tx key.
PaymentProof makePaymentProofFromTxKey(const TxSecretKey& r, uint32_t outputIndex);

// Payee builds the proof from the rho their wallet already stored while scanning
// (PqOwnedOutput.rho) — works for any received output, no protocol change.
PaymentProof makePaymentProofFromReceived(uint32_t outputIndex, const Rho& rho);

// Verify: spendCommit == SHA3(spend-commit ‖ addrSpendPub ‖ proof.rho) for the output
// at proof.outputIndex. On success returns the output's on-chain amount; nullopt if
// the proof does not name an output, or does not pay the address. The prover cannot
// lie about the recipient (SHA3 second-preimage) nor overstate the amount (on-chain).
std::optional<uint64_t> checkPaymentProof(const PaymentProof& proof,
                                         const std::vector<ProofOutput>& outputs,
                                         const DsaPublicKey& addrSpendPub);

// ---------------------------------------------------------------------------
// Serialization. The tx secret key is 32 bytes -> hex (small; §encoding choice).
// A payment proof is a checksummed, tagged base58 blob (Tools::Base58::encode_addr):
//   blob = version(0x01) ‖ LE32(outputIndex) ‖ rho(32)   (37 bytes) under kProofTag.
// ---------------------------------------------------------------------------
constexpr uint64_t kPaymentProofBase58Tag = 0x504431;  // "PD1" bytes; stable prefix
constexpr uint8_t  kPaymentProofVersion    = 0x01;

std::string txSecretKeyToHex(const TxSecretKey& r);
bool        txSecretKeyFromHex(const std::string& hex, TxSecretKey& r);

std::string encodePaymentProof(const PaymentProof& proof);
bool        decodePaymentProof(const std::string& encoded, PaymentProof& proof);

}  // namespace CryptoPQ
