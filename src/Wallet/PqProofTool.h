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

#include <string>
#include <vector>

#include "CryptoNote.h"
#include "crypto_pq/PqTxProof.h"

// Front-end adapter for PQ transaction proofs (docs/PQ-TX-PROOFS.md). Bridges the
// wire Transaction / bech32m address strings to the pure CryptoPQ::PqTxProof core so
// that every consumer — simplewallet, walletd, the daemon verify RPC, the explorer —
// shares one implementation.
//
// Split of duties:
//   * PROVE  (needs the wallet seed): pqDeriveTxSecretKey, pqMakePaymentProof.
//   * VERIFY (public, no secrets):     pqCheckTxKey, pqCheckPaymentProof — these run
//     anywhere that holds the transaction (notably the daemon, which the explorer
//     calls), with only the tx + address + the payer-supplied key/proof.

namespace CryptoNote {

// Every PQ output of `tx`, as the verifier core consumes them. outputIndex is the
// output's position within tx.outputs (the same index the builder derived from).
// Non-PQ outputs (coinbase) are skipped.
std::vector<CryptoPQ::ProofOutput> pqProofOutputs(const Transaction& tx);

// Result of a verification: how much the target address received in `tx`.
struct PqCheckResult {
  bool                  ok = false;      // input parsed and verification ran
  uint64_t              amount = 0;      // total received by the address (0 if none)
  std::vector<uint32_t> outputIndices;   // which outputs matched
  std::string           error;           // non-empty iff !ok (bad key/proof/address/tx)
};

// §5.B — verify a transaction secret key (64-hex `r`) against `address`.
PqCheckResult pqCheckTxKey(const Transaction& tx, const std::string& txKeyHex,
                          const std::string& address, bool testnet);

// §5.C — verify a base58 payment proof against `address`.
PqCheckResult pqCheckPaymentProof(const Transaction& tx, const std::string& proofBase58,
                                 const std::string& address, bool testnet);

// PROVE side (payer). r is recoverable from (seed, tx) with no stored state.
CryptoPQ::TxSecretKey pqDeriveTxSecretKey(const CryptoPQ::SeedMaster& seed,
                                         const Transaction& tx);

// Result of building a payment proof for one output paying an address.
struct PqMakeProofResult {
  bool        ok = false;
  std::string encoded;        // base58 payment proof (empty on failure)
  uint32_t    outputIndex = 0;
  uint64_t    amount = 0;
  std::string error;
};

// Build a base58 payment proof for the first output of `tx` that pays `address`,
// using the payer's seed. ok=false with error if no output pays that address.
PqMakeProofResult pqMakePaymentProof(const CryptoPQ::SeedMaster& seed, const Transaction& tx,
                                    const std::string& address, bool testnet);

// Same, but against a recipient's raw keys (no address parse). Used by the send path,
// which already holds the resolved recipient keys — and works for account-number and
// H-I-T-C subaddress payments, where the typed recipient is not a plain address.
PqMakeProofResult pqMakePaymentProof(const CryptoPQ::SeedMaster& seed, const Transaction& tx,
                                    const CryptoPQ::KemPublicKey& recipientViewPub,
                                    const CryptoPQ::DsaPublicKey& recipientSpendPub);

// As above, but the caller already holds the per-tx secret key r (e.g. the send path,
// which gets it back from transfer). Avoids re-deriving from the seed. NOTE: a
// distinct name is required — TxSecretKey and SeedMaster are both 32-byte arrays, so
// an overload could not tell "r" from "seed".
PqMakeProofResult pqMakePaymentProofFromTxKey(const CryptoPQ::TxSecretKey& r, const Transaction& tx,
                                             const CryptoPQ::KemPublicKey& recipientViewPub,
                                             const CryptoPQ::DsaPublicKey& recipientSpendPub);

}  // namespace CryptoNote
