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

#include "PqProofTool.h"

#include <cstring>

#include <boost/variant/get.hpp>

#include "PqAddress.h"
#include "PqTransactionBuilder.h"  // pqTransactionInputsHash

namespace CryptoNote {

namespace {

// Decode a bech32m PQ address into its ML-KEM view key and ML-DSA spend key.
bool decodeAddress(const std::string& address, bool testnet,
                   CryptoPQ::KemPublicKey& viewPub, CryptoPQ::DsaPublicKey& spendPub) {
  PqAddress a;
  if (!decodePqAddress(address, testnet, a)) return false;
  std::memcpy(viewPub.data(), a.viewPub.data(), viewPub.size());
  std::memcpy(spendPub.data(), a.spendPub.data(), spendPub.size());
  return true;
}

}  // namespace

std::vector<CryptoPQ::ProofOutput> pqProofOutputs(const Transaction& tx) {
  std::vector<CryptoPQ::ProofOutput> outs;
  outs.reserve(tx.outputs.size());
  for (std::size_t i = 0; i < tx.outputs.size(); ++i) {
    if (tx.outputs[i].target.type() != typeid(PqOutput)) continue;  // skip coinbase etc.
    const PqOutput& po = boost::get<PqOutput>(tx.outputs[i].target);
    if (po.kemCt.size() != CryptoPQ::kKemCiphertextBytes) continue;  // malformed; not provable

    CryptoPQ::ProofOutput o;
    o.outputIndex = static_cast<uint32_t>(i);
    o.amount = tx.outputs[i].amount;
    std::memcpy(o.kemCt.data(), po.kemCt.data(), o.kemCt.size());
    std::memcpy(o.spendCommit.data(), po.spendCommit.data, o.spendCommit.size());
    outs.push_back(o);
  }
  return outs;
}

PqCheckResult pqCheckTxKey(const Transaction& tx, const std::string& txKeyHex,
                          const std::string& address, bool testnet) {
  PqCheckResult res;
  CryptoPQ::TxSecretKey r;
  if (!CryptoPQ::txSecretKeyFromHex(txKeyHex, r)) {
    res.error = "malformed transaction secret key (expected 64 hex characters)";
    return res;
  }
  CryptoPQ::KemPublicKey viewPub;
  CryptoPQ::DsaPublicKey spendPub;
  if (!decodeAddress(address, testnet, viewPub, spendPub)) {
    res.error = "invalid address";
    return res;
  }
  CryptoPQ::AddressReceipt r2 =
      CryptoPQ::checkTxKey(r, pqProofOutputs(tx), viewPub, spendPub);
  res.ok = true;
  res.amount = r2.total;
  for (const auto& m : r2.outputs) res.outputIndices.push_back(m.first);
  return res;
}

PqCheckResult pqCheckPaymentProof(const Transaction& tx, const std::string& proofBase58,
                                 const std::string& address, bool testnet) {
  PqCheckResult res;
  CryptoPQ::PaymentProof proof;
  if (!CryptoPQ::decodePaymentProof(proofBase58, proof)) {
    res.error = "malformed payment proof";
    return res;
  }
  CryptoPQ::KemPublicKey viewPub;
  CryptoPQ::DsaPublicKey spendPub;
  if (!decodeAddress(address, testnet, viewPub, spendPub)) {
    res.error = "invalid address";
    return res;
  }
  std::optional<uint64_t> amount =
      CryptoPQ::checkPaymentProof(proof, pqProofOutputs(tx), spendPub);
  res.ok = true;
  if (amount) {
    res.amount = *amount;
    res.outputIndices.push_back(proof.outputIndex);
  }
  return res;
}

CryptoPQ::TxSecretKey pqDeriveTxSecretKey(const CryptoPQ::SeedMaster& seed,
                                         const Transaction& tx) {
  CryptoPQ::Hash256 ih = pqTransactionInputsHash(tx);
  return CryptoPQ::deriveTxSecretKey(seed, ih);
}

PqMakeProofResult pqMakePaymentProofFromTxKey(const CryptoPQ::TxSecretKey& r, const Transaction& tx,
                                             const CryptoPQ::KemPublicKey& recipientViewPub,
                                             const CryptoPQ::DsaPublicKey& recipientSpendPub) {
  PqMakeProofResult res;
  // Find the first output that pays this recipient (verify via the tx key so the proof
  // is only emitted for an output r actually built and addressed to them).
  CryptoPQ::AddressReceipt receipt =
      CryptoPQ::checkTxKey(r, pqProofOutputs(tx), recipientViewPub, recipientSpendPub);
  if (receipt.outputs.empty()) {
    res.error = "this transaction has no output paying that recipient (or it was not sent by this wallet)";
    return res;
  }
  const uint32_t idx = receipt.outputs.front().first;
  CryptoPQ::PaymentProof proof = CryptoPQ::makePaymentProofFromTxKey(r, idx);
  res.ok = true;
  res.encoded = CryptoPQ::encodePaymentProof(proof);
  res.outputIndex = idx;
  res.amount = receipt.outputs.front().second;
  return res;
}

PqMakeProofResult pqMakePaymentProof(const CryptoPQ::SeedMaster& seed, const Transaction& tx,
                                    const CryptoPQ::KemPublicKey& recipientViewPub,
                                    const CryptoPQ::DsaPublicKey& recipientSpendPub) {
  return pqMakePaymentProofFromTxKey(pqDeriveTxSecretKey(seed, tx), tx,
                                     recipientViewPub, recipientSpendPub);
}

PqMakeProofResult pqMakePaymentProof(const CryptoPQ::SeedMaster& seed, const Transaction& tx,
                                    const std::string& address, bool testnet) {
  CryptoPQ::KemPublicKey viewPub;
  CryptoPQ::DsaPublicKey spendPub;
  if (!decodeAddress(address, testnet, viewPub, spendPub)) {
    PqMakeProofResult res;
    res.error = "invalid address";
    return res;
  }
  return pqMakePaymentProof(seed, tx, viewPub, spendPub);
}

}  // namespace CryptoNote
