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

#include "PqTransactionBuilder.h"

#include <cstring>
#include <stdexcept>
#include <utility>

#include "CryptoNoteConfig.h"
#include "Denominations.h"
#include "PqTxType.h"
#include "crypto/crypto.h"
#include "CryptoNoteCore/PqValidation.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/TransactionExtra.h"
#include "crypto_pq/PqCt.h"
#include "crypto_pq/PqOutputBuilder.h"
#include "crypto_pq/PqRandom.h"
#include "crypto/crypto-util.h"

namespace CryptoNote {

PqTransactionBuildResult::~PqTransactionBuildResult() { clearWitnesses(); }

PqTransactionBuildResult::PqTransactionBuildResult(PqTransactionBuildResult&& other) noexcept
    : tx(std::move(other.tx)), outputRhos(std::move(other.outputRhos)) {}

PqTransactionBuildResult& PqTransactionBuildResult::operator=(
    PqTransactionBuildResult&& other) noexcept {
  if (this != &other) {
    clearWitnesses();
    tx = std::move(other.tx);
    outputRhos = std::move(other.outputRhos);
  }
  return *this;
}

void PqTransactionBuildResult::clearWitnesses() noexcept {
  if (!outputRhos.empty()) {
    sodium_memzero(outputRhos.data(),
                   outputRhos.size() * sizeof(outputRhos.front()));
    outputRhos.clear();
  }
}

CryptoPQ::Hash256 pqTransactionInputsHash(const TransactionPrefix& tx) {
  std::vector<CryptoPQ::InputRef> refs;
  refs.reserve(tx.inputs.size());
  for (const auto& input : tx.inputs) {
    if (input.type() == typeid(PqInput)) {
      const PqInput& in = boost::get<PqInput>(input);
      CryptoPQ::InputRef ref{};
      std::memcpy(ref.prevTxid.data(), in.prevTxid.data, 32);
      ref.prevOutIndex = in.prevOutIndex;
      refs.push_back(ref);
    } else if (input.type() == typeid(BaseInput)) {
      // Coinbase: no prior outpoints — inputsHash is zeros, matching constructMinerTxPq.
    } else {
      throw std::runtime_error("pqTransactionInputsHash: unsupported input type");
    }
  }
  if (refs.empty()) {
    return CryptoPQ::Hash256{};  // coinbase convention: zeros
  }
  return CryptoPQ::inputsHash(refs);
}

PqTransactionBuildResult buildPqTransactionWithProof(
    const std::vector<PqSpendInput>& inputs,
    const std::vector<PqSendOutput>& outputs,
    const std::vector<PqInputAuth>& inputAuth,
    uint64_t unlockHeight,
    const std::vector<uint8_t>& extra) {
  if (inputs.empty()) {
    throw std::runtime_error("buildPqTransaction: no inputs");
  }
  if (outputs.empty()) {
    throw std::runtime_error("buildPqTransaction: no outputs");
  }
  if (unlockHeight != 0) {
    throw std::runtime_error("buildPqTransaction: tx-level unlockHeight is not supported for TX_PQ");
  }
  if (inputAuth.size() != inputs.size()) {
    throw std::runtime_error("buildPqTransaction: input auth count mismatch");
  }
  if (inputs.size() > parameters::MAX_PQ_INPUTS_PER_TX) {
    throw std::runtime_error("buildPqTransaction: too many inputs");
  }
  if (outputs.size() > parameters::MAX_PQ_OUTPUTS_PER_TX) {
    throw std::runtime_error("buildPqTransaction: too many outputs");
  }

  PqTransactionBuildResult result;
  Transaction& tx = result.tx;
  tx.version = TRANSACTION_VERSION_1;
  tx.txType = TX_PQ;
  tx.unlockHeight = unlockHeight;
  tx.extra = extra;  // authorized below (set before the signing digest)

  // Inputs (unsigned for now): reveal the spend pubkey that authorizes THIS input and
  // the per-output rho. spend_commit(inputAuth[i].spendPub, rho) must match the
  // referenced output's commitment — true because this wallet owns the output and
  // supplies the key its bucket committed to (primary, or a per-deposit key).
  tx.inputs.reserve(inputs.size());
  uint64_t sumIn = 0;
  for (size_t i = 0; i < inputs.size(); ++i) {
    const PqSpendInput& si = inputs[i];
    if (si.hidden) {
      throw std::runtime_error("buildPqTransaction: hidden input requires buildPqTransactionV2");
    }
    PqInput in;
    in.prevTxid = si.prevTxid;
    in.prevOutIndex = si.prevOutIndex;
    in.authPub.assign(inputAuth[i].spendPub.begin(), inputAuth[i].spendPub.end());
    in.rhoReveal.assign(si.rho.begin(), si.rho.end());
    tx.inputs.push_back(std::move(in));
    if (sumIn + si.amount < sumIn) {
      throw std::runtime_error("buildPqTransaction: input amount overflow");
    }
    sumIn += si.amount;
  }

  // inputsHash binds the canonical input order; the same value seeds every
  // output's out_context (the receiver recomputes it identically).
  CryptoPQ::Hash256 ih = pqTransactionInputsHash(tx);

  // Outputs: out_context uses the output's index within tx.outputs (the same
  // index the receiver scans by), so build in order.
  tx.outputs.reserve(outputs.size());
  result.outputRhos.reserve(outputs.size());
  uint64_t sumOut = 0;
  for (size_t i = 0; i < outputs.size(); ++i) {
    const PqSendOutput& so = outputs[i];
    CryptoPQ::PqBuiltOutput built = CryptoPQ::buildPqOutput(
        so.recipientViewPub, so.recipientSpendPub, ih,
        static_cast<uint32_t>(i), so.amount, so.subaddrIndexT);

    PqOutput po;
    po.kemCt.assign(built.kemCt.begin(), built.kemCt.end());
    po.encPayload = built.encPayload;
    std::memcpy(po.spendCommit.data, built.spendCommit.data(), 32);

    TransactionOutput out;
    out.amount = so.amount;
    out.unlockHeight = so.unlockHeight;  // per-output spend lock (0 for change)
    out.target = std::move(po);
    tx.outputs.push_back(std::move(out));
    result.outputRhos.push_back(built.rho);

    if (sumOut + so.amount < sumOut) {
      throw std::runtime_error("buildPqTransaction: output amount overflow");
    }
    sumOut += so.amount;
  }

  if (sumIn < sumOut) {
    throw std::runtime_error("buildPqTransaction: outputs exceed inputs");
  }
  const uint64_t fee = sumIn - sumOut;

  // Sign every input over the canonical digest with ITS authorizing secret key; sigs
  // go to Transaction.pqSignatures. Consensus verifies sig[i] against in[i].authPub.
  CryptoPQ::Hash256 digest = pqSigningDigest(tx, fee);
  tx.pqSignatures.resize(tx.inputs.size());
  for (size_t i = 0; i < tx.inputs.size(); ++i)
    tx.pqSignatures[i] = CryptoPQ::dsa_sign(inputAuth[i].spendSk, digest.data(), digest.size());

  return result;
}

Transaction buildPqTransaction(const std::vector<PqSpendInput>& inputs,
                               const std::vector<PqSendOutput>& outputs,
                               const std::vector<PqInputAuth>& inputAuth,
                               uint64_t unlockHeight,
                               const std::vector<uint8_t>& extra) {
  PqTransactionBuildResult result = buildPqTransactionWithProof(
      inputs, outputs, inputAuth, unlockHeight, extra);
  Transaction tx = std::move(result.tx);
  result.clearWitnesses();
  return tx;
}

// Single-key convenience overload: authorize every input with one keypair (used by
// SingleKeyIndex wallets and by tests). Equivalent to the per-input form with the key
// repeated.
Transaction buildPqTransaction(const std::vector<PqSpendInput>& inputs,
                               const std::vector<PqSendOutput>& outputs,
                               const CryptoPQ::DsaPublicKey& spendPub,
                               const CryptoPQ::DsaSecretKey& spendSk,
                               uint64_t unlockHeight,
                               const std::vector<uint8_t>& extra) {
  std::vector<PqInputAuth> auth(inputs.size());
  for (auto& a : auth) {
    a.spendPub = spendPub;
    a.spendSk = spendSk;
  }
  return buildPqTransaction(inputs, outputs, auth, unlockHeight, extra);
}

Transaction buildPqTransactionV2(const std::vector<PqSpendInput>& inputs,
                                 const std::vector<PqHiddenSendOutput>& hiddenOutputs,
                                 const std::vector<PqSendOutput>& plainOutputs,
                                 uint64_t fee,
                                 const std::vector<PqInputAuth>& inputAuth,
                                 const std::vector<uint8_t>& extra) {
  if (inputs.empty()) {
    throw std::runtime_error("buildPqTransactionV2: no inputs");
  }
  // A v2 tx must touch the hidden tier. Either it creates hidden outputs
  // (shield / transfer) or it spends at least one hidden input (unshield). A
  // pure unshield legitimately has zero hidden outputs and all-plain outputs.
  bool hasHiddenInput = false;
  for (const auto& si : inputs) {
    if (si.hidden) { hasHiddenInput = true; break; }
  }
  if (hiddenOutputs.empty() && !hasHiddenInput) {
    throw std::runtime_error("buildPqTransactionV2: no hidden outputs or inputs (use buildPqTransaction)");
  }
  if (inputAuth.size() != inputs.size()) {
    throw std::runtime_error("buildPqTransactionV2: input auth count mismatch");
  }
  if (inputs.size() > parameters::MAX_PQ_INPUTS_PER_TX) {
    throw std::runtime_error("buildPqTransactionV2: too many inputs");
  }
  if (hiddenOutputs.size() > parameters::MAX_PQ_HIDDEN_OUTPUTS_PER_TX) {
    throw std::runtime_error("buildPqTransactionV2: too many hidden outputs");
  }
  if (hiddenOutputs.size() + plainOutputs.size() > parameters::MAX_PQ_OUTPUTS_PER_TX) {
    throw std::runtime_error("buildPqTransactionV2: too many outputs");
  }

  static const std::vector<uint64_t> denoms(DENOMINATIONS.begin(),
                                            DENOMINATIONS.end());

  Transaction tx;
  tx.version = TRANSACTION_VERSION_2;
  tx.txType = TX_PQ;
  tx.unlockHeight = 0;
  tx.fee = fee;
  tx.extra = extra;

  // Inputs — identical wire shape to v1 (explicit outpoint + revealed key/rho).
  tx.inputs.reserve(inputs.size());
  uint64_t sumIn = 0;
  for (size_t i = 0; i < inputs.size(); ++i) {
    const PqSpendInput& si = inputs[i];
    if (si.hidden) {
      if (si.denomIdx >= DENOMINATION_COUNT || si.amount != denoms[si.denomIdx]) {
        throw std::runtime_error("buildPqTransactionV2: hidden input amount is not its denomination");
      }
    }
    PqInput in;
    in.prevTxid = si.prevTxid;
    in.prevOutIndex = si.prevOutIndex;
    in.authPub.assign(inputAuth[i].spendPub.begin(), inputAuth[i].spendPub.end());
    in.rhoReveal.assign(si.rho.begin(), si.rho.end());
    tx.inputs.push_back(std::move(in));
    if (sumIn + si.amount < sumIn) {
      throw std::runtime_error("buildPqTransactionV2: input amount overflow");
    }
    sumIn += si.amount;
  }

  CryptoPQ::Hash256 ih = pqTransactionInputsHash(tx);

  // Outputs: hidden first (membership proofs are ordered by output index),
  // plain after. out_context uses the final index within tx.outputs.
  uint64_t sumOut = 0;
  std::vector<CryptoPQ::PqBuiltHiddenOutput> builtHidden;
  builtHidden.reserve(hiddenOutputs.size());
  tx.outputs.reserve(hiddenOutputs.size() + plainOutputs.size());
  for (size_t i = 0; i < hiddenOutputs.size(); ++i) {
    const PqHiddenSendOutput& so = hiddenOutputs[i];
    if (so.denomIdx >= DENOMINATION_COUNT) {
      throw std::runtime_error("buildPqTransactionV2: invalid denomination index");
    }
    builtHidden.push_back(CryptoPQ::buildPqHiddenOutput(
        so.recipientViewPub, so.recipientSpendPub, ih, static_cast<uint32_t>(i),
        so.denomIdx, denoms[so.denomIdx], so.subaddrIndexT));
    const CryptoPQ::PqBuiltHiddenOutput& built = builtHidden.back();

    PqHiddenOutput po;
    po.kemCt.assign(built.kemCt.begin(), built.kemCt.end());
    po.encPayload = built.encPayload;
    std::memcpy(po.spendCommit.data, built.spendCommit.data(), 32);
    po.valueCommit = built.valueCommit;

    TransactionOutput out;
    out.amount = 0;  // consensus: hidden outputs carry no plain amount
    out.unlockHeight = so.unlockHeight;
    out.target = std::move(po);
    tx.outputs.push_back(std::move(out));
    sumOut += denoms[so.denomIdx];  // <= 64 * 1e7, cannot overflow
  }
  for (size_t i = 0; i < plainOutputs.size(); ++i) {
    const PqSendOutput& so = plainOutputs[i];
    const uint32_t outIndex = static_cast<uint32_t>(hiddenOutputs.size() + i);
    CryptoPQ::PqBuiltOutput built = CryptoPQ::buildPqOutput(
        so.recipientViewPub, so.recipientSpendPub, ih, outIndex, so.amount,
        so.subaddrIndexT);

    PqOutput po;
    po.kemCt.assign(built.kemCt.begin(), built.kemCt.end());
    po.encPayload = built.encPayload;
    std::memcpy(po.spendCommit.data, built.spendCommit.data(), 32);

    TransactionOutput out;
    out.amount = so.amount;
    out.unlockHeight = so.unlockHeight;
    out.target = std::move(po);
    tx.outputs.push_back(std::move(out));

    if (sumOut + so.amount < sumOut) {
      throw std::runtime_error("buildPqTransactionV2: output amount overflow");
    }
    sumOut += so.amount;
  }

  // The explicit fee must balance EXACTLY (the proof enforces equality).
  if (sumOut + fee < sumOut || sumIn != sumOut + fee) {
    throw std::runtime_error("buildPqTransactionV2: inputs != outputs + fee");
  }

  // Sign every input over the v2 digest (binds commitment roots + fee).
  const CryptoPQ::Hash256 digest = pqSigningDigestV2(tx);
  tx.pqSignatures.resize(tx.inputs.size());
  for (size_t i = 0; i < tx.inputs.size(); ++i)
    tx.pqSignatures[i] = CryptoPQ::dsa_sign(inputAuth[i].spendSk, digest.data(), digest.size());

  // Balance proof: hidden-input commitments recomputed from the scan record's
  // opening (identical to the on-chain bytes by derivation), hidden-output
  // commitments as built, plain values as public terms.
  CryptoPQ::CtBalanceStatement st;
  std::vector<CryptoPQ::Lattice::Randomness> rIns, rOuts;
  for (const auto& si : inputs) {
    if (!si.hidden) {
      st.plainInSum += si.amount;
      continue;
    }
    const CryptoPQ::Lattice::Randomness r = CryptoPQ::ctRandomness(si.blindSeed);
    st.hiddenInCommits.push_back(CryptoPQ::serializeCtCommitment(
        CryptoPQ::Lattice::commitValue(CryptoPQ::ctCommitKey(), si.amount, r)));
    rIns.push_back(r);
  }
  for (const auto& built : builtHidden) {
    st.hiddenOutCommits.push_back(built.valueCommit);
    rOuts.push_back(CryptoPQ::ctRandomness(built.blindSeed));
  }
  for (const auto& so : plainOutputs) {
    st.plainOutSum += so.amount;
  }
  st.fee = fee;

  std::array<uint8_t, 32> rngSeed;
  CryptoPQ::secure_random_bytes(rngSeed.data(), rngSeed.size());
  tx.pqBalanceProof = CryptoPQ::proveCtBalance(
      st, rIns, rOuts, CryptoPQ::ctBalanceContext(digest), rngSeed);
  if (tx.pqBalanceProof.empty()) {
    throw std::runtime_error("buildPqTransactionV2: balance proof construction failed");
  }

  // One denomination-membership proof per hidden output, bound to its index.
  tx.pqMembershipProofs.reserve(builtHidden.size());
  for (size_t i = 0; i < builtHidden.size(); ++i) {
    CryptoPQ::secure_random_bytes(rngSeed.data(), rngSeed.size());
    std::vector<uint8_t> proof = CryptoPQ::proveCtMembership(
        builtHidden[i].valueCommit, denoms, hiddenOutputs[i].denomIdx,
        rOuts[i], CryptoPQ::ctMembershipContext(digest, static_cast<uint32_t>(i)),
        rngSeed);
    if (proof.empty()) {
      throw std::runtime_error("buildPqTransactionV2: membership proof construction failed");
    }
    tx.pqMembershipProofs.push_back(std::move(proof));
  }

  return tx;
}

Transaction buildPqTransactionV2(const std::vector<PqSpendInput>& inputs,
                                 const std::vector<PqHiddenSendOutput>& hiddenOutputs,
                                 const std::vector<PqSendOutput>& plainOutputs,
                                 uint64_t fee,
                                 const CryptoPQ::DsaPublicKey& spendPub,
                                 const CryptoPQ::DsaSecretKey& spendSk,
                                 const std::vector<uint8_t>& extra) {
  std::vector<PqInputAuth> auth(inputs.size());
  for (auto& a : auth) {
    a.spendPub = spendPub;
    a.spendSk = spendSk;
  }
  return buildPqTransactionV2(inputs, hiddenOutputs, plainOutputs, fee, auth, extra);
}

PqTransactionBuildResult buildPqTransactionWithProof(
    const std::vector<PqSpendInput>& inputs,
    const std::vector<PqSendOutput>& outputs,
    const CryptoPQ::DsaPublicKey& spendPub,
    const CryptoPQ::DsaSecretKey& spendSk,
    uint64_t unlockHeight,
    const std::vector<uint8_t>& extra) {
  std::vector<PqInputAuth> auth(inputs.size());
  for (auto& a : auth) {
    a.spendPub = spendPub;
    a.spendSk = spendSk;
  }
  return buildPqTransactionWithProof(inputs, outputs, auth, unlockHeight, extra);
}

PqPaymentProofTransaction makePqPaymentProofTransaction(const Transaction& tx) {
  PqPaymentProofTransaction proofTx;
  const Crypto::Hash txid = getObjectHash(tx);
  std::memcpy(proofTx.txid.data(), txid.data, proofTx.txid.size());
  proofTx.inputsHash = pqTransactionInputsHash(tx);
  proofTx.outputs.reserve(tx.outputs.size());
  for (std::size_t i = 0; i < tx.outputs.size(); ++i) {
    const PqOutput* wire = boost::get<PqOutput>(&tx.outputs[i].target);
    if (wire == nullptr || wire->kemCt.size() != CryptoPQ::kKemCiphertextBytes ||
        wire->encPayload.size() != PQ_ENC_PAYLOAD_SIZE) {
      throw std::runtime_error("makePqPaymentProofTransaction: malformed non-PQ output");
    }
    CryptoPQ::PqScanOutput output;
    output.outputIndex = static_cast<uint32_t>(i);
    output.amount = tx.outputs[i].amount;
    std::memcpy(output.kemCt.data(), wire->kemCt.data(), output.kemCt.size());
    output.encPayload = wire->encPayload;
    std::memcpy(output.spendCommit.data(), wire->spendCommit.data, output.spendCommit.size());
    proofTx.outputs.push_back(std::move(output));
  }
  return proofTx;
}

Transaction buildFreeRegTransaction(const CryptoPQ::KemPublicKey& viewPub,
                                    const CryptoPQ::DsaPublicKey& spendPub,
                                    const Crypto::Hash& refBlockHash,
                                    uint64_t nonce) {
  Transaction tx;
  tx.version = TRANSACTION_VERSION_1;
  tx.txType = TX_FREE_REG;
  tx.unlockHeight = 0;
  tx.extra.clear();
  // tx_extra = PQ account-registration tag (view + spend pubkeys), then the PoW
  // tag LAST (so its nonce occupies the final 8 bytes — required by consensus and
  // by nonce grinding).
  addPqAccountRegistrationToExtra(tx.extra, viewPub, spendPub);
  TransactionExtraPow pow;
  pow.refBlockHash = refBlockHash;
  pow.nonce = nonce;
  appendPowTagToExtra(tx.extra, pow);
  return tx;
}

}  // namespace CryptoNote
