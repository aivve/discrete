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

#include "crypto_pq/PqXiProof.h"

#include <cstring>
#include <stdexcept>
#include <utility>

#include "CryptoNoteConfig.h"
#include "PqTxType.h"
#include "crypto/crypto.h"
#include "CryptoNoteCore/PqValidation.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/TransactionExtra.h"
#include "crypto_pq/PqOutputBuilder.h"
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

namespace {

// Everything a transfer needs except its authorization: inputs (key-carrying or,
// under grouped authorization, key references), outputs with their rhos, the
// fee, the key-carrying input indices and their signing digests. Shared by the
// ML-DSA builder and the recovery (xi-proof) builder so the two cannot drift.
struct UnsignedPqBuild {
  uint64_t fee = 0;
  std::vector<uint32_t> signers;
  std::vector<CryptoPQ::Hash256> digests;
};

// The key an input reveals: a legacy ML-DSA-65 key, or a SINGLE policy and its
// SLH-DSA primary key.
struct InputKey {
  bool policyForm = false;
  CryptoPQ::DsaPublicKey dsa{};
  CryptoPQ::Policy policy{};
  CryptoPQ::SlhPublicKey slh{};

  bool operator==(const InputKey& o) const {
    return policyForm == o.policyForm &&
           (policyForm ? (policy == o.policy && slh == o.slh) : dsa == o.dsa);
  }
};

std::vector<InputKey> legacyKeys(const std::vector<CryptoPQ::DsaPublicKey>& keys) {
  std::vector<InputKey> out(keys.size());
  for (std::size_t i = 0; i < keys.size(); ++i) out[i].dsa = keys[i];
  return out;
}

UnsignedPqBuild assembleUnsignedPqTransaction(const std::vector<PqSpendInput>& inputs,
                                              const std::vector<PqSendOutput>& outputs,
                                              const std::vector<InputKey>& keys,
                                              uint64_t unlockHeight,
                                              const std::vector<uint8_t>& extra,
                                              const PqSigningContext& signing,
                                              PqTransactionBuildResult& result) {
  if (inputs.empty()) {
    throw std::runtime_error("buildPqTransaction: no inputs");
  }
  if (outputs.empty()) {
    throw std::runtime_error("buildPqTransaction: no outputs");
  }
  if (unlockHeight != 0) {
    throw std::runtime_error("buildPqTransaction: tx-level unlockHeight is not supported for TX_PQ");
  }
  if (keys.size() != inputs.size()) {
    throw std::runtime_error("buildPqTransaction: input auth count mismatch");
  }
  if (signing.groupedAuth && !signing.useV2) {
    throw std::runtime_error("buildPqTransaction: grouped authorization requires transcript v2");
  }
  bool anyPolicy = false;
  for (const auto& k : keys) anyPolicy = anyPolicy || k.policyForm;
  if (anyPolicy && !(signing.single && signing.groupedAuth && signing.useV2)) {
    throw std::runtime_error("buildPqTransaction: SINGLE policy inputs are not active at this height");
  }
  for (const auto& o : outputs) {
    if (o.toPolicy && !signing.single) {
      throw std::runtime_error("buildPqTransaction: outputs to a SINGLE policy are not active at this height");
    }
  }
  const uint64_t maxInputs = signing.groupedAuth ? parameters::MAX_PQ_GROUPED_INPUTS_PER_TX
                                                 : parameters::MAX_PQ_INPUTS_PER_TX;
  if (inputs.size() > maxInputs) {
    throw std::runtime_error("buildPqTransaction: too many inputs");
  }
  if (outputs.size() > parameters::MAX_PQ_OUTPUTS_PER_TX) {
    throw std::runtime_error("buildPqTransaction: too many outputs");
  }

  Transaction& tx = result.tx;
  tx.version = TRANSACTION_VERSION_1;
  tx.txType = signing.txType;
  tx.unlockHeight = unlockHeight;
  tx.extra = extra;  // authorized below (set before the signing digest)

  // Inputs (unauthorized for now): reveal the spend pubkey that authorizes THIS
  // input and the per-output rho. spend_commit(key, rho) must match the
  // referenced output's commitment — true because this wallet owns the output and
  // supplies the key its bucket committed to (primary, or a per-deposit key).
  //
  // Under grouped authorization a spend key is carried once: the first input spent
  // under a key carries it, and every later input under the same key becomes a
  // key reference to that first input. Consensus would also accept the key carried
  // several times, each copy authorized; this is simply the smallest form.
  tx.inputs.reserve(inputs.size());
  uint64_t sumIn = 0;
  std::size_t keyInputs = 0;
  for (size_t i = 0; i < inputs.size(); ++i) {
    const PqSpendInput& si = inputs[i];
    if (si.single != keys[i].policyForm) {
      throw std::runtime_error("buildPqTransaction: input form does not match its authority");
    }
    PqInput in;
    in.prevTxid = si.prevTxid;
    in.prevOutIndex = si.prevOutIndex;
    if (keys[i].policyForm) {
      in.policy.assign(keys[i].policy.begin(), keys[i].policy.end());
      in.authPub.assign(keys[i].slh.begin(), keys[i].slh.end());
    } else {
      in.authPub.assign(keys[i].dsa.begin(), keys[i].dsa.end());
    }
    in.rhoReveal.assign(si.rho.begin(), si.rho.end());
    if (signing.groupedAuth) {
      for (size_t j = 0; j < i; ++j) {
        if (keys[j] == keys[i]) {
          in.keyRef = static_cast<uint32_t>(j);  // j is the first input of this key
          break;
        }
      }
    }
    if (in.keyRef == PQ_NO_KEY_REF) {
      ++keyInputs;
    }
    tx.inputs.push_back(std::move(in));
    if (sumIn + si.amount < sumIn) {
      throw std::runtime_error("buildPqTransaction: input amount overflow");
    }
    sumIn += si.amount;
  }
  if (keyInputs > parameters::MAX_PQ_INPUTS_PER_TX) {
    throw std::runtime_error("buildPqTransaction: too many distinct spend keys");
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
    CryptoPQ::PqBuiltOutput built = so.toPolicy
        ? CryptoPQ::buildPqPolicyOutput(so.recipientViewPub, so.recipientPolicyHash, ih,
                                        static_cast<uint32_t>(i), so.amount, so.subaddrIndexT)
        : CryptoPQ::buildPqOutput(so.recipientViewPub, so.recipientSpendPub, ih,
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
  UnsignedPqBuild u;
  u.fee = sumIn - sumOut;

  // Under transcript v1 there is one digest for the whole transaction. Under v2
  // each key-carrying input gets its own, binding the chain identity, every
  // input's key reference and the input's index, so an authorization cannot be
  // moved to another position or another network.
  const CryptoPQ::UnsignedTx unsigned_ = pqUnsignedTx(tx, u.fee);
  u.signers.reserve(keyInputs);
  for (size_t i = 0; i < tx.inputs.size(); ++i) {
    if (boost::get<PqInput>(tx.inputs[i]).keyRef == PQ_NO_KEY_REF) {
      u.signers.push_back(static_cast<uint32_t>(i));
    }
  }
  // A policy input anywhere moves every signer to transcript v3 (spec 7.2),
  // exactly as the verifier decides.
  u.digests = anyPolicy
      ? CryptoPQ::txSigningDigestsV3(unsigned_, signing.chainId, u.signers)
      : signing.useV2
          ? CryptoPQ::txSigningDigestsV2(unsigned_, signing.chainId, u.signers)
          : std::vector<CryptoPQ::Hash256>(u.signers.size(), CryptoPQ::txSigningDigest(unsigned_));
  return u;
}

}  // namespace

PqTransactionBuildResult buildPqTransactionWithProof(
    const std::vector<PqSpendInput>& inputs,
    const std::vector<PqSendOutput>& outputs,
    const std::vector<PqInputAuth>& inputAuth,
    uint64_t unlockHeight,
    const std::vector<uint8_t>& extra,
    const PqSigningContext& signing) {
  if (isPqRecovery(signing.txType)) {
    throw std::runtime_error("buildPqTransaction: recovery transactions use buildPqRecoveryTransaction");
  }
  if (inputAuth.size() != inputs.size()) {
    throw std::runtime_error("buildPqTransaction: input auth count mismatch");
  }
  std::vector<CryptoPQ::DsaPublicKey> keys;
  keys.reserve(inputAuth.size());
  for (const auto& a : inputAuth) keys.push_back(a.spendPub);

  PqTransactionBuildResult result;
  const UnsignedPqBuild u =
      assembleUnsignedPqTransaction(inputs, outputs, legacyKeys(keys), unlockHeight, extra, signing, result);

  // Sign every KEY-CARRYING input with its authorizing secret key; sigs go to
  // Transaction.pqSignatures in input order, and consensus verifies each against
  // the key that input carries. A key-reference input gets no signature: the
  // signature of the input it references covers the whole body, this input
  // included.
  result.tx.pqSignatures.reserve(u.signers.size());
  for (size_t k = 0; k < u.signers.size(); ++k) {
    result.tx.pqSignatures.push_back(CryptoPQ::dsa_sign(
        inputAuth[u.signers[k]].spendSk, u.digests[k].data(), u.digests[k].size()));
  }
  return result;
}

PqTransactionBuildResult buildPqRecoveryTransaction(
    const std::vector<PqSpendInput>& inputs,
    const std::vector<PqSendOutput>& outputs,
    const std::vector<PqRecoveryAuth>& inputAuth,
    const std::vector<uint8_t>& extra,
    const PqSigningContext& signing) {
  if (!(signing.useV2 && signing.groupedAuth) || !isPqRecovery(signing.txType)) {
    throw std::runtime_error(
        "buildPqRecoveryTransaction: needs a TX_PQ_RECOVERY context with transcript v2 and grouped authorization");
  }
  if (inputAuth.size() != inputs.size()) {
    throw std::runtime_error("buildPqRecoveryTransaction: input auth count mismatch");
  }
  std::vector<CryptoPQ::DsaPublicKey> keys;
  keys.reserve(inputAuth.size());
  for (const auto& a : inputAuth) {
    if (!CryptoPQ::xiMatchesKey(a.xi, a.spendPub)) {
      throw std::runtime_error("buildPqRecoveryTransaction: xi does not match its spend key");
    }
    keys.push_back(a.spendPub);
  }

  PqTransactionBuildResult result;
  const UnsignedPqBuild u =
      assembleUnsignedPqTransaction(inputs, outputs, legacyKeys(keys), 0, extra, signing, result);
  if (u.signers.size() > parameters::MAX_XI_PROOFS_PER_TX) {
    throw std::runtime_error("buildPqRecoveryTransaction: too many distinct spend keys for one recovery transaction");
  }

  // One xi-proof per key group, bound to the network, the full key, the group's
  // index and the group's transcript-v2 digest (spec v0.6, 8.2).
  result.tx.pqXiProofs.reserve(u.signers.size());
  for (size_t k = 0; k < u.signers.size(); ++k) {
    const PqRecoveryAuth& a = inputAuth[u.signers[k]];
    const std::vector<uint8_t> context =
        CryptoPQ::xiProofContext(signing.chainId, a.spendPub, u.signers[k], u.digests[k]);
    result.tx.pqXiProofs.push_back(CryptoPQ::xiProofProve(a.xi, a.spendPub, context));
  }
  return result;
}

PqTransactionBuildResult buildPqAuthorizedTransaction(
    const std::vector<PqSpendInput>& inputs,
    const std::vector<PqSendOutput>& outputs,
    const std::vector<PqAnyInputAuth>& inputAuth,
    const std::vector<uint8_t>& extra,
    const PqSigningContext& signing) {
  if (inputAuth.size() != inputs.size()) {
    throw std::runtime_error("buildPqAuthorizedTransaction: input auth count mismatch");
  }
  const bool recovery = isPqRecovery(signing.txType);
  if (recovery && !(signing.useV2 && signing.groupedAuth)) {
    throw std::runtime_error(
        "buildPqAuthorizedTransaction: a recovery transaction needs transcript v2 and grouped authorization");
  }
  std::vector<InputKey> keys(inputAuth.size());
  bool anyLegacy = false;
  for (std::size_t i = 0; i < inputAuth.size(); ++i) {
    const PqAnyInputAuth& a = inputAuth[i];
    if (inputs[i].single != (a.kind == PqAnyInputAuth::Kind::Single)) {
      throw std::runtime_error("buildPqAuthorizedTransaction: input form does not match its authority");
    }
    switch (a.kind) {
      case PqAnyInputAuth::Kind::MlDsa:
        if (recovery) {
          throw std::runtime_error("buildPqAuthorizedTransaction: a recovery transaction spends legacy keys with xi-proofs");
        }
        keys[i].dsa = a.spendPub;
        anyLegacy = true;
        break;
      case PqAnyInputAuth::Kind::XiProof:
        if (!recovery) {
          throw std::runtime_error("buildPqAuthorizedTransaction: a xi-proof needs a recovery transaction");
        }
        if (!CryptoPQ::xiMatchesKey(a.xi, a.spendPub)) {
          throw std::runtime_error("buildPqAuthorizedTransaction: xi does not match its spend key");
        }
        keys[i].dsa = a.spendPub;
        anyLegacy = true;
        break;
      case PqAnyInputAuth::Kind::Single:
        if (!CryptoPQ::isSupportedSinglePolicy(a.policy) ||
            CryptoPQ::singlePolicy(a.slhPub) != a.policy) {
          throw std::runtime_error("buildPqAuthorizedTransaction: unsupported policy or key");
        }
        keys[i].policyForm = true;
        keys[i].policy = a.policy;
        keys[i].slh = a.slhPub;
        break;
    }
  }
  if (recovery && !anyLegacy) {
    // A recovery transaction exists to spend legacy keys; a SINGLE-only spend is
    // an ordinary transfer, valid in RECOVERY_ONLY as it is.
    throw std::runtime_error("buildPqAuthorizedTransaction: a recovery transaction needs a legacy input");
  }

  PqTransactionBuildResult result;
  const UnsignedPqBuild u =
      assembleUnsignedPqTransaction(inputs, outputs, keys, 0, extra, signing, result);

  std::size_t legacySigners = 0;
  std::size_t policySigners = 0;
  for (uint32_t s : u.signers) {
    if (keys[s].policyForm) ++policySigners; else ++legacySigners;
  }
  if (recovery && legacySigners > parameters::MAX_XI_PROOFS_PER_TX) {
    throw std::runtime_error("buildPqAuthorizedTransaction: too many distinct spend keys for one recovery transaction");
  }
  if (policySigners > parameters::MAX_SLH_SIGNATURES_PER_TX) {
    throw std::runtime_error("buildPqAuthorizedTransaction: too many distinct policies");
  }

  // Authorizations go to three lists, each in input order: ML-DSA signatures or
  // xi-proofs for legacy signers, SLH-DSA signatures for policy signers.
  for (std::size_t k = 0; k < u.signers.size(); ++k) {
    const PqAnyInputAuth& a = inputAuth[u.signers[k]];
    const CryptoPQ::Hash256& d = u.digests[k];
    switch (a.kind) {
      case PqAnyInputAuth::Kind::MlDsa:
        result.tx.pqSignatures.push_back(CryptoPQ::dsa_sign(a.spendSk, d.data(), d.size()));
        break;
      case PqAnyInputAuth::Kind::XiProof: {
        const std::vector<uint8_t> context =
            CryptoPQ::xiProofContext(signing.chainId, a.spendPub, u.signers[k], d);
        result.tx.pqXiProofs.push_back(CryptoPQ::xiProofProve(a.xi, a.spendPub, context));
        break;
      }
      case PqAnyInputAuth::Kind::Single: {
        const CryptoPQ::SlhSignature sig = CryptoPQ::slh_sign(a.slhSk, d.data(), d.size());
        result.tx.pqPolicySignatures.emplace_back(sig.begin(), sig.end());
        break;
      }
    }
  }
  return result;
}

Transaction buildPqTransaction(const std::vector<PqSpendInput>& inputs,
                               const std::vector<PqSendOutput>& outputs,
                               const std::vector<PqInputAuth>& inputAuth,
                               uint64_t unlockHeight,
                               const std::vector<uint8_t>& extra,
                               const PqSigningContext& signing) {
  PqTransactionBuildResult result = buildPqTransactionWithProof(
      inputs, outputs, inputAuth, unlockHeight, extra, signing);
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
                               const std::vector<uint8_t>& extra,
                               const PqSigningContext& signing) {
  std::vector<PqInputAuth> auth(inputs.size());
  for (auto& a : auth) {
    a.spendPub = spendPub;
    a.spendSk = spendSk;
  }
  return buildPqTransaction(inputs, outputs, auth, unlockHeight, extra, signing);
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
