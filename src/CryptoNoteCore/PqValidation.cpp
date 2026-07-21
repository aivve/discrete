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

#include "PqValidation.h"

#include <atomic>
#include <cstring>
#include <thread>
#include <unordered_set>
#include <vector>

#include "CryptoNoteConfig.h"
#include "CryptoNoteTools.h"
#include "Denominations.h"
#include "PqTxType.h"
#include "TransactionExtra.h"
#include "../crypto/hash.h"

#include "crypto/crypto.h"
#include "crypto_pq/PqCt.h"
#include "crypto_pq/PqDerive.h"
#include "crypto_pq/PqDsa.h"

namespace CryptoNote {

// The wire header and the crypto layer pin the v2 blob sizes independently;
// they must agree byte-for-byte.
static_assert(PQ_CT_COMMIT_SIZE == CryptoPQ::PQ_CT_COMMIT_SIZE,
              "value commitment wire size mismatch");
static_assert(PQ_ENC_PAYLOAD_CT_SIZE == CryptoPQ::PQ_ENC_PAYLOAD_CT_SIZE,
              "hidden encPayload wire size mismatch");
// The membership statement is the 64-entry table; the log-proof runs k = 6.
static_assert(DENOMINATION_COUNT == 64, "denomination count is cemented at 64");

namespace {

bool pqInputFieldsValid(const PqInput& in) {
  return in.authPub.size() == PQ_AUTH_PUB_SIZE &&
         in.rhoReveal.size() == PQ_RHO_SIZE;
}

bool pqOutputFieldsValid(const PqOutput& o) {
  return o.kemCt.size() == PQ_KEM_CIPHERTEXT_SIZE &&
         o.encPayload.size() == PQ_ENC_PAYLOAD_SIZE;
}

bool pqHiddenOutputFieldsValid(const PqHiddenOutput& o) {
  return o.kemCt.size() == PQ_KEM_CIPHERTEXT_SIZE &&
         o.encPayload.size() == PQ_ENC_PAYLOAD_CT_SIZE &&
         o.valueCommit.size() == PQ_CT_COMMIT_SIZE;
}

const std::vector<uint64_t>& ctDenominations() {
  static const std::vector<uint64_t> denoms(DENOMINATIONS.begin(),
                                            DENOMINATIONS.end());
  return denoms;
}

CryptoPQ::DsaPublicKey toDsaPub(const std::vector<uint8_t>& v) {
  CryptoPQ::DsaPublicKey k;
  std::memcpy(k.data(), v.data(), k.size());
  return k;
}

CryptoPQ::Rho toRho(const std::vector<uint8_t>& v) {
  CryptoPQ::Rho r;
  std::memcpy(r.data(), v.data(), r.size());
  return r;
}

Crypto::Hash toHash(const CryptoPQ::Hash256& h) {
  Crypto::Hash out;
  std::memcpy(out.data, h.data(), 32);
  return out;
}

bool fail(std::string* error, const char* msg) {
  if (error) *error = msg;
  return false;
}

}  // namespace

CryptoPQ::Hash256 pqSigningDigest(const Transaction& tx, uint64_t fee) {
  CryptoPQ::UnsignedTx u;
  u.version = tx.version;
  u.txType = tx.txType;
  u.unlockHeight = tx.unlockHeight;
  u.extra = tx.extra;
  u.fee = fee;
  for (const auto& in : tx.inputs) {
    const PqInput& pin = boost::get<PqInput>(in);
    CryptoPQ::DigestInput di;
    std::memcpy(di.prevTxid.data(), pin.prevTxid.data, 32);
    di.prevOutIndex = pin.prevOutIndex;
    di.authPub = toDsaPub(pin.authPub);
    di.rhoReveal = toRho(pin.rhoReveal);
    u.inputs.push_back(di);
  }
  for (const auto& out : tx.outputs) {
    const PqOutput& po = boost::get<PqOutput>(out.target);
    CryptoPQ::DigestOutput dou;
    dou.type = 0x10;  // PQ output variant tag
    dou.amount = out.amount;
    dou.unlockHeight = out.unlockHeight;
    std::memcpy(dou.kemCt.data(), po.kemCt.data(), dou.kemCt.size());
    std::memcpy(dou.encPayload.data(), po.encPayload.data(), dou.encPayload.size());
    std::memcpy(dou.spendCommit.data(), po.spendCommit.data, 32);
    u.outputs.push_back(dou);
  }
  return CryptoPQ::txSigningDigest(u);
}

CryptoPQ::Hash256 pqSigningDigestV2(const Transaction& tx) {
  CryptoPQ::UnsignedTxV2 u;
  u.version = tx.version;
  u.txType = tx.txType;
  u.unlockHeight = tx.unlockHeight;
  u.extra = tx.extra;
  u.fee = tx.fee;
  for (const auto& in : tx.inputs) {
    const PqInput& pin = boost::get<PqInput>(in);
    CryptoPQ::DigestInput di;
    std::memcpy(di.prevTxid.data(), pin.prevTxid.data, 32);
    di.prevOutIndex = pin.prevOutIndex;
    di.authPub = toDsaPub(pin.authPub);
    di.rhoReveal = toRho(pin.rhoReveal);
    u.inputs.push_back(di);
  }
  for (const auto& out : tx.outputs) {
    CryptoPQ::CtDigestOutput dou;
    dou.amount = out.amount;
    dou.unlockHeight = out.unlockHeight;
    if (out.target.type() == typeid(PqHiddenOutput)) {
      const PqHiddenOutput& po = boost::get<PqHiddenOutput>(out.target);
      dou.type = 0x11;
      std::memcpy(dou.kemCt.data(), po.kemCt.data(), dou.kemCt.size());
      dou.encPayload = po.encPayload;
      std::memcpy(dou.spendCommit.data(), po.spendCommit.data, 32);
      dou.valueCommitRoot = CryptoPQ::ctValueCommitRoot(po.valueCommit);
    } else {
      const PqOutput& po = boost::get<PqOutput>(out.target);
      dou.type = 0x10;
      std::memcpy(dou.kemCt.data(), po.kemCt.data(), dou.kemCt.size());
      dou.encPayload = po.encPayload;
      std::memcpy(dou.spendCommit.data(), po.spendCommit.data, 32);
    }
    u.outputs.push_back(dou);
  }
  return CryptoPQ::ctTxSigningDigest(u);
}

Crypto::Hash pqNullifier(const PqInput& in) {
  if (!pqInputFieldsValid(in)) {
    return Crypto::Hash{};
  }
  CryptoPQ::Hash256 prevTxid;
  std::memcpy(prevTxid.data(), in.prevTxid.data, 32);
  return toHash(CryptoPQ::nullifier(toDsaPub(in.authPub), toRho(in.rhoReveal),
                                    prevTxid, in.prevOutIndex));
}

Crypto::KeyImage pqInputNullifierAsKeyImage(const PqInput& in) {
  Crypto::Hash nf = pqNullifier(in);
  Crypto::KeyImage ki;
  std::memcpy(&ki, &nf, sizeof(ki));
  return ki;
}

namespace {

// v2 (hidden amounts) shape checks. Size caps run BEFORE anything is parsed
// or verified — a mempool flooder must not be able to trigger proof work with
// an oversized or miscounted witness.
bool checkPqTransactionSemanticV2(const Transaction& tx, std::string* error) {
  if (tx.inputs.empty() || tx.outputs.empty()) {
    return fail(error, "TX_PQ with empty inputs or outputs");
  }
  if (tx.inputs.size() > parameters::MAX_PQ_INPUTS_PER_TX) {
    return fail(error, "too many PQ inputs");
  }
  if (tx.outputs.size() > parameters::MAX_PQ_OUTPUTS_PER_TX) {
    return fail(error, "too many PQ outputs");
  }
  if (tx.unlockHeight != 0) {
    return fail(error, "PQ tx must have unlockHeight == 0");
  }
  for (const auto& in : tx.inputs) {
    if (in.type() != typeid(PqInput)) {
      return fail(error, "TX_PQ input is not a PqInput");
    }
    if (!pqInputFieldsValid(boost::get<PqInput>(in))) {
      return fail(error, "PqInput field has wrong length");
    }
  }
  if (tx.pqSignatures.size() != tx.inputs.size()) {
    return fail(error, "pqSignatures count must equal input count");
  }
  if (tx.extra.size() > parameters::MAX_EXTRA_SIZE_PQ) {
    return fail(error, "tx_extra exceeds MAX_EXTRA_SIZE_PQ");
  }

  size_t hiddenCount = 0;
  for (const auto& out : tx.outputs) {
    if (out.target.type() == typeid(PqHiddenOutput)) {
      if (out.amount != 0) {
        return fail(error, "hidden output with non-zero plain amount");
      }
      if (!pqHiddenOutputFieldsValid(boost::get<PqHiddenOutput>(out.target))) {
        return fail(error, "PqHiddenOutput field has wrong length");
      }
      ++hiddenCount;
    } else if (out.target.type() == typeid(PqOutput)) {
      if (out.amount == 0) {
        return fail(error, "PQ output with zero amount");
      }
      if (!pqOutputFieldsValid(boost::get<PqOutput>(out.target))) {
        return fail(error, "PqOutput field has wrong length");
      }
    } else {
      return fail(error, "TX_PQ output is not a PQ output");
    }
  }
  // A v2 tx with ZERO hidden outputs is a pure UNSHIELD (hidden inputs -> plain
  // outputs). That is legitimate but cannot be judged context-free here (input
  // hiddenness comes from chain resolution), so the "must touch the hidden tier"
  // rule is enforced in checkPqTransactionInputsV2. This check only bounds the
  // hidden-output count and its witness shape.
  if (hiddenCount > parameters::MAX_PQ_HIDDEN_OUTPUTS_PER_TX) {
    return fail(error, "too many hidden outputs");
  }

  // Witness shape (per-blob caps precede all parse/verify work).
  if (tx.pqBalanceProof.empty() ||
      tx.pqBalanceProof.size() > parameters::MAX_PQ_CT_BALANCE_PROOF_SIZE) {
    return fail(error, "missing or oversized balance proof");
  }
  if (tx.pqMembershipProofs.size() != hiddenCount) {
    return fail(error, "membership proof count must equal hidden output count");
  }
  for (const auto& proof : tx.pqMembershipProofs) {
    if (proof.empty() ||
        proof.size() > parameters::MAX_PQ_CT_MEMBERSHIP_PROOF_SIZE) {
      return fail(error, "missing or oversized membership proof");
    }
  }

  if (toBinaryArray(tx).size() > parameters::MAX_PQ_TX_SIZE_V2) {
    return fail(error, "PQ tx exceeds MAX_PQ_TX_SIZE_V2");
  }
  return true;
}

}  // namespace

bool checkPqTransactionSemantic(const Transaction& tx, std::string* error) {
  if (tx.txType != TX_PQ) {
    return fail(error, "not a TX_PQ subtype");
  }
  if (tx.version == TRANSACTION_VERSION_2) {
    return checkPqTransactionSemanticV2(tx, error);
  }
  if (tx.inputs.empty() || tx.outputs.empty()) {
    return fail(error, "TX_PQ with empty inputs or outputs");
  }
  if (tx.inputs.size() > parameters::MAX_PQ_INPUTS_PER_TX) {
    return fail(error, "too many PQ inputs");
  }
  if (tx.outputs.size() > parameters::MAX_PQ_OUTPUTS_PER_TX) {
    return fail(error, "too many PQ outputs");
  }
  if (tx.unlockHeight != 0) {
    return fail(error, "PQ tx must have unlockHeight == 0");
  }
  for (const auto& in : tx.inputs) {
    if (in.type() != typeid(PqInput)) {
      return fail(error, "TX_PQ input is not a PqInput");
    }
    if (!pqInputFieldsValid(boost::get<PqInput>(in))) {
      return fail(error, "PqInput field has wrong length");
    }
  }
  if (tx.pqSignatures.size() != tx.inputs.size()) {
    return fail(error, "pqSignatures count must equal input count");
  }
  if (tx.extra.size() > parameters::MAX_EXTRA_SIZE_PQ) {
    return fail(error, "tx_extra exceeds MAX_EXTRA_SIZE_PQ");
  }
  for (const auto& out : tx.outputs) {
    if (out.target.type() != typeid(PqOutput)) {
      return fail(error, "TX_PQ output is not a PqOutput");
    }
    if (out.amount == 0) {
      return fail(error, "PQ output with zero amount");
    }
    if (!pqOutputFieldsValid(boost::get<PqOutput>(out.target))) {
      return fail(error, "PqOutput field has wrong length");
    }
  }

  if (toBinaryArray(tx).size() > parameters::MAX_PQ_TX_SIZE) {
    return fail(error, "PQ tx exceeds MAX_PQ_TX_SIZE");
  }
  return true;
}

bool checkFreeRegPow(const std::array<uint8_t, 1184>& viewPub,
                     const std::array<uint8_t, 1952>& spendPub,
                     const Crypto::Hash& refBlockHash, uint64_t nonce,
                     uint64_t target) {
  // Consensus preimage:
  //   domain || viewPub(1184) || spendPub(1952) || refBlockHash(32) || LE64(nonce)
  // Binding the complete identity closes the replay where one proof for a view
  // key could register arbitrarily many different spend keys.
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(FREE_REG_POW_DOMAIN) - 1 + 1184 + 1952 + 32 + 8);
  buf.insert(buf.end(), FREE_REG_POW_DOMAIN,
             FREE_REG_POW_DOMAIN + sizeof(FREE_REG_POW_DOMAIN) - 1);
  buf.insert(buf.end(), viewPub.begin(), viewPub.end());
  buf.insert(buf.end(), spendPub.begin(), spendPub.end());
  buf.insert(buf.end(), refBlockHash.data, refBlockHash.data + 32);
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((nonce >> (8 * i)) & 0xFF));

  // Anti-spam PoW uses stock yespower through y_slow_hash (N=2048, r=32),
  // not the signature-tape DiscretePower block algorithm. It is keyed with a
  // fixed all-zero personalization seed. The preimage already
  // binds viewPub, refBlockHash, and the nonce, so a constant seed is safe.
  Crypto::Hash seed;
  std::memset(&seed, 0, sizeof(seed));
  Crypto::Hash h;
  if (!Crypto::y_slow_hash(buf.data(), buf.size(), seed, h)) {
    return false;
  }

  // Target semantics: leading 8 bytes (big-endian) <= target.
  uint64_t lead = 0;
  for (int i = 0; i < 8; ++i) lead = (lead << 8) | static_cast<uint8_t>(h.data[i]);
  return lead <= target;
}

uint64_t grindFreeRegPow(const std::array<uint8_t, 1184>& viewPub,
                         const std::array<uint8_t, 1952>& spendPub,
                         const Crypto::Hash& refBlockHash, uint64_t powTarget) {
  // The anti-spam PoW is a memory-hard yespower grind with an expected D =
  // 2^64 / (powTarget + 1) evaluations (~2^17 at the default target). That is
  // minutes of single-core work, so we fan the nonce search out across all
  // hardware threads: worker i probes nonces {i, i+T, i+2T, ...} and the first
  // hit wins. The produced nonce is validated by checkFreeRegPow exactly as
  // before, so parallelism is purely a client-side speedup and never touches
  // consensus — any nonce satisfying the target is acceptable, not just the
  // smallest one.
  unsigned int threads = std::thread::hardware_concurrency();
  if (threads == 0) {
    threads = 1;
  }

  std::atomic<bool> found{false};
  std::atomic<uint64_t> winner{0};

  auto worker = [&](uint64_t start) {
    for (uint64_t nonce = start; !found.load(std::memory_order_relaxed);
         nonce += threads) {
      if (checkFreeRegPow(viewPub, spendPub, refBlockHash, nonce, powTarget)) {
        // First worker to flip the flag records its nonce; later hits defer.
        if (!found.exchange(true, std::memory_order_acq_rel)) {
          winner.store(nonce, std::memory_order_relaxed);
        }
        return;
      }
    }
  };

  std::vector<std::thread> pool;
  pool.reserve(threads - 1);
  for (unsigned int i = 1; i < threads; ++i) {
    pool.emplace_back(worker, i);
  }
  worker(0);  // Run one worker on the calling thread.
  for (auto& t : pool) {
    t.join();
  }

  return winner.load(std::memory_order_relaxed);
}

bool checkFreeRegTransactionSemantic(const Transaction& tx, std::string* error, uint64_t powTarget) {
  if (tx.txType != TX_FREE_REG) {
    return fail(error, "not a TX_FREE_REG subtype");
  }
  if (!tx.inputs.empty() || !tx.outputs.empty()) {
    return fail(error, "TX_FREE_REG must have no inputs or outputs");
  }
  if (!tx.pqSignatures.empty()) {
    return fail(error, "TX_FREE_REG must not carry pqSignatures");
  }
  if (tx.unlockHeight != 0) {
    return fail(error, "TX_FREE_REG must have unlockHeight == 0");
  }

  // tx_extra must contain EXACTLY one PQ registration tag + one PoW tag, nothing else.
  std::vector<TransactionExtraField> fields;
  if (!parseTransactionExtra(tx.extra, fields)) {
    return fail(error, "TX_FREE_REG: malformed tx_extra");
  }
  int regCount = 0, powCount = 0;
  for (const auto& f : fields) {
    if (f.type() == typeid(TransactionExtraPqAccountRegistration)) ++regCount;
    else if (f.type() == typeid(TransactionExtraPow)) ++powCount;
    else return fail(error, "TX_FREE_REG: unexpected tx_extra field");
  }
  if (regCount != 1 || powCount != 1) {
    return fail(error, "TX_FREE_REG must have exactly one registration and one PoW tag");
  }
  // PoW tag must be the last field (so the nonce is the final 8 bytes).
  if (!isPowTagLastField(tx.extra)) {
    return fail(error, "TX_FREE_REG: PoW tag is not the final tx_extra field");
  }

  TransactionExtraPqAccountRegistration reg;
  TransactionExtraPow pow;
  getPqAccountRegistrationFromExtra(tx.extra, reg);
  getPowTagFromExtra(tx.extra, pow);

  if (!checkFreeRegPow(reg.viewPub, reg.spendPub, pow.refBlockHash, pow.nonce, powTarget)) {
    return fail(error, "TX_FREE_REG: anti-spam PoW not satisfied");
  }
  return true;
}

namespace {

// v2 (hidden amounts): the plain balance equation is replaced by the
// zero-opening balance proof over resolved commitments + public sums, plus a
// denomination-membership proof per hidden output. Order: cheap bindings and
// signatures first, the lattice proofs last.
bool checkPqTransactionInputsV2(const Transaction& tx,
                                const std::vector<PqResolvedInput>& resolved,
                                uint64_t minFee,
                                std::vector<Crypto::Hash>* outNullifiers,
                                std::string* error) {
  if (resolved.size() != tx.inputs.size()) {
    return fail(error, "resolved inputs size mismatch");
  }

  std::unordered_set<Crypto::Hash> nullifiers;
  std::vector<Crypto::Hash> computed;
  computed.reserve(tx.inputs.size());

  CryptoPQ::CtBalanceStatement st;
  uint64_t plainInSum = 0;
  for (size_t i = 0; i < tx.inputs.size(); ++i) {
    if (tx.inputs[i].type() != typeid(PqInput)) {
      return fail(error, "TX_PQ input is not a PqInput");
    }
    const PqInput& in = boost::get<PqInput>(tx.inputs[i]);
    if (!pqInputFieldsValid(in)) {
      return fail(error, "PqInput field has wrong length");
    }

    const PqResolvedInput& r = resolved[i];
    if (!r.exists) {
      return fail(error, "referenced output does not exist");
    }
    if (!r.isPqOutput) {
      return fail(error, "referenced output is not a PQ output");
    }

    // Ownership / authorization binding. A hidden reference binds the STORED
    // commitment's root into the spend commit, so ownership and committed
    // value cannot be split apart by a malicious relayer or resolver.
    if (r.isHidden) {
      if (r.valueCommit.size() != PQ_CT_COMMIT_SIZE) {
        return fail(error, "resolved hidden input has malformed commitment");
      }
      const CryptoPQ::Hash256 root = CryptoPQ::ctValueCommitRoot(r.valueCommit);
      const Crypto::Hash sc = toHash(CryptoPQ::ctSpendCommit(
          toDsaPub(in.authPub), toRho(in.rhoReveal), root));
      if (sc != r.spendCommit) {
        return fail(error, "hidden spend_commit mismatch");
      }
      st.hiddenInCommits.push_back(r.valueCommit);
    } else {
      const Crypto::Hash sc =
          toHash(CryptoPQ::spendCommit(toDsaPub(in.authPub), toRho(in.rhoReveal)));
      if (sc != r.spendCommit) {
        return fail(error, "spend_commit mismatch");
      }
      if (plainInSum + r.amount < plainInSum) {
        return fail(error, "input amount overflow");
      }
      plainInSum += r.amount;
    }

    // Intra-tx nullifier uniqueness (identical to v1 — the nullifier
    // derivation is unchanged for hidden outputs).
    Crypto::Hash nf = pqNullifier(in);
    if (!nullifiers.insert(nf).second) {
      return fail(error, "duplicate nullifier within transaction");
    }
    computed.push_back(nf);
  }

  uint64_t plainOutSum = 0;
  for (const auto& out : tx.outputs) {
    if (out.target.type() == typeid(PqHiddenOutput)) {
      st.hiddenOutCommits.push_back(
          boost::get<PqHiddenOutput>(out.target).valueCommit);
    } else {
      if (plainOutSum + out.amount < plainOutSum) {
        return fail(error, "output amount overflow");
      }
      plainOutSum += out.amount;
    }
  }

  // A v2 transaction MUST touch the hidden tier — either spend a hidden output
  // (shield/transfer/unshield) or create one. An all-plain v2 tx is a misused
  // v1 (and would balance-prove over an empty commitment set); reject it so the
  // hidden path is the only reason to pay the v2 proof cost.
  if (st.hiddenInCommits.empty() && st.hiddenOutCommits.empty()) {
    return fail(error, "v2 transaction touches no hidden input or output (use version 1)");
  }

  // The fee is an explicit, signed wire field in v2.
  if (minFee != 0) {
    const uint64_t floor = parameters::pqTxFeeFloor(minFee, tx.extra.size());
    if (tx.fee < floor) {
      return fail(error, "fee below minimum");
    }
  }

  st.plainInSum = plainInSum;
  st.plainOutSum = plainOutSum;
  st.fee = tx.fee;

  // ML-DSA signature verification over the v2 digest (binds commitment roots,
  // typed outputs, and the explicit fee).
  const CryptoPQ::Hash256 digest = pqSigningDigestV2(tx);
  for (size_t i = 0; i < tx.inputs.size(); ++i) {
    const PqInput& in = boost::get<PqInput>(tx.inputs[i]);
    CryptoPQ::DsaPublicKey pub = toDsaPub(in.authPub);
    CryptoPQ::DsaSignature sig;
    std::memcpy(sig.data(), tx.pqSignatures[i].data(), sig.size());
    if (!CryptoPQ::dsa_verify(pub, digest.data(), digest.size(), sig)) {
      return fail(error, "ML-DSA signature verification failed");
    }
  }

  // Supply integrity: the residual over resolved input commitments, this
  // transaction's output commitments, and the public sums opens to zero.
  if (!CryptoPQ::verifyCtBalance(st, tx.pqBalanceProof,
                                 CryptoPQ::ctBalanceContext(digest))) {
    return fail(error, "balance proof verification failed");
  }

  // Each hidden output commits to a canonical denomination (bounds every
  // committed value; with the CRT-large-q balance this replaces range proofs).
  size_t proofIdx = 0;
  for (uint32_t i = 0; i < tx.outputs.size(); ++i) {
    if (tx.outputs[i].target.type() != typeid(PqHiddenOutput)) {
      continue;
    }
    const PqHiddenOutput& po = boost::get<PqHiddenOutput>(tx.outputs[i].target);
    if (!CryptoPQ::verifyCtMembership(po.valueCommit, ctDenominations(),
                                      tx.pqMembershipProofs[proofIdx],
                                      CryptoPQ::ctMembershipContext(digest, i))) {
      return fail(error, "denomination membership proof verification failed");
    }
    ++proofIdx;
  }

  if (outNullifiers) {
    *outNullifiers = std::move(computed);
  }
  return true;
}

}  // namespace

bool checkPqTransactionInputs(const Transaction& tx,
                             const std::vector<PqResolvedInput>& resolved,
                             uint64_t minFee,
                             std::vector<Crypto::Hash>* outNullifiers,
                             std::string* error) {
  if (tx.version == TRANSACTION_VERSION_2) {
    return checkPqTransactionInputsV2(tx, resolved, minFee, outNullifiers, error);
  }
  if (resolved.size() != tx.inputs.size()) {
    return fail(error, "resolved inputs size mismatch");
  }

  std::unordered_set<Crypto::Hash> nullifiers;
  std::vector<Crypto::Hash> computed;
  computed.reserve(tx.inputs.size());

  uint64_t sumIn = 0;
  for (size_t i = 0; i < tx.inputs.size(); ++i) {
    if (tx.inputs[i].type() != typeid(PqInput)) {
      return fail(error, "TX_PQ input is not a PqInput");
    }
    const PqInput& in = boost::get<PqInput>(tx.inputs[i]);
    if (!pqInputFieldsValid(in)) {
      return fail(error, "PqInput field has wrong length");
    }

    const PqResolvedInput& r = resolved[i];
    if (!r.exists) {
      return fail(error, "referenced output does not exist");
    }
    if (!r.isPqOutput) {
      return fail(error, "referenced output is not spendable by a PQ input");
    }
    if (r.isHidden) {
      // A hidden (v2) output has no plain amount to balance against here.
      return fail(error, "hidden output can only be spent by a v2 transaction");
    }
    // NOTE: coinbase PqOutputs ARE spendable in Discrete (they are the sole
    // funds source — there is no legacy chain). Coinbase maturity
    // (minedMoneyUnlockWindow) is height-dependent, so it is enforced in the
    // chain-context layer (Blockchain::checkPqInputs via is_tx_spendheight_unlocked),
    // not here in the context-free shape/balance check.

    // Ownership / authorization binding.
    Crypto::Hash sc = toHash(CryptoPQ::spendCommit(toDsaPub(in.authPub), toRho(in.rhoReveal)));
    if (sc != r.spendCommit) {
      return fail(error, "spend_commit mismatch");
    }

    // Intra-tx nullifier uniqueness.
    Crypto::Hash nf = pqNullifier(in);
    if (!nullifiers.insert(nf).second) {
      return fail(error, "duplicate nullifier within transaction");
    }
    computed.push_back(nf);

    // Overflow-safe input sum.
    if (sumIn + r.amount < sumIn) {
      return fail(error, "input amount overflow");
    }
    sumIn += r.amount;
  }

  uint64_t sumOut = 0;
  for (const auto& out : tx.outputs) {
    if (sumOut + out.amount < sumOut) {
      return fail(error, "output amount overflow");
    }
    sumOut += out.amount;
  }

  if (sumIn < sumOut) {
    return fail(error, "outputs exceed inputs");
  }
  uint64_t fee = sumIn - sumOut;

  // Fee floor: flat minFee plus the tx_extra surcharge. Input/output counts and
  // total size are independently consensus-capped; the free-form tx_extra field
  // is the only component with a separate surcharge.
  if (minFee != 0) {
    uint64_t floor = parameters::pqTxFeeFloor(minFee, tx.extra.size());
    if (fee < floor) {
      return fail(error, "fee below minimum");
    }
  }

  // ML-DSA signature verification over the recomputed digest.
  CryptoPQ::Hash256 digest = pqSigningDigest(tx, fee);
  for (size_t i = 0; i < tx.inputs.size(); ++i) {
    const PqInput& in = boost::get<PqInput>(tx.inputs[i]);
    CryptoPQ::DsaPublicKey pub = toDsaPub(in.authPub);
    CryptoPQ::DsaSignature sig;
    std::memcpy(sig.data(), tx.pqSignatures[i].data(), sig.size());
    if (!CryptoPQ::dsa_verify(pub, digest.data(), digest.size(), sig)) {
      return fail(error, "ML-DSA signature verification failed");
    }
  }

  if (outNullifiers) {
    *outNullifiers = std::move(computed);
  }
  return true;
}

}  // namespace CryptoNote
