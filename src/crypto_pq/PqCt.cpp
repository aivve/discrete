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

#include "PqCt.h"

#include <cassert>
#include <cstring>
#include <memory>
#include <mutex>

#include "PqAead.h"
#include "PqRandom.h"
#include "lattice/LatticePack.h"

namespace CryptoPQ {

namespace {

using namespace Lattice;

void appendDomain(std::vector<uint8_t>& buf, const char* domain) {
  buf.insert(buf.end(), domain, domain + std::strlen(domain));
}

void appendBytes(std::vector<uint8_t>& buf, const void* data, std::size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(data);
  buf.insert(buf.end(), p, p + len);
}

void appendLe32(std::vector<uint8_t>& buf, uint32_t v) {
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

void appendLe64(std::vector<uint8_t>& buf, uint64_t v) {
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

}  // namespace

// --- Pinned commitment keys ---------------------------------------------------

std::array<uint8_t, 32> ctCommitKeySeed() {
  const Hash256 h = sha3_256(kCtCommitKeySeedTag, std::strlen(kCtCommitKeySeedTag));
  std::array<uint8_t, 32> seed{};
  std::memcpy(seed.data(), h.data(), 32);
  return seed;
}

const CommitKey& ctCommitKey() {
  static const CommitKey key = expandCommitKey(ctCommitKeySeed());
  return key;
}

const VecCommitKey& ctVecCommitKey(std::size_t k) {
  // The canonical table needs k = 6; small k values appear only in tests.
  constexpr std::size_t kMaxLevels = PQ_CT_MAX_MEMBERSHIP_LEVELS;
  assert(k >= 1 && k <= kMaxLevels);
  static std::mutex mtx;
  static std::unique_ptr<VecCommitKey> cache[kMaxLevels + 1];
  std::lock_guard<std::mutex> lock(mtx);
  if (!cache[k]) {
    cache[k].reset(new VecCommitKey(expandVecCommitKey(ctCommitKeySeed(), k)));
  }
  return *cache[k];
}

std::size_t ctMembershipLevels(std::size_t n) {
  std::size_t k = 1;
  while ((std::size_t(1) << k) < n) ++k;
  return k;
}

// --- Commitment serialization -------------------------------------------------

std::vector<uint8_t> serializeCtCommitment(const Commitment& c) {
  BitWriter w;
  for (const auto& p : c.t0) packPolyFull(w, p);
  packPolyFull(w, c.t1);
  std::vector<uint8_t> bytes = w.take();
  assert(bytes.size() == PQ_CT_COMMIT_SIZE);
  return bytes;
}

bool parseCtCommitment(const std::vector<uint8_t>& bytes, Commitment& out) {
  if (bytes.size() != PQ_CT_COMMIT_SIZE) {
    return false;
  }
  BitReader r(bytes);
  for (auto& p : out.t0) {
    if (!unpackPolyFull(r, p)) return false;  // rejects coeffs >= q (canonical)
  }
  return unpackPolyFull(r, out.t1);
  // (kMu+1)*kD*48 bits is a whole number of bytes: no padding bits exist.
}

// --- Per-output derivations ---------------------------------------------------

Hash256 ctBlindSeed(const KemShared& ss, const Hash256& outContext) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(64 + 64);
  appendDomain(buf, kReservedCtMask);
  appendBytes(buf, ss.data(), ss.size());
  appendBytes(buf, outContext.data(), outContext.size());
  return sha3_256(buf.data(), buf.size());
}

Randomness ctRandomness(const Hash256& blindSeed) noexcept {
  return sampleRandomness(blindSeed.data(), blindSeed.size(), 0);
}

Hash256 ctValueCommitRoot(const std::vector<uint8_t>& serializedCommit) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(32 + serializedCommit.size());
  appendDomain(buf, kDomainCtCommitRoot);
  appendBytes(buf, serializedCommit.data(), serializedCommit.size());
  return sha3_256(buf.data(), buf.size());
}

Hash256 ctSpendCommit(const DsaPublicKey& spendPub, const Rho& rho,
                      const Hash256& valueCommitRoot) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(32 + spendPub.size() + 64);
  appendDomain(buf, kDomainCtSpendCommit);
  appendBytes(buf, spendPub.data(), spendPub.size());
  appendBytes(buf, rho.data(), rho.size());
  appendBytes(buf, valueCommitRoot.data(), valueCommitRoot.size());
  return sha3_256(buf.data(), buf.size());
}

// --- Sender -------------------------------------------------------------------

namespace {

// aad = outContext (32) || valueCommitRoot (32): replaces the plain tier's
// LE64(amount) binding, so a tampered on-chain commitment breaks the
// recipient's decrypt exactly like a tampered plain amount does in v1.
std::array<uint8_t, 64> makeCtAad(const Hash256& outContext, const Hash256& root) {
  std::array<uint8_t, 64> aad{};
  std::memcpy(aad.data(), outContext.data(), 32);
  std::memcpy(aad.data() + 32, root.data(), 32);
  return aad;
}

}  // namespace

PqBuiltHiddenOutput buildPqHiddenOutput(const KemCiphertext& kemCt,
                                        const KemShared& ss,
                                        const DsaPublicKey& recipientSpendPub,
                                        const Hash256& inputsHash,
                                        uint32_t outputIndex,
                                        uint8_t denomIdx,
                                        uint64_t value,
                                        const Rho& rho,
                                        uint64_t subaddrIndexT) {
  PqBuiltHiddenOutput out;
  out.kemCt = kemCt;
  out.rho = rho;
  out.denomIdx = denomIdx;
  out.value = value;

  out.outContext = outContext(inputsHash, kemCt, outputIndex, subaddrIndexT);
  out.blindSeed = ctBlindSeed(ss, out.outContext);

  const Randomness r = ctRandomness(out.blindSeed);
  out.valueCommit = serializeCtCommitment(commitValue(ctCommitKey(), value, r));
  const Hash256 root = ctValueCommitRoot(out.valueCommit);

  const Hash256 aeadKey = deriveAeadKey(ss, out.outContext);
  AeadNonce nonce{};  // 12 zero bytes — safe, the AEAD key is unique per output
  const std::array<uint8_t, 64> aad = makeCtAad(out.outContext, root);

  // Plaintext: rho (32) || LE64(T) (8) || denomIdx (1) = 41 bytes.
  std::array<uint8_t, 41> plaintext{};
  std::memcpy(plaintext.data(), rho.data(), 32);
  for (int i = 0; i < 8; ++i)
    plaintext[32 + i] = static_cast<uint8_t>((subaddrIndexT >> (8 * i)) & 0xFF);
  plaintext[40] = denomIdx;

  out.encPayload = aead_encrypt(aeadKey, nonce, aad.data(), aad.size(),
                                plaintext.data(), plaintext.size());
  out.spendCommit = ctSpendCommit(recipientSpendPub, rho, root);
  return out;
}

PqBuiltHiddenOutput buildPqHiddenOutput(const KemPublicKey& recipientViewPub,
                                        const DsaPublicKey& recipientSpendPub,
                                        const Hash256& inputsHash,
                                        uint32_t outputIndex,
                                        uint8_t denomIdx,
                                        uint64_t value,
                                        uint64_t subaddrIndexT) {
  std::pair<KemCiphertext, KemShared> enc = kem_encaps(recipientViewPub);
  Rho rho;
  secure_random_bytes(rho.data(), rho.size());
  return buildPqHiddenOutput(enc.first, enc.second, recipientSpendPub,
                             inputsHash, outputIndex, denomIdx, value, rho,
                             subaddrIndexT);
}

// --- Receiver -----------------------------------------------------------------

namespace {

// One (ss, T, spendPub) recognition attempt. Nullopt = not ours OR tampered —
// callers keep the two indistinguishable (garbage-output discipline, spec §7).
std::optional<PqOwnedHiddenOutput> tryCtScan(
    const DsaPublicKey& spendPub, const KemShared& ss, const Hash256& inputsHash,
    const PqCtScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t subaddrIndexT) {
  const Hash256 ctx = outContext(inputsHash, out.kemCt, out.outputIndex,
                                 subaddrIndexT);
  const Hash256 root = ctValueCommitRoot(out.valueCommit);
  const Hash256 aeadKey = deriveAeadKey(ss, ctx);
  AeadNonce nonce{};
  const std::array<uint8_t, 64> aad = makeCtAad(ctx, root);

  auto pt = aead_decrypt(aeadKey, nonce, aad.data(), aad.size(),
                         out.encPayload.data(), out.encPayload.size());
  if (!pt || pt->size() != 41) {
    return std::nullopt;
  }

  PqOwnedHiddenOutput rec;
  rec.outputIndex = out.outputIndex;
  rec.outContext = ctx;
  std::memcpy(rec.rho.data(), pt->data(), 32);
  uint64_t t = 0;
  for (int i = 0; i < 8; ++i) t |= static_cast<uint64_t>((*pt)[32 + i]) << (8 * i);
  if (t != subaddrIndexT) {
    return std::nullopt;
  }
  rec.subaddrIndexT = t;
  rec.denomIdx = (*pt)[40];
  if (rec.denomIdx >= denominations.size()) {
    return std::nullopt;
  }
  rec.amount = denominations[rec.denomIdx];

  // The on-chain commitment MUST equal the one re-derived from the decrypted
  // denomination and the derived blinding — otherwise the "payment" opens to
  // nothing the wallet could ever prove or spend against.
  rec.blindSeed = ctBlindSeed(ss, ctx);
  const Randomness r = ctRandomness(rec.blindSeed);
  if (serializeCtCommitment(commitValue(ctCommitKey(), rec.amount, r)) !=
      out.valueCommit) {
    return std::nullopt;
  }

  // Ownership binding, extended with the value-commitment root.
  const Hash256 sc = ctSpendCommit(spendPub, rec.rho, root);
  if (std::memcmp(sc.data(), out.spendCommit.data(), 32) != 0) {
    return std::nullopt;
  }
  return rec;
}

bool ctScanShapesValid(const PqCtScanOutput& out) {
  return out.encPayload.size() == PQ_ENC_PAYLOAD_CT_SIZE &&
         out.valueCommit.size() == PQ_CT_COMMIT_SIZE;
}

}  // namespace

std::optional<PqOwnedHiddenOutput> scanPqHiddenOutput(
    const PqScanKeys& keys, const Hash256& inputsHash,
    const PqCtScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t subaddrIndexT) {
  if (!ctScanShapesValid(out)) {
    return std::nullopt;
  }
  const KemShared ss = kem_decaps(keys.viewSk, out.kemCt);
  return tryCtScan(keys.spendPub, ss, inputsHash, out, denominations,
                   subaddrIndexT);
}

std::optional<PqOwnedHiddenOutput> scanPqHiddenOutputTWindow(
    const PqScanKeys& keys, const Hash256& inputsHash,
    const PqCtScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t maxT) {
  if (!ctScanShapesValid(out)) {
    return std::nullopt;
  }
  const KemShared ss = kem_decaps(keys.viewSk, out.kemCt);
  for (uint64_t t = 0; t < maxT; ++t) {
    auto rec = tryCtScan(keys.spendPub, ss, inputsHash, out, denominations, t);
    if (rec) {
      return rec;
    }
  }
  return std::nullopt;
}

std::optional<PqCtAggregateOwned> scanPqHiddenOutputAggregate(
    const KemSecretKey& viewSk, const std::vector<DsaPublicKey>& spendPubs,
    const Hash256& inputsHash, const PqCtScanOutput& out,
    const std::vector<uint64_t>& denominations) {
  if (!ctScanShapesValid(out) || spendPubs.empty()) {
    return std::nullopt;
  }
  const KemShared ss = kem_decaps(viewSk, out.kemCt);
  for (std::size_t t = 0; t < spendPubs.size(); ++t) {
    auto rec = tryCtScan(spendPubs[t], ss, inputsHash, out, denominations, t);
    if (rec) {
      PqCtAggregateOwned agg;
      agg.record = *rec;
      agg.spendPubIndex = t;
      return agg;
    }
  }
  return std::nullopt;
}

// --- Denomination-membership proof --------------------------------------------

std::vector<uint8_t> proveCtMembership(const std::vector<uint8_t>& valueCommit,
                                       const std::vector<uint64_t>& denominations,
                                       std::size_t denomIdx,
                                       const Randomness& r,
                                       const std::vector<uint8_t>& context,
                                       const std::array<uint8_t, 32>& rngSeed) {
  Commitment c;
  if (denominations.empty() || denomIdx >= denominations.size() ||
      !parseCtCommitment(valueCommit, c)) {
    return {};
  }
  const std::size_t k = ctMembershipLevels(denominations.size());
  if (k > PQ_CT_MAX_MEMBERSHIP_LEVELS) {
    return {};  // set too large for the proof-parameter envelope
  }
  const LogOneOutOfManyProof proof =
      proveValueInSetLog(ctCommitKey(), ctVecCommitKey(k), c, denominations,
                         denomIdx, r, context, rngSeed);
  return serializeLogProof(proof, k, kEta);
}

bool verifyCtMembership(const std::vector<uint8_t>& valueCommit,
                        const std::vector<uint64_t>& denominations,
                        const std::vector<uint8_t>& proofBytes,
                        const std::vector<uint8_t>& context) {
  Commitment c;
  if (denominations.empty() || !parseCtCommitment(valueCommit, c)) {
    return false;
  }
  const std::size_t k = ctMembershipLevels(denominations.size());
  if (k > PQ_CT_MAX_MEMBERSHIP_LEVELS) {
    return false;  // reject BEFORE ctVecCommitKey — its cache is sized to 8
  }
  LogOneOutOfManyProof proof;
  if (!parseLogProof(proofBytes, k, kEta, proof)) {
    return false;
  }
  // Canonical bytes: exactly one representation per proof value.
  if (serializeLogProof(proof, k, kEta) != proofBytes) {
    return false;
  }
  return verifyValueInSetLog(ctCommitKey(), ctVecCommitKey(k), c,
                             denominations, proof, context);
}

// --- Balance proof --------------------------------------------------------------

namespace {

// Builds the residual commitment both sides agree on. False on malformed
// commitments or value sums outside [0, q) (the consensus layer caps sums at
// the total supply long before this, but the algebra must never see >= q).
bool ctBalanceResidual(const CtBalanceStatement& st, Commitment& out) {
  if (st.plainOutSum + st.fee < st.plainOutSum) {
    return false;  // uint64 overflow
  }
  const uint64_t plainOutPlusFee = st.plainOutSum + st.fee;
  if (st.plainInSum >= kQ || plainOutPlusFee >= kQ) {
    return false;
  }
  Commitment acc;  // zero
  Commitment c;
  for (const auto& bytes : st.hiddenInCommits) {
    if (!parseCtCommitment(bytes, c)) return false;
    acc = commitAdd(acc, c);
  }
  acc = commitAdd(acc, publicValueCommitment(st.plainInSum));
  for (const auto& bytes : st.hiddenOutCommits) {
    if (!parseCtCommitment(bytes, c)) return false;
    acc = commitSub(acc, c);
  }
  acc = commitSub(acc, publicValueCommitment(plainOutPlusFee));
  out = acc;
  return true;
}

uint64_t ctBalanceWitnessBound(const CtBalanceStatement& st) {
  return kEta * (st.hiddenInCommits.size() + st.hiddenOutCommits.size());
}

}  // namespace

std::vector<uint8_t> proveCtBalance(const CtBalanceStatement& st,
                                    const std::vector<Randomness>& rIns,
                                    const std::vector<Randomness>& rOuts,
                                    const std::vector<uint8_t>& context,
                                    const std::array<uint8_t, 32>& rngSeed) {
  if (rIns.size() != st.hiddenInCommits.size() ||
      rOuts.size() != st.hiddenOutCommits.size()) {
    return {};
  }
  Commitment residual;
  if (!ctBalanceResidual(st, residual)) {
    return {};
  }
  Randomness rDelta{};  // zero polys
  for (const auto& r : rIns) rDelta = randAdd(rDelta, r);
  for (const auto& r : rOuts) rDelta = randSub(rDelta, r);

  const uint64_t bound = ctBalanceWitnessBound(st);
  const ZeroOpeningProof proof = proveZeroOpening(
      ctCommitKey(), residual, rDelta, bound, kDomainFsBalance, context, rngSeed);
  return serializeZeroOpeningProof(proof, bound);
}

bool verifyCtBalance(const CtBalanceStatement& st,
                     const std::vector<uint8_t>& proofBytes,
                     const std::vector<uint8_t>& context) {
  Commitment residual;
  if (!ctBalanceResidual(st, residual)) {
    return false;
  }
  const uint64_t bound = ctBalanceWitnessBound(st);
  ZeroOpeningProof proof;
  if (!parseZeroOpeningProof(proofBytes, bound, proof)) {
    return false;  // includes exact-size and canonical-padding rejection
  }
  return verifyZeroOpening(ctCommitKey(), residual, proof, bound,
                           kDomainFsBalance, context);
}

// --- v2 signing digest ----------------------------------------------------------

Hash256 ctTxSigningDigest(const UnsignedTxV2& tx) noexcept {
  std::vector<uint8_t> buf;
  appendDomain(buf, kDomainCtTxSign);
  buf.push_back(tx.version);
  buf.push_back(tx.txType);
  appendLe64(buf, tx.unlockHeight);
  appendLe32(buf, static_cast<uint32_t>(tx.inputs.size()));
  for (const auto& in : tx.inputs) {
    appendBytes(buf, in.prevTxid.data(), in.prevTxid.size());
    appendLe32(buf, in.prevOutIndex);
    appendBytes(buf, in.authPub.data(), in.authPub.size());
    appendBytes(buf, in.rhoReveal.data(), in.rhoReveal.size());
  }
  appendLe32(buf, static_cast<uint32_t>(tx.outputs.size()));
  for (const auto& out : tx.outputs) {
    buf.push_back(out.type);
    appendLe64(buf, out.amount);
    appendLe64(buf, out.unlockHeight);
    appendLe32(buf, static_cast<uint32_t>(out.encPayload.size()));
    appendBytes(buf, out.kemCt.data(), out.kemCt.size());
    appendBytes(buf, out.encPayload.data(), out.encPayload.size());
    appendBytes(buf, out.spendCommit.data(), out.spendCommit.size());
    if (out.type == 0x11) {
      appendBytes(buf, out.valueCommitRoot.data(), out.valueCommitRoot.size());
    }
  }
  appendLe32(buf, static_cast<uint32_t>(tx.extra.size()));
  appendBytes(buf, tx.extra.data(), tx.extra.size());
  appendLe64(buf, tx.fee);
  return sha3_256(buf.data(), buf.size());
}

std::vector<uint8_t> ctBalanceContext(const Hash256& signingDigest) {
  return std::vector<uint8_t>(signingDigest.begin(), signingDigest.end());
}

std::vector<uint8_t> ctMembershipContext(const Hash256& signingDigest,
                                         uint32_t outputIndex) {
  std::vector<uint8_t> ctx(signingDigest.begin(), signingDigest.end());
  appendLe32(ctx, outputIndex);
  return ctx;
}

}  // namespace CryptoPQ
