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

#include "PqShield.h"

#include <cassert>
#include <cstring>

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

// Prover-local seed branch for the pseudo-commitment randomness. Not a wire
// domain (rPseudo never leaves the prover); distinct string anyway.
constexpr char kPseudoSeedTag[] = "discrete-pq-shield-pseudo-mask-v1";

// aad = outContext (32) ‖ shieldCommitRoot (32): tampering with EITHER
// on-chain commitment breaks the owner's decrypt, mirroring the hidden tier.
std::array<uint8_t, 64> makeShieldAad(const Hash256& outContext,
                                      const Hash256& root) {
  std::array<uint8_t, 64> aad{};
  std::memcpy(aad.data(), outContext.data(), 32);
  std::memcpy(aad.data() + 32, root.data(), 32);
  return aad;
}

}  // namespace

// --- Per-output derivations ------------------------------------------------------

Lattice::SerialSecret shieldSerialSecret(const KemShared& ss,
                                         const Hash256& outContext) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(96);
  appendDomain(buf, kDomainShieldSerialSecret);
  appendBytes(buf, ss.data(), ss.size());
  appendBytes(buf, outContext.data(), outContext.size());
  const Hash256 h = sha3_256(buf.data(), buf.size());
  Lattice::SerialSecret s{};
  std::memcpy(s.data(), h.data(), 32);
  return s;
}

Hash256 shieldLeafSeed(const KemShared& ss, const Hash256& outContext) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(96);
  appendDomain(buf, kDomainShieldLeafMask);
  appendBytes(buf, ss.data(), ss.size());
  appendBytes(buf, outContext.data(), outContext.size());
  return sha3_256(buf.data(), buf.size());
}

Lattice::Randomness shieldLeafRandomness(const Hash256& leafSeed) noexcept {
  return sampleRandomness(leafSeed.data(), leafSeed.size(), 0);
}

Hash256 shieldCommitRoot(const std::vector<uint8_t>& leafCommit,
                         const std::vector<uint8_t>& valueCommit) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(32 + leafCommit.size() + valueCommit.size());
  appendDomain(buf, kDomainShieldCommitRoot);
  appendBytes(buf, leafCommit.data(), leafCommit.size());
  appendBytes(buf, valueCommit.data(), valueCommit.size());
  return sha3_256(buf.data(), buf.size());
}

// --- Build -------------------------------------------------------------------------

PqBuiltShieldedOutput buildPqShieldedOutput(const KemCiphertext& kemCt,
                                            const KemShared& ss,
                                            const Hash256& inputsHash,
                                            uint32_t outputIndex,
                                            uint8_t denomIdx,
                                            uint64_t value,
                                            const Rho& rho,
                                            uint64_t subaddrIndexT) {
  PqBuiltShieldedOutput out;
  out.kemCt = kemCt;
  out.rho = rho;
  out.denomIdx = denomIdx;
  out.value = value;

  out.outContext = outContext(inputsHash, kemCt, outputIndex, subaddrIndexT);
  out.blindSeed = ctBlindSeed(ss, out.outContext);
  out.leafSeed = shieldLeafSeed(ss, out.outContext);
  out.serial = shieldSerialSecret(ss, out.outContext);

  const Randomness rValue = ctRandomness(out.blindSeed);
  out.valueCommit =
      serializeCtCommitment(commitValue(ctCommitKey(), value, rValue));
  const Randomness rLeaf = shieldLeafRandomness(out.leafSeed);
  out.leafCommit =
      serializeCtCommitment(commitSerial(ctCommitKey(), out.serial, rLeaf));

  const Hash256 aeadKey = deriveAeadKey(ss, out.outContext);
  AeadNonce nonce{};  // 12 zero bytes — safe, the AEAD key is unique per output
  const std::array<uint8_t, 64> aad = makeShieldAad(
      out.outContext, shieldCommitRoot(out.leafCommit, out.valueCommit));

  // Plaintext: rho (32) || LE64(T) (8) || denomIdx (1) = 41 bytes — identical
  // layout to the hidden tier (serial and leaf seed are DERIVED, not carried).
  std::array<uint8_t, 41> plaintext{};
  std::memcpy(plaintext.data(), rho.data(), 32);
  for (int i = 0; i < 8; ++i)
    plaintext[32 + i] = static_cast<uint8_t>((subaddrIndexT >> (8 * i)) & 0xFF);
  plaintext[40] = denomIdx;

  out.encPayload = aead_encrypt(aeadKey, nonce, aad.data(), aad.size(),
                                plaintext.data(), plaintext.size());
  return out;
}

PqBuiltShieldedOutput buildPqShieldedOutput(const KemPublicKey& ownViewPub,
                                            const Hash256& inputsHash,
                                            uint32_t outputIndex,
                                            uint8_t denomIdx,
                                            uint64_t value,
                                            uint64_t subaddrIndexT) {
  std::pair<KemCiphertext, KemShared> enc = kem_encaps(ownViewPub);
  Rho rho;
  secure_random_bytes(rho.data(), rho.size());
  return buildPqShieldedOutput(enc.first, enc.second, inputsHash, outputIndex,
                               denomIdx, value, rho, subaddrIndexT);
}

// --- Scan --------------------------------------------------------------------------

namespace {

bool shieldScanShapesValid(const PqShieldScanOutput& out) {
  return out.encPayload.size() == PQ_ENC_PAYLOAD_CT_SIZE &&
         out.leafCommit.size() == PQ_CT_COMMIT_SIZE &&
         out.valueCommit.size() == PQ_CT_COMMIT_SIZE;
}

std::optional<PqOwnedShieldedCoin> tryShieldScan(
    const KemShared& ss, const Hash256& inputsHash,
    const PqShieldScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t subaddrIndexT) {
  const Hash256 ctx = outContext(inputsHash, out.kemCt, out.outputIndex,
                                 subaddrIndexT);
  const Hash256 aeadKey = deriveAeadKey(ss, ctx);
  AeadNonce nonce{};
  const std::array<uint8_t, 64> aad =
      makeShieldAad(ctx, shieldCommitRoot(out.leafCommit, out.valueCommit));

  auto pt = aead_decrypt(aeadKey, nonce, aad.data(), aad.size(),
                         out.encPayload.data(), out.encPayload.size());
  if (!pt || pt->size() != 41) {
    return std::nullopt;
  }

  PqOwnedShieldedCoin rec;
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

  // BOTH on-chain commitments must equal the re-derived ones — a coin the
  // owner could not spend (or whose serial it could not reveal) is not a coin.
  rec.blindSeed = ctBlindSeed(ss, ctx);
  const Randomness rValue = ctRandomness(rec.blindSeed);
  if (serializeCtCommitment(commitValue(ctCommitKey(), rec.amount, rValue)) !=
      out.valueCommit) {
    return std::nullopt;
  }
  rec.leafSeed = shieldLeafSeed(ss, ctx);
  rec.serial = shieldSerialSecret(ss, ctx);
  const Randomness rLeaf = shieldLeafRandomness(rec.leafSeed);
  if (serializeCtCommitment(commitSerial(ctCommitKey(), rec.serial, rLeaf)) !=
      out.leafCommit) {
    return std::nullopt;
  }
  return rec;
}

}  // namespace

std::optional<PqOwnedShieldedCoin> scanPqShieldedOutput(
    const KemSecretKey& viewSk, const Hash256& inputsHash,
    const PqShieldScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t subaddrIndexT) {
  if (!shieldScanShapesValid(out)) {
    return std::nullopt;
  }
  const KemShared ss = kem_decaps(viewSk, out.kemCt);
  return tryShieldScan(ss, inputsHash, out, denominations, subaddrIndexT);
}

std::optional<PqOwnedShieldedCoin> scanPqShieldedOutputTWindow(
    const KemSecretKey& viewSk, const Hash256& inputsHash,
    const PqShieldScanOutput& out, const std::vector<uint64_t>& denominations,
    uint64_t maxT) {
  if (!shieldScanShapesValid(out)) {
    return std::nullopt;
  }
  const KemShared ss = kem_decaps(viewSk, out.kemCt);
  for (uint64_t t = 0; t < maxT; ++t) {
    auto rec = tryShieldScan(ss, inputsHash, out, denominations, t);
    if (rec) {
      return rec;
    }
  }
  return std::nullopt;
}

// --- Spend -------------------------------------------------------------------------

std::size_t shieldWindowLevels(std::size_t n) {
  std::size_t k = 1;
  while ((std::size_t(1) << k) < n) ++k;
  return k;
}

namespace {

// Parse and shift the window into the two padded statement vectors. False on
// any malformed record (non-canonical bytes, shape mismatch, over cap).
bool windowStatements(const PqShieldWindow& window,
                      const Lattice::SerialSecret& serial,
                      const Commitment& cPseudo,
                      std::vector<Commitment>& stmts1,
                      std::vector<Commitment>& stmts2) {
  const std::size_t count = window.leaves.size();
  if (count == 0 || count > PQ_SHIELD_MAX_WINDOW ||
      window.values.size() != count) {
    return false;
  }
  const Commitment serialShift = publicPolyCommitment(serialSecretToPoly(serial));
  std::size_t n = 2;
  while (n < count) n <<= 1;
  stmts1.clear();
  stmts2.clear();
  stmts1.reserve(n);
  stmts2.reserve(n);
  for (std::size_t j = 0; j < count; ++j) {
    Commitment leaf, value;
    if (!parseCtCommitment(window.leaves[j], leaf) ||
        !parseCtCommitment(window.values[j], value)) {
      return false;
    }
    stmts1.push_back(commitSub(leaf, serialShift));
    stmts2.push_back(commitSub(value, cPseudo));
  }
  while (stmts1.size() < n) {
    stmts1.push_back(stmts1.back());  // multiset padding, both legs alike
    stmts2.push_back(stmts2.back());
  }
  return true;
}

}  // namespace

std::optional<PqShieldSpendProof> provePqShieldSpend(
    const PqShieldWindow& window, std::size_t windowIndex,
    const PqOwnedShieldedCoin& coin, const std::vector<uint8_t>& context,
    const std::array<uint8_t, 32>& rngSeed) {
  const std::size_t count = window.leaves.size();
  if (count == 0 || count > PQ_SHIELD_MAX_WINDOW ||
      window.values.size() != count || windowIndex >= count) {
    return std::nullopt;
  }

  // The witness must open the named window records exactly.
  const Randomness rLeaf = shieldLeafRandomness(coin.leafSeed);
  const Randomness rValue = ctRandomness(coin.blindSeed);
  if (serializeCtCommitment(commitSerial(ctCommitKey(), coin.serial, rLeaf)) !=
          window.leaves[windowIndex] ||
      serializeCtCommitment(commitValue(ctCommitKey(), coin.amount, rValue)) !=
          window.values[windowIndex]) {
    return std::nullopt;
  }

  PqShieldSpendProof out;
  out.serial = coin.serial;

  // Pseudo-commitment: same value, fresh randomness from the caller's seed.
  {
    std::vector<uint8_t> buf(rngSeed.begin(), rngSeed.end());
    appendDomain(buf, kPseudoSeedTag);
    const Hash256 ps = sha3_256(buf.data(), buf.size());
    out.rPseudo = sampleRandomness(ps.data(), ps.size(), 0);
  }
  const Commitment cPseudo = commitValue(ctCommitKey(), coin.amount, out.rPseudo);
  out.cPseudo = serializeCtCommitment(cPseudo);

  std::vector<Commitment> stmts1, stmts2;
  if (!windowStatements(window, coin.serial, cPseudo, stmts1, stmts2)) {
    return std::nullopt;
  }

  // Bind the revealed values into the Fiat-Shamir context explicitly (the
  // statement sets already pin them; this keeps the binding direct).
  std::vector<uint8_t> ctx = context;
  appendBytes(ctx, coin.serial.data(), coin.serial.size());
  appendBytes(ctx, out.cPseudo.data(), out.cPseudo.size());

  const std::size_t k = shieldWindowLevels(count);
  const LogPairProof proof = proveLogPair(
      ctCommitKey(), ctVecCommitKey(k), stmts1, stmts2, windowIndex, rLeaf,
      PQ_SHIELD_LEAF_WITNESS_BOUND, randSub(rValue, out.rPseudo),
      PQ_SHIELD_VALUE_WITNESS_BOUND, ctx, rngSeed);
  out.proof = serializeLogPairProof(proof, k, PQ_SHIELD_LEAF_WITNESS_BOUND,
                                    PQ_SHIELD_VALUE_WITNESS_BOUND);
  return out;
}

bool verifyPqShieldSpend(const PqShieldWindow& window,
                         const Lattice::SerialSecret& serial,
                         const std::vector<uint8_t>& cPseudo,
                         const std::vector<uint8_t>& proofBytes,
                         const std::vector<uint8_t>& context) {
  const std::size_t count = window.leaves.size();
  if (count == 0 || count > PQ_SHIELD_MAX_WINDOW ||
      window.values.size() != count) {
    return false;
  }
  Commitment cPseudoCommit;
  if (!parseCtCommitment(cPseudo, cPseudoCommit)) {
    return false;
  }
  std::vector<Commitment> stmts1, stmts2;
  if (!windowStatements(window, serial, cPseudoCommit, stmts1, stmts2)) {
    return false;
  }
  const std::size_t k = shieldWindowLevels(count);
  LogPairProof proof;
  if (!parseLogPairProof(proofBytes, k, PQ_SHIELD_LEAF_WITNESS_BOUND,
                         PQ_SHIELD_VALUE_WITNESS_BOUND, proof)) {
    return false;
  }
  std::vector<uint8_t> ctx = context;
  appendBytes(ctx, serial.data(), serial.size());
  appendBytes(ctx, cPseudo.data(), cPseudo.size());
  return verifyLogPair(ctCommitKey(), ctVecCommitKey(k), stmts1, stmts2, proof,
                       PQ_SHIELD_LEAF_WITNESS_BOUND,
                       PQ_SHIELD_VALUE_WITNESS_BOUND, ctx);
}

std::size_t pqShieldSpendProofSize(std::size_t windowCount) {
  const std::size_t k = shieldWindowLevels(windowCount);
  const GkAggregateBounds agg1 =
      gkAggregateBounds(k, PQ_SHIELD_LEAF_WITNESS_BOUND);
  const GkAggregateBounds agg2 =
      gkAggregateBounds(k, PQ_SHIELD_VALUE_WITNESS_BOUND);
  const uint64_t fBound = kGkAlpha - 2;
  const uint64_t zVecBound = kGkGammaR - 1 - kKappa * kEta;
  const std::size_t lv = vecRandLen(k);

  std::size_t bits = 0;
  bits += 32 * 8;                                // challenge seed
  bits += 2 * (kMu + k) * kD * 48;               // B, C
  bits += 2 * k * (kMu + 1) * kD * 48;           // E1, E2
  bits += k * kD * bitsForBound(fBound);         // f
  bits += 2 * lv * kD * bitsForBound(zVecBound); // zB, zC
  bits += 32 * 8 + kLambda * kD *
              bitsForBound(zBound(agg1.witnessBound, agg1.maskGamma));
  bits += 32 * 8 + kLambda * kD *
              bitsForBound(zBound(agg2.witnessBound, agg2.maskGamma));
  return (bits + 7) / 8;
}

}  // namespace CryptoPQ
