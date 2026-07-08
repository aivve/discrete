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

#include "LatticeZk.h"

#include <cassert>
#include <cstring>

#include "LatticePack.h"
#include "../PqHash.h"

namespace CryptoPQ {
namespace Lattice {

namespace detail {

Commitment commitZeroMap(const CommitKey& key, const std::array<Poly, kLambda>& v) {
  // Same linear map as commit(polyConst(0), v) — spelled out so callers can
  // apply it to non-ternary vectors (masks, responses) without implying an
  // opening.
  Commitment c;
  for (std::size_t i = 0; i < kMu; ++i) {
    Poly acc = v[i];
    for (std::size_t j = 0; j < kLambda - kMu; ++j) {
      acc = polyAdd(acc, polyMul(key.A0p[i][j], v[kMu + j]));
    }
    c.t0[i] = acc;
  }
  Poly acc = v[kMu];
  for (std::size_t j = 0; j < kLambda - kMu - 1; ++j) {
    acc = polyAdd(acc, polyMul(key.a1p[j], v[kMu + 1 + j]));
  }
  c.t1 = acc;
  return c;
}

Commitment reconstructW(const CommitKey& key, const Commitment& c,
                        const Poly& challenge, const std::array<Poly, kLambda>& z) {
  Commitment bz = commitZeroMap(key, z);
  Commitment cc;
  for (std::size_t i = 0; i < kMu; ++i) cc.t0[i] = polyMul(challenge, c.t0[i]);
  cc.t1 = polyMul(challenge, c.t1);
  return commitSub(bz, cc);
}

}  // namespace detail

namespace {

Hash256 transcriptHash(const char* domain, const std::vector<uint8_t>& context,
                       const CommitKey& key, const Commitment& statement,
                       uint64_t witnessNormBound, uint64_t maskGamma,
                       const Commitment& w) {
  std::vector<uint8_t> buf;
  buf.reserve(context.size() + 80 + (kMu + 1) * kD * 8);
  buf.insert(buf.end(), domain, domain + std::strlen(domain));
  buf.insert(buf.end(), key.seed.begin(), key.seed.end());
  const uint32_t ctxLen = static_cast<uint32_t>(context.size());
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((ctxLen >> (8 * i)) & 0xFF));
  buf.insert(buf.end(), context.begin(), context.end());
  // The norm bounds are statement parameters (they define the relation being
  // proven and the acceptance box): bind them so a proof cannot be presented
  // under any bound other than the one it was made for.
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((witnessNormBound >> (8 * i)) & 0xFF));
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((maskGamma >> (8 * i)) & 0xFF));
  commitmentAppendBytes(buf, statement);
  commitmentAppendBytes(buf, w);
  return sha3_256(buf.data(), buf.size());
}

bool zWithinBound(const std::array<Poly, kLambda>& z, uint64_t bound) {
  for (std::size_t i = 0; i < kLambda; ++i) {
    if (polyInfNorm(z[i]) > bound) {
      return false;
    }
  }
  return true;
}

}  // namespace

ZeroOpeningProof proveZeroOpening(const CommitKey& key, const Commitment& c,
                                  const Randomness& r, uint64_t witnessNormBound,
                                  const char* domain,
                                  const std::vector<uint8_t>& context,
                                  const std::array<uint8_t, 32>& rngSeed,
                                  uint64_t maskGamma) {
  const uint64_t bound = zBound(witnessNormBound, maskGamma);
  ZeroOpeningProof proof;
  for (uint64_t attempt = 0;; ++attempt) {
    // Fresh mask per attempt (nonce = attempt ‖ lane index).
    std::array<Poly, kLambda> y;
    for (std::size_t i = 0; i < kLambda; ++i) {
      y[i] = polyBox(rngSeed.data(), rngSeed.size(), domain,
                     (attempt << 8) | static_cast<uint64_t>(i), maskGamma - 1);
    }
    const Commitment w = detail::commitZeroMap(key, y);
    const Hash256 ch =
        transcriptHash(domain, context, key, c, witnessNormBound, maskGamma, w);
    const Poly challenge = polyChallenge(ch.data(), ch.size(), domain);

    std::array<Poly, kLambda> z;
    for (std::size_t i = 0; i < kLambda; ++i) {
      z[i] = polyAdd(y[i], polyMul(challenge, r[i]));
    }
    if (!zWithinBound(z, bound)) {
      continue;  // abort: resample the mask so z leaks nothing about r
    }
    std::memcpy(proof.challengeHash.data(), ch.data(), ch.size());
    proof.z = z;
    return proof;
  }
}

bool verifyZeroOpening(const CommitKey& key, const Commitment& c,
                       const ZeroOpeningProof& proof, uint64_t witnessNormBound,
                       const char* domain, const std::vector<uint8_t>& context,
                       uint64_t maskGamma) {
  if (!zWithinBound(proof.z, zBound(witnessNormBound, maskGamma))) {
    return false;
  }
  const Poly challenge =
      polyChallenge(proof.challengeHash.data(), proof.challengeHash.size(), domain);
  const Commitment w = detail::reconstructW(key, c, challenge, proof.z);
  const Hash256 ch =
      transcriptHash(domain, context, key, c, witnessNormBound, maskGamma, w);
  return std::memcmp(ch.data(), proof.challengeHash.data(), ch.size()) == 0;
}

Commitment balanceResidual(const std::vector<Commitment>& ins,
                           const std::vector<Commitment>& outs, uint64_t fee) {
  Commitment acc;  // zero
  for (const auto& c : ins) acc = commitAdd(acc, c);
  for (const auto& c : outs) acc = commitSub(acc, c);
  return commitSub(acc, publicValueCommitment(fee));
}

ZeroOpeningProof proveBalance(const CommitKey& key,
                              const std::vector<Commitment>& ins,
                              const std::vector<Randomness>& rIns,
                              const std::vector<Commitment>& outs,
                              const std::vector<Randomness>& rOuts,
                              uint64_t fee,
                              const std::vector<uint8_t>& context,
                              const std::array<uint8_t, 32>& rngSeed) {
  Randomness rDelta{};  // zero polys
  for (const auto& r : rIns) rDelta = randAdd(rDelta, r);
  for (const auto& r : rOuts) rDelta = randSub(rDelta, r);
  const Commitment residual = balanceResidual(ins, outs, fee);
  const uint64_t witnessBound = kEta * (rIns.size() + rOuts.size());
  return proveZeroOpening(key, residual, rDelta, witnessBound,
                          kDomainFsBalance, context, rngSeed);
}

bool verifyBalance(const CommitKey& key, const std::vector<Commitment>& ins,
                   const std::vector<Commitment>& outs, uint64_t fee,
                   std::size_t nIns, std::size_t nOuts,
                   const ZeroOpeningProof& proof,
                   const std::vector<uint8_t>& context) {
  const Commitment residual = balanceResidual(ins, outs, fee);
  const uint64_t witnessBound = kEta * (nIns + nOuts);
  return verifyZeroOpening(key, residual, proof, witnessBound,
                           kDomainFsBalance, context);
}

namespace {

// zBound underflows (statement unprovable) when the mask cannot cover the
// witness; serialization callers must treat that as "no valid layout".
bool zBoundValid(uint64_t witnessNormBound, uint64_t maskGamma) {
  return maskGamma > 1 + kKappa * witnessNormBound;
}

}  // namespace

std::size_t zeroOpeningProofSize(uint64_t witnessNormBound, uint64_t maskGamma) {
  if (!zBoundValid(witnessNormBound, maskGamma)) {
    return 0;
  }
  const std::size_t bits =
      kLambda * kD * bitsForBound(zBound(witnessNormBound, maskGamma));
  return 32 + (bits + 7) / 8;
}

std::vector<uint8_t> serializeZeroOpeningProof(const ZeroOpeningProof& proof,
                                               uint64_t witnessNormBound,
                                               uint64_t maskGamma) {
  assert(zBoundValid(witnessNormBound, maskGamma));
  const uint64_t bound = zBound(witnessNormBound, maskGamma);
  BitWriter w;
  for (uint8_t b : proof.challengeHash) w.write(b, 8);
  bool ok = true;
  for (const auto& p : proof.z) ok &= packPolyCentered(w, p, bound);
  assert(ok);
  (void)ok;
  return w.take();
}

bool parseZeroOpeningProof(const std::vector<uint8_t>& bytes,
                           uint64_t witnessNormBound, ZeroOpeningProof& out,
                           uint64_t maskGamma) {
  if (!zBoundValid(witnessNormBound, maskGamma)) {
    return false;
  }
  if (bytes.size() != zeroOpeningProofSize(witnessNormBound, maskGamma)) {
    return false;
  }
  BitReader r(bytes);
  for (auto& b : out.challengeHash) b = static_cast<uint8_t>(r.read(8));
  const uint64_t bound = zBound(witnessNormBound, maskGamma);
  for (auto& p : out.z) {
    if (!unpackPolyCentered(r, p, bound)) {
      return false;
    }
  }
  // Canonical padding: the unused bits of the final byte must be zero.
  return serializeZeroOpeningProof(out, witnessNormBound, maskGamma) == bytes;
}

}  // namespace Lattice
}  // namespace CryptoPQ
