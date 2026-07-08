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

#include "LatticeOneOutOfMany.h"

#include <cassert>
#include <cstring>

#include "../PqHash.h"
#include "LatticePack.h"

namespace CryptoPQ {
namespace Lattice {

namespace {

Hash256 masterHash(const std::vector<uint8_t>& context, const CommitKey& key,
                   const std::vector<Commitment>& statements,
                   uint64_t witnessNormBound,
                   const std::vector<Commitment>& ws) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), kDomainFsOneOutOfMany,
             kDomainFsOneOutOfMany + std::strlen(kDomainFsOneOutOfMany));
  buf.insert(buf.end(), key.seed.begin(), key.seed.end());
  const uint32_t ctxLen = static_cast<uint32_t>(context.size());
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((ctxLen >> (8 * i)) & 0xFF));
  buf.insert(buf.end(), context.begin(), context.end());
  // Statement parameter: defines the acceptance box, so it is FS-bound.
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((witnessNormBound >> (8 * i)) & 0xFF));
  for (const auto& s : statements) commitmentAppendBytes(buf, s);
  for (const auto& w : ws) commitmentAppendBytes(buf, w);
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

OneOutOfManyProof proveOneOutOfMany(const CommitKey& key,
                                    const std::vector<Commitment>& statements,
                                    std::size_t secretIndex, const Randomness& r,
                                    uint64_t witnessNormBound,
                                    const std::vector<uint8_t>& context,
                                    const std::array<uint8_t, 32>& rngSeed) {
  const std::size_t n = statements.size();
  const uint64_t bound = zBound(witnessNormBound);

  OneOutOfManyProof proof;
  proof.branchSeeds.resize(n);
  proof.z.resize(n);
  std::vector<Commitment> ws(n);

  // Simulate every branch except the real one. The simulated (seed_j, z_j) do
  // not depend on the master hash, so they stay fixed across abort retries.
  for (std::size_t j = 0; j < n; ++j) {
    if (j == secretIndex) continue;
    // Deterministic per-branch simulation seed (production: fresh CSPRNG).
    {
      std::vector<uint8_t> sbuf(rngSeed.begin(), rngSeed.end());
      sbuf.push_back(0x53);  // 'S'imulated-branch tag
      for (int i = 0; i < 8; ++i) sbuf.push_back(static_cast<uint8_t>((j >> (8 * i)) & 0xFF));
      proof.branchSeeds[j] = sha3_256(sbuf.data(), sbuf.size());
    }
    const Poly cj = polyChallenge(proof.branchSeeds[j].data(),
                                  proof.branchSeeds[j].size(),
                                  kDomainFsOneOutOfMany);
    // The simulated response is sampled from the PROVER'S secret seed, never
    // from the public branch seed: were z_j recomputable from branchSeeds[j],
    // a verifier could test each branch and unmask the real one.
    for (std::size_t i = 0; i < kLambda; ++i) {
      const uint64_t nonce =
          (static_cast<uint64_t>(j + 1) << 32) | static_cast<uint64_t>(i);
      proof.z[j][i] = polyBox(rngSeed.data(), rngSeed.size(),
                              kDomainFsOneOutOfMany, nonce, bound);
    }
    ws[j] = detail::reconstructW(key, statements[j], cj, proof.z[j]);
  }

  // Real branch with FS-with-aborts: only the mask (and hence w, master, and
  // the real branch's forced seed) changes on retry.
  for (uint64_t attempt = 0;; ++attempt) {
    std::array<Poly, kLambda> y;
    for (std::size_t i = 0; i < kLambda; ++i) {
      y[i] = polyBox(rngSeed.data(), rngSeed.size(), kDomainFsOneOutOfMany,
                     (attempt << 8) | static_cast<uint64_t>(i), kGamma - 1);
    }
    ws[secretIndex] = detail::commitZeroMap(key, y);

    const Hash256 master =
        masterHash(context, key, statements, witnessNormBound, ws);
    std::array<uint8_t, 32> forced;
    std::memcpy(forced.data(), master.data(), 32);
    for (std::size_t j = 0; j < n; ++j) {
      if (j == secretIndex) continue;
      for (std::size_t b = 0; b < 32; ++b) forced[b] ^= proof.branchSeeds[j][b];
    }
    const Poly cReal =
        polyChallenge(forced.data(), forced.size(), kDomainFsOneOutOfMany);

    std::array<Poly, kLambda> z;
    for (std::size_t i = 0; i < kLambda; ++i) {
      z[i] = polyAdd(y[i], polyMul(cReal, r[i]));
    }
    if (!zWithinBound(z, bound)) {
      continue;  // abort: fresh mask, simulated branches unchanged
    }
    proof.branchSeeds[secretIndex] = forced;
    proof.z[secretIndex] = z;
    return proof;
  }
}

bool verifyOneOutOfMany(const CommitKey& key,
                        const std::vector<Commitment>& statements,
                        const OneOutOfManyProof& proof, uint64_t witnessNormBound,
                        const std::vector<uint8_t>& context) {
  const std::size_t n = statements.size();
  if (proof.branchSeeds.size() != n || proof.z.size() != n || n == 0) {
    return false;
  }
  const uint64_t bound = zBound(witnessNormBound);
  std::vector<Commitment> ws(n);
  for (std::size_t j = 0; j < n; ++j) {
    if (!zWithinBound(proof.z[j], bound)) {
      return false;
    }
    const Poly cj = polyChallenge(proof.branchSeeds[j].data(),
                                  proof.branchSeeds[j].size(),
                                  kDomainFsOneOutOfMany);
    ws[j] = detail::reconstructW(key, statements[j], cj, proof.z[j]);
  }
  const Hash256 master =
      masterHash(context, key, statements, witnessNormBound, ws);
  std::array<uint8_t, 32> xorAll{};
  for (std::size_t j = 0; j < n; ++j) {
    for (std::size_t b = 0; b < 32; ++b) xorAll[b] ^= proof.branchSeeds[j][b];
  }
  return std::memcmp(xorAll.data(), master.data(), 32) == 0;
}

OneOutOfManyProof proveValueInSet(const CommitKey& key, const Commitment& c,
                                  const std::vector<uint64_t>& denominations,
                                  std::size_t secretIndex, const Randomness& r,
                                  const std::vector<uint8_t>& context,
                                  const std::array<uint8_t, 32>& rngSeed) {
  std::vector<Commitment> statements;
  statements.reserve(denominations.size());
  for (uint64_t d : denominations) {
    statements.push_back(commitSub(c, publicValueCommitment(d)));
  }
  return proveOneOutOfMany(key, statements, secretIndex, r, kEta, context,
                           rngSeed);
}

bool verifyValueInSet(const CommitKey& key, const Commitment& c,
                      const std::vector<uint64_t>& denominations,
                      const OneOutOfManyProof& proof,
                      const std::vector<uint8_t>& context) {
  std::vector<Commitment> statements;
  statements.reserve(denominations.size());
  for (uint64_t d : denominations) {
    statements.push_back(commitSub(c, publicValueCommitment(d)));
  }
  return verifyOneOutOfMany(key, statements, proof, kEta, context);
}

std::vector<uint8_t> serializeOneOutOfManyProof(const OneOutOfManyProof& proof,
                                                uint64_t witnessNormBound) {
  const uint64_t bound = zBound(witnessNormBound);
  BitWriter w;
  for (std::size_t j = 0; j < proof.branchSeeds.size(); ++j) {
    for (uint8_t b : proof.branchSeeds[j]) w.write(b, 8);
    for (const auto& p : proof.z[j]) {
      const bool ok = packPolyCentered(w, p, bound);
      assert(ok);
      (void)ok;
    }
  }
  return w.take();
}

}  // namespace Lattice
}  // namespace CryptoPQ
