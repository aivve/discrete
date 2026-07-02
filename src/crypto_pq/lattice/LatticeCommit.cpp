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

#include "LatticeCommit.h"

namespace CryptoPQ {
namespace Lattice {

CommitKey expandCommitKey(const std::array<uint8_t, 32>& seed) {
  CommitKey key;
  key.seed = seed;
  uint64_t nonce = 0;
  for (std::size_t i = 0; i < kMu; ++i) {
    for (std::size_t j = 0; j < kLambda - kMu; ++j) {
      key.A0p[i][j] = polyUniform(seed.data(), seed.size(),
                                  kDomainLatticeMatrix, nonce++);
    }
  }
  for (std::size_t j = 0; j < kLambda - kMu - 1; ++j) {
    key.a1p[j] = polyUniform(seed.data(), seed.size(),
                             kDomainLatticeMatrix, nonce++);
  }
  return key;
}

Randomness sampleRandomness(const uint8_t* seed, std::size_t seedLen,
                            uint64_t nonce) {
  Randomness r;
  for (std::size_t i = 0; i < kLambda; ++i) {
    r[i] = polyTernary(seed, seedLen, kDomainLatticeMatrix,
                       (nonce << 8) | static_cast<uint64_t>(i));
  }
  return r;
}

Randomness randAdd(const Randomness& a, const Randomness& b) {
  Randomness r;
  for (std::size_t i = 0; i < kLambda; ++i) r[i] = polyAdd(a[i], b[i]);
  return r;
}

Randomness randSub(const Randomness& a, const Randomness& b) {
  Randomness r;
  for (std::size_t i = 0; i < kLambda; ++i) r[i] = polySub(a[i], b[i]);
  return r;
}

uint64_t randInfNorm(const Randomness& r) {
  uint64_t m = 0;
  for (std::size_t i = 0; i < kLambda; ++i) {
    const uint64_t n = polyInfNorm(r[i]);
    if (n > m) m = n;
  }
  return m;
}

Commitment commit(const CommitKey& key, const Poly& m, const Randomness& r) {
  Commitment c;
  // t0 = A0·r with A0 = [I_mu | A0']: row i = r_i + Σ_j A0'[i][j]·r_{mu+j}.
  for (std::size_t i = 0; i < kMu; ++i) {
    Poly acc = r[i];
    for (std::size_t j = 0; j < kLambda - kMu; ++j) {
      acc = polyAdd(acc, polyMul(key.A0p[i][j], r[kMu + j]));
    }
    c.t0[i] = acc;
  }
  // t1 = <a1, r> + m with a1 = [0_mu | 1 | a1']: r_mu + Σ_j a1'[j]·r_{mu+1+j} + m.
  Poly acc = r[kMu];
  for (std::size_t j = 0; j < kLambda - kMu - 1; ++j) {
    acc = polyAdd(acc, polyMul(key.a1p[j], r[kMu + 1 + j]));
  }
  c.t1 = polyAdd(acc, m);
  return c;
}

Commitment commitValue(const CommitKey& key, uint64_t v, const Randomness& r) {
  return commit(key, polyConst(v), r);
}

Commitment publicValueCommitment(uint64_t v) {
  Commitment c;
  c.t1 = polyConst(v);
  return c;
}

bool verifyOpen(const CommitKey& key, const Commitment& c, const Poly& m,
                const Randomness& r, uint64_t normBound) {
  if (randInfNorm(r) > normBound) {
    return false;
  }
  return commit(key, m, r) == c;
}

Commitment commitAdd(const Commitment& a, const Commitment& b) {
  Commitment c;
  for (std::size_t i = 0; i < kMu; ++i) c.t0[i] = polyAdd(a.t0[i], b.t0[i]);
  c.t1 = polyAdd(a.t1, b.t1);
  return c;
}

Commitment commitSub(const Commitment& a, const Commitment& b) {
  Commitment c;
  for (std::size_t i = 0; i < kMu; ++i) c.t0[i] = polySub(a.t0[i], b.t0[i]);
  c.t1 = polySub(a.t1, b.t1);
  return c;
}

void commitmentAppendBytes(std::vector<uint8_t>& out, const Commitment& c) {
  for (std::size_t i = 0; i < kMu; ++i) polyAppendBytes(out, c.t0[i]);
  polyAppendBytes(out, c.t1);
}

}  // namespace Lattice
}  // namespace CryptoPQ
