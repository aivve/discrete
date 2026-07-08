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

Commitment publicPolyCommitment(const Poly& m) {
  Commitment c;
  c.t1 = m;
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

// --- Vector-message commitment ----------------------------------------------

namespace {
constexpr char kDomainLatticeMatrixVec[] = "discrete-pq-ct-matrix-vec-v1";
}

VecCommitKey expandVecCommitKey(const std::array<uint8_t, 32>& seed,
                                std::size_t ell) {
  VecCommitKey key;
  key.seed = seed;
  key.ell = ell;
  uint64_t nonce = 0;
  key.A0p.resize(kMu);
  for (std::size_t i = 0; i < kMu; ++i) {
    key.A0p[i].resize(ell + 1);
    for (std::size_t j = 0; j <= ell; ++j) {
      key.A0p[i][j] = polyUniform(seed.data(), seed.size(),
                                  kDomainLatticeMatrixVec, nonce++);
    }
  }
  key.a1p.resize(ell);
  for (std::size_t i = 0; i < ell; ++i) {
    key.a1p[i] = polyUniform(seed.data(), seed.size(),
                             kDomainLatticeMatrixVec, nonce++);
  }
  return key;
}

VecCommitment commitVec(const VecCommitKey& key, const std::vector<Poly>& msgs,
                        const VecRand& r) {
  const std::size_t ell = key.ell;
  VecCommitment c;
  c.t0.resize(kMu);
  // t0_i = r_i + Σ_j A0'[i][j]·r_{mu+j}  (j = 0..ell: message slots + tail).
  for (std::size_t i = 0; i < kMu; ++i) {
    Poly acc = r[i];
    for (std::size_t j = 0; j <= ell; ++j) {
      acc = polyAdd(acc, polyMul(key.A0p[i][j], r[kMu + j]));
    }
    c.t0[i] = acc;
  }
  // t_i = r_{mu+i} + â_i·r_{mu+ell} + m_i.
  c.t.resize(ell);
  for (std::size_t i = 0; i < ell; ++i) {
    Poly acc = polyAdd(r[kMu + i], polyMul(key.a1p[i], r[kMu + ell]));
    c.t[i] = polyAdd(acc, msgs[i]);
  }
  return c;
}

VecRand sampleVecTernary(std::size_t ell, const uint8_t* seed,
                         std::size_t seedLen, uint64_t nonce) {
  VecRand r(vecRandLen(ell));
  for (std::size_t i = 0; i < r.size(); ++i) {
    r[i] = polyTernary(seed, seedLen, kDomainLatticeMatrixVec,
                       (nonce << 8) | static_cast<uint64_t>(i));
  }
  return r;
}

VecRand sampleVecBox(std::size_t ell, const uint8_t* seed, std::size_t seedLen,
                     uint64_t nonce, uint64_t bound) {
  VecRand r(vecRandLen(ell));
  for (std::size_t i = 0; i < r.size(); ++i) {
    r[i] = polyBox(seed, seedLen, kDomainLatticeMatrixVec,
                   (nonce << 8) | static_cast<uint64_t>(i), bound);
  }
  return r;
}

VecCommitment vecCommitAdd(const VecCommitment& a, const VecCommitment& b) {
  VecCommitment c;
  c.t0.resize(a.t0.size());
  c.t.resize(a.t.size());
  for (std::size_t i = 0; i < a.t0.size(); ++i) c.t0[i] = polyAdd(a.t0[i], b.t0[i]);
  for (std::size_t i = 0; i < a.t.size(); ++i) c.t[i] = polyAdd(a.t[i], b.t[i]);
  return c;
}

VecCommitment vecCommitSub(const VecCommitment& a, const VecCommitment& b) {
  VecCommitment c;
  c.t0.resize(a.t0.size());
  c.t.resize(a.t.size());
  for (std::size_t i = 0; i < a.t0.size(); ++i) c.t0[i] = polySub(a.t0[i], b.t0[i]);
  for (std::size_t i = 0; i < a.t.size(); ++i) c.t[i] = polySub(a.t[i], b.t[i]);
  return c;
}

VecCommitment vecCommitScale(const Poly& s, const VecCommitment& a) {
  VecCommitment c;
  c.t0.resize(a.t0.size());
  c.t.resize(a.t.size());
  for (std::size_t i = 0; i < a.t0.size(); ++i) c.t0[i] = polyMul(s, a.t0[i]);
  for (std::size_t i = 0; i < a.t.size(); ++i) c.t[i] = polyMul(s, a.t[i]);
  return c;
}

void vecCommitmentAppendBytes(std::vector<uint8_t>& out, const VecCommitment& c) {
  for (const auto& p : c.t0) polyAppendBytes(out, p);
  for (const auto& p : c.t) polyAppendBytes(out, p);
}

}  // namespace Lattice
}  // namespace CryptoPQ
