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

#pragma once

// Module-SIS/LWE additive commitment (BDLOP shape) for Phase 2 hidden amounts.
//
//   key:   A0 = [ I_mu | A0' ],           A0' ∈ R_q^{mu×(lambda−mu)} uniform
//          a1 = [ 0_mu | 1 | a1' ],       a1' ∈ R_q^{lambda−mu−1}    uniform
//   commit(m; r):  r ∈ S_eta^lambda (ternary),  m ∈ R_q
//          t0 = A0·r            (binding: Module-SIS)
//          t1 = <a1, r> + m     (hiding:  Module-LWE)
//
// The commitment is additively homomorphic in (m, r):
//   commit(m1;r1) + commit(m2;r2) = commit(m1+m2; r1+r2)
// which is exactly what the Phase 2 balance identity needs:
//   Σ C_in − Σ C_out − fee·G  opens to 0  ⟺  Σv_in = Σv_out + fee  (mod q,
// hence over Z because kQ exceeds the total atomic supply).
//
// Amounts are committed as constant polynomials (polyConst(v)).
//
// *** GROUNDWORK — NOT CONSENSUS. Parameters provisional; see LatticeRing.h. ***

#include <array>
#include <cstdint>
#include <vector>

#include "LatticeRing.h"

namespace CryptoPQ {
namespace Lattice {

// Expanded public commitment key. The uniform parts are derived from a 32-byte
// seed under kDomainLatticeMatrix, so the key is transmitted/pinned as the seed
// alone ("nothing up my sleeve": a production deployment fixes the seed in the
// spec, e.g. SHA3 of a public constant).
struct CommitKey {
  std::array<uint8_t, 32> seed{};
  // A0' rows: kMu rows × (kLambda − kMu) polys each.
  std::array<std::array<Poly, kLambda - kMu>, kMu> A0p;
  // a1' tail: kLambda − kMu − 1 polys.
  std::array<Poly, kLambda - kMu - 1> a1p;
};

CommitKey expandCommitKey(const std::array<uint8_t, 32>& seed);

// Commitment randomness: kLambda ternary polys.
using Randomness = std::array<Poly, kLambda>;

// Deterministic randomness expansion (protocol/tests); secret seeds must come
// from the OS CSPRNG (CryptoPQ::secure_random_bytes).
Randomness sampleRandomness(const uint8_t* seed, std::size_t seedLen,
                            uint64_t nonce);

// Randomness algebra (needed for homomorphic openings / the balance residual).
Randomness randAdd(const Randomness& a, const Randomness& b);
Randomness randSub(const Randomness& a, const Randomness& b);
// max over the vector of polyInfNorm.
uint64_t randInfNorm(const Randomness& r);

struct Commitment {
  std::array<Poly, kMu> t0;
  Poly t1;

  bool operator==(const Commitment& o) const { return t0 == o.t0 && t1 == o.t1; }
};

Commitment commit(const CommitKey& key, const Poly& m, const Randomness& r);
Commitment commitValue(const CommitKey& key, uint64_t v, const Randomness& r);

// The "public value" commitment (zero randomness): C = (0, polyConst(v)).
// Subtracting it shifts the committed message by v — used for the fee term and
// for the denomination-membership statement.
Commitment publicValueCommitment(uint64_t v);

// Same, for an arbitrary public message poly: C = (0, m). The Phase 3 shielded
// spend shifts every pool leaf by the revealed serial poly with it.
Commitment publicPolyCommitment(const Poly& m);

// Exact-opening check: C == commit(m; r) and ||r||∞ ≤ normBound. This is the
// non-interactive opening a recipient checks on its own output; the ZK proofs
// in LatticeZk verify *relaxed* openings instead.
bool verifyOpen(const CommitKey& key, const Commitment& c, const Poly& m,
                const Randomness& r, uint64_t normBound = kEta);

// Homomorphic operators.
Commitment commitAdd(const Commitment& a, const Commitment& b);
Commitment commitSub(const Commitment& a, const Commitment& b);

// Canonical serialization for transcript hashing.
void commitmentAppendBytes(std::vector<uint8_t>& out, const Commitment& c);

// --- Vector-message commitment ----------------------------------------------
// BDLOP with a runtime number of message rows (the log-N membership proof
// commits to all k index bits / masks in ONE commitment):
//   A0  = [ I_mu | A0' ],  A0' ∈ R_q^{mu×(ell+1)}          (binding rows)
//   a_i = [ 0_mu | e_i among the next ell | â_i ] (i < ell) (message rows)
//   t0  = A0·r,   t_i = r_{mu+i} + â_i·r_{mu+ell} + m_i
// Randomness length is vecRandLen(ell) = kMu + ell + 1 (one tail slot).
struct VecCommitKey {
  std::array<uint8_t, 32> seed{};
  std::size_t ell = 0;
  // kMu rows × (ell + 1) uniform columns (message part + tail).
  std::vector<std::vector<Poly>> A0p;
  // One tail poly per message row.
  std::vector<Poly> a1p;
};

VecCommitKey expandVecCommitKey(const std::array<uint8_t, 32>& seed,
                                std::size_t ell);

inline std::size_t vecRandLen(std::size_t ell) { return kMu + ell + 1; }

struct VecCommitment {
  std::vector<Poly> t0;  // kMu polys
  std::vector<Poly> t;   // ell polys
};

using VecRand = std::vector<Poly>;  // vecRandLen(ell) polys

// Pure linear map — callers enforce norm discipline on r themselves (the ZK
// protocols apply it to masks as well as to real ternary randomness).
VecCommitment commitVec(const VecCommitKey& key, const std::vector<Poly>& msgs,
                        const VecRand& r);

VecRand sampleVecTernary(std::size_t ell, const uint8_t* seed,
                         std::size_t seedLen, uint64_t nonce);
VecRand sampleVecBox(std::size_t ell, const uint8_t* seed, std::size_t seedLen,
                     uint64_t nonce, uint64_t bound);

VecCommitment vecCommitAdd(const VecCommitment& a, const VecCommitment& b);
VecCommitment vecCommitSub(const VecCommitment& a, const VecCommitment& b);
// Component-wise product with a ring element (challenge scaling).
VecCommitment vecCommitScale(const Poly& s, const VecCommitment& a);

void vecCommitmentAppendBytes(std::vector<uint8_t>& out, const VecCommitment& c);

}  // namespace Lattice
}  // namespace CryptoPQ
