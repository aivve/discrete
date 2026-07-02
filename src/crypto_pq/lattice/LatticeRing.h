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

// Phase 2/3 lattice groundwork: the polynomial ring R_q = Z_q[X]/(X^d + 1)
// used by the Module-SIS/LWE commitment scheme, the Fiat-Shamir-with-aborts
// zero-knowledge proofs, and the one-out-of-many membership proofs.
//
// *** GROUNDWORK — NOT CONSENSUS. ***
// Nothing in crypto_pq/lattice is wired into any wire format, wallet, or
// validation path. Parameters are PROVISIONAL: they are chosen to make the
// algebra and the protocols real (correct, homomorphic, testable) and to be in
// the plausible range of the final scheme, but the Module-SIS/LWE security
// levels have NOT been estimated, the Fiat-Shamir transform has NOT been
// QROM-reviewed, and the MatRiCT-family patent due diligence is unresolved.
// See docs/PQ-PHASE2-CRYPTO-GROUNDWORK.md for the full status and gating list.

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace CryptoPQ {
namespace Lattice {

// --- Provisional parameter set -------------------------------------------
//
// d — ring degree (power of two; X^d + 1 negacyclic).
// q — NTT-friendly prime, q ≡ 1 (mod 2d) so a primitive 2d-th root of unity
//     exists. q = 3·2^30 + 1 is a classic FFT prime. It exceeds the total
//     atomic supply (EMISSION_CURVE_TARGET = 2.1e9 atoms), so the homomorphic
//     balance identity Σin − Σout − fee ≡ 0 (mod q) implies the same equality
//     over the integers — no carry/range gymnastics (the "CRT-large-Q" route
//     of the Phase 2 plan).
constexpr std::size_t kD = 256;
constexpr uint64_t    kQ = 3221225473ULL;  // 3·2^30 + 1, prime, kQ ≡ 1 (mod 2d)

// Commitment module ranks (BDLOP shape): randomness r ∈ S_eta^kLambda,
// binding rows kMu. PROVISIONAL — pending a real MSIS/MLWE estimate.
constexpr std::size_t kLambda = 8;
constexpr std::size_t kMu     = 4;
constexpr uint64_t    kEta    = 1;  // ternary randomness coefficients {-1,0,1}

// Fiat-Shamir-with-aborts: challenge c has kKappa nonzero (±1) coefficients;
// the masking vector y has coefficients uniform in [-(kGamma−1), kGamma−1].
constexpr std::size_t kKappa = 60;
constexpr uint64_t    kGamma = uint64_t(1) << 19;

// --- Domain-separation tags (module-local; '-v1' = wire-normative IF a later
// phase freezes them — until then they are provisional like everything here).
constexpr char kDomainLatticeMatrix[]   = "discrete-pq-ct-matrix-v1";
constexpr char kDomainFsOpening[]       = "discrete-pq-ct-fs-open-v1";
constexpr char kDomainFsBalance[]       = "discrete-pq-ct-fs-balance-v1";
constexpr char kDomainFsOneOutOfMany[]  = "discrete-pq-ct-fs-ooom-v1";

// One ring element. Coefficients are kept reduced in [0, kQ).
struct Poly {
  std::array<uint64_t, kD> c{};

  bool operator==(const Poly& o) const { return c == o.c; }
  bool operator!=(const Poly& o) const { return !(*this == o); }
};

// --- Modular scalar helpers ----------------------------------------------
inline uint64_t addMod(uint64_t a, uint64_t b) {
  uint64_t s = a + b;                 // < 2^33, no overflow
  return s >= kQ ? s - kQ : s;
}
inline uint64_t subMod(uint64_t a, uint64_t b) {
  return a >= b ? a - b : a + kQ - b;
}
inline uint64_t mulMod(uint64_t a, uint64_t b) {
  return (a * b) % kQ;                // a,b < 2^32 ⇒ product < 2^64
}
uint64_t powMod(uint64_t base, uint64_t exp);

// Centered representative in (-q/2, q/2].
inline int64_t centered(uint64_t a) {
  return a > kQ / 2 ? static_cast<int64_t>(a) - static_cast<int64_t>(kQ)
                    : static_cast<int64_t>(a);
}

// --- Ring operations -------------------------------------------------------
Poly polyAdd(const Poly& a, const Poly& b);
Poly polySub(const Poly& a, const Poly& b);
Poly polyNeg(const Poly& a);
// Negacyclic product in R_q via the number-theoretic transform.
Poly polyMul(const Poly& a, const Poly& b);
// O(d^2) negacyclic product — test oracle for polyMul.
Poly polyMulSchoolbook(const Poly& a, const Poly& b);
// Scale by a scalar value (mod q).
Poly polyScale(const Poly& a, uint64_t s);
// Constant polynomial v + 0·X + ...
Poly polyConst(uint64_t v);

// max_i |centered(c_i)|
uint64_t polyInfNorm(const Poly& a);

// Canonical serialization for transcript hashing: kD little-endian 4-byte
// coefficients appended to `out`.
void polyAppendBytes(std::vector<uint8_t>& out, const Poly& a);

// --- Deterministic sampling (SHAKE-256) ------------------------------------
// All samplers are deterministic in (seed, domain, nonce) so protocols and
// tests are reproducible; secret seeds must come from the OS CSPRNG.

// Uniform in R_q (rejection sampling on 32-bit chunks).
Poly polyUniform(const uint8_t* seed, std::size_t seedLen,
                 const char* domain, uint64_t nonce);
// Ternary coefficients {-1, 0, 1} (stored mod q).
Poly polyTernary(const uint8_t* seed, std::size_t seedLen,
                 const char* domain, uint64_t nonce);
// Uniform coefficients in [-bound, bound] (stored mod q). The FS-with-aborts
// mask uses bound = kGamma−1; the OR-proof simulator uses the acceptance box
// bound so simulated responses match the honest (post-rejection) distribution.
Poly polyBox(const uint8_t* seed, std::size_t seedLen,
             const char* domain, uint64_t nonce, uint64_t bound);
// Sparse ternary challenge: exactly kKappa nonzero (±1) coefficients,
// Fisher-Yates positioned from the SHAKE stream.
Poly polyChallenge(const uint8_t* seed, std::size_t seedLen,
                   const char* domain);

}  // namespace Lattice
}  // namespace CryptoPQ
