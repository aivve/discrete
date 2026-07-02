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

// One-out-of-many: prove that ONE of N public commitments opens to zero,
// without revealing which. Built as a Σ-protocol OR-composition (CDS) of the
// LatticeZk zero-opening proof, with the Fiat-Shamir challenge split across
// branches by XOR-shared challenge seeds:
//
//   master = H(domain ‖ context ‖ key.seed ‖ all statements ‖ all w_j)
//   ⊕_j seed_j == master,   c_j = Challenge(seed_j)
//
// The prover simulates every branch except the real one (sampling z_j on the
// acceptance box and back-computing w_j = B(z_j) − c_j·C_j), then solves the
// remaining seed for the real branch and answers honestly.
//
// This is the Phase 2 DENOMINATION-MEMBERSHIP proof: "C commits to some value
// in the public denomination set D" is exactly "C − publicValue(d_j) opens to
// zero for a hidden j" (proveValueInSet / verifyValueInSet below).
//
// It is also, deliberately, the SHAPE of the Phase 3 coin-membership spend
// ("some coin commitment in the pool window opens to the serial I revealed"):
// Phase 3 re-aims this statement at coin commitments. The OR-composition is
// linear in N — right for the denomination set (N ≈ 8–64), a placeholder for
// the Phase 3 pool window, where the log-N "Short Lattice-based One-out-of-Many
// Proofs" construction replaces it (same statement, compact proof). Keeping the
// statement/API identical is what makes that a proof-system swap, not a redesign.
//
// *** GROUNDWORK — NOT CONSENSUS. Parameters provisional; see LatticeRing.h. ***

#include <array>
#include <cstdint>
#include <vector>

#include "LatticeZk.h"

namespace CryptoPQ {
namespace Lattice {

struct OneOutOfManyProof {
  // Per-branch challenge seeds; XOR of all == master transcript hash.
  std::vector<std::array<uint8_t, 32>> branchSeeds;
  // Per-branch responses (each kLambda polys, on the acceptance box).
  std::vector<std::array<Poly, kLambda>> z;
};

// Prove statements[secretIndex] opens to zero with witness r
// (‖r‖∞ ≤ witnessNormBound, enforced in the acceptance box for EVERY branch).
OneOutOfManyProof proveOneOutOfMany(const CommitKey& key,
                                    const std::vector<Commitment>& statements,
                                    std::size_t secretIndex, const Randomness& r,
                                    uint64_t witnessNormBound,
                                    const std::vector<uint8_t>& context,
                                    const std::array<uint8_t, 32>& rngSeed);

bool verifyOneOutOfMany(const CommitKey& key,
                        const std::vector<Commitment>& statements,
                        const OneOutOfManyProof& proof, uint64_t witnessNormBound,
                        const std::vector<uint8_t>& context);

// --- Phase 2 wrapper: denomination membership -------------------------------
// Prove the committed value of C is one of `denominations` (the wallet knows it
// is denominations[secretIndex] with commitment randomness r).
OneOutOfManyProof proveValueInSet(const CommitKey& key, const Commitment& c,
                                  const std::vector<uint64_t>& denominations,
                                  std::size_t secretIndex, const Randomness& r,
                                  const std::vector<uint8_t>& context,
                                  const std::array<uint8_t, 32>& rngSeed);

bool verifyValueInSet(const CommitKey& key, const Commitment& c,
                      const std::vector<uint64_t>& denominations,
                      const OneOutOfManyProof& proof,
                      const std::vector<uint8_t>& context);

// Bit-packed wire serialization (size baseline for LatticeLogOneOutOfMany;
// the responses pack at the acceptance-box width).
std::vector<uint8_t> serializeOneOutOfManyProof(const OneOutOfManyProof& proof,
                                                uint64_t witnessNormBound);

}  // namespace Lattice
}  // namespace CryptoPQ
