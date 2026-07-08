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

// Fiat-Shamir-with-aborts zero-knowledge proofs over the lattice commitment.
//
// The single primitive is the ZERO-OPENING proof: knowledge of a short r with
//   commit(0; r) = C
// (both the binding rows t0 = A0·r and the message row t1 = <a1, r>).
//
//   Prover:  y ← box(kGamma−1)^kLambda
//            w = commitZero(y)
//            c = Challenge(H(domain ‖ key.seed ‖ context ‖ LE64(witnessBound) ‖
//                            LE64(maskGamma) ‖ C ‖ w))
//            z = y + c·r          — abort/retry unless ‖z‖∞ ≤ kGamma−1−kKappa·βr
//   Proof:   (challenge hash, z)
//   Verify:  ‖z‖∞ bound  ∧  H(… ‖ commitZero(z) − c·C) == challenge hash
//
// Everything Phase 2 needs reduces to it:
//  * BALANCE:  residual = Σ C_in − Σ C_out − publicValue(fee) opens to zero
//    with r_delta = Σ r_in − Σ r_out (‖r_delta‖∞ ≤ n_in + n_out).
//  * DENOMINATION MEMBERSHIP (LatticeOneOutOfMany): "C − publicValue(d_j)
//    opens to zero for a hidden j" — the same relation, OR-composed.
//
// Soundness note (groundwork): extraction yields a RELAXED opening
// (c̄·C = commitZero(r̄) with short r̄, c̄ a challenge difference), the standard
// notion for lattice Σ-protocols; the commitment parameters must be chosen
// binding with respect to relaxed openings. That parameter analysis is part of
// the gating work — see docs/PQ-PHASE2-CRYPTO-GROUNDWORK.md.
//
// *** GROUNDWORK — NOT CONSENSUS. ***

#include <array>
#include <cstdint>
#include <vector>

#include "LatticeCommit.h"

namespace CryptoPQ {
namespace Lattice {

struct ZeroOpeningProof {
  std::array<uint8_t, 32> challengeHash{};  // Fiat-Shamir transcript hash
  std::array<Poly, kLambda> z;              // masked response
};

// Acceptance box for the response given the witness norm bound and the mask
// magnitude (default kGamma; the log-N membership proof's aggregate leg passes
// a much larger mask because its witness norm grows with kKappa^k).
inline uint64_t zBound(uint64_t witnessNormBound, uint64_t maskGamma = kGamma) {
  return maskGamma - 1 - kKappa * witnessNormBound;
}

// Prove commit(0; r) = c. `witnessNormBound` is the honest ‖r‖∞ bound (kEta
// for a fresh commitment, n_in+n_out for a balance residual); it is part of
// the statement and must be passed identically to the verifier, as must
// `maskGamma` when non-default. `context` binds the surrounding statement
// (e.g. the serialized transaction skeleton). `rngSeed` seeds the prover's
// masks; it MUST be fresh/secret per proof in production (deterministic here
// for reproducibility, like RFC 6979).
ZeroOpeningProof proveZeroOpening(const CommitKey& key, const Commitment& c,
                                  const Randomness& r, uint64_t witnessNormBound,
                                  const char* domain,
                                  const std::vector<uint8_t>& context,
                                  const std::array<uint8_t, 32>& rngSeed,
                                  uint64_t maskGamma = kGamma);

bool verifyZeroOpening(const CommitKey& key, const Commitment& c,
                       const ZeroOpeningProof& proof, uint64_t witnessNormBound,
                       const char* domain, const std::vector<uint8_t>& context,
                       uint64_t maskGamma = kGamma);

// --- Balance proof ----------------------------------------------------------
// residual = Σ ins − Σ outs − publicValue(fee). Plain (uncommitted) amounts can
// be folded in by the caller as publicValueCommitment terms — that is how a
// mixed plain+hidden transaction (and the plain coinbase) balances.
Commitment balanceResidual(const std::vector<Commitment>& ins,
                           const std::vector<Commitment>& outs, uint64_t fee);

// Convenience wrappers around the zero-opening proof for the balance residual.
// rIns/rOuts are the commitment randomnesses; witness bound = rIns.size() +
// rOuts.size() (ternary randomness sums coordinate-wise).
ZeroOpeningProof proveBalance(const CommitKey& key,
                              const std::vector<Commitment>& ins,
                              const std::vector<Randomness>& rIns,
                              const std::vector<Commitment>& outs,
                              const std::vector<Randomness>& rOuts,
                              uint64_t fee,
                              const std::vector<uint8_t>& context,
                              const std::array<uint8_t, 32>& rngSeed);

bool verifyBalance(const CommitKey& key, const std::vector<Commitment>& ins,
                   const std::vector<Commitment>& outs, uint64_t fee,
                   std::size_t nIns, std::size_t nOuts,
                   const ZeroOpeningProof& proof,
                   const std::vector<uint8_t>& context);

// --- Wire serialization (bit-packed) ----------------------------------------
// Layout is fixed by (witnessNormBound, maskGamma): 32-byte challenge hash +
// kLambda responses packed centered at the acceptance box. Parse rejects
// truncated or oversized input, out-of-box coefficients, and non-canonical
// padding bits (checked by re-serialization equality), so each proof value has
// exactly ONE byte representation — required before the bytes are carried in a
// consensus object.
std::size_t zeroOpeningProofSize(uint64_t witnessNormBound,
                                 uint64_t maskGamma = kGamma);
std::vector<uint8_t> serializeZeroOpeningProof(const ZeroOpeningProof& proof,
                                               uint64_t witnessNormBound,
                                               uint64_t maskGamma = kGamma);
bool parseZeroOpeningProof(const std::vector<uint8_t>& bytes,
                           uint64_t witnessNormBound, ZeroOpeningProof& out,
                           uint64_t maskGamma = kGamma);

// Internal building blocks shared with the one-out-of-many OR-composition.
namespace detail {
// commit(0; v) with no norm restriction on v — the linear map B(v).
Commitment commitZeroMap(const CommitKey& key, const std::array<Poly, kLambda>& v);
// w = B(z) − c·C, the verifier's reconstruction of the first message.
Commitment reconstructW(const CommitKey& key, const Commitment& c,
                        const Poly& challenge, const std::array<Poly, kLambda>& z);
}  // namespace detail

}  // namespace Lattice
}  // namespace CryptoPQ
