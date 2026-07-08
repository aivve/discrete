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

// LOG-SIZE one-out-of-many: prove that one of N = 2^k public commitments
// opens to zero, sending O(log N) data instead of the O(N) OR-composition in
// LatticeOneOutOfMany. Groth–Kohlweiss (Eurocrypt 2015) index-bit structure,
// instantiated over the BDLOP commitment with Fiat-Shamir-with-aborts — the
// published construction line, implemented independently from the papers.
//
// Protocol (binary levels μ = 0..k−1, secret index bits δ_μ):
//   f_μ = x·δ_μ + a_μ                 (masked bits; a_μ ← box(α), rejected)
//   for each j:  p_j(x) = Π_μ ( j_μ ? f_μ : x−f_μ )
//                        = [j=ℓ]·x^k + Σ_{i<k} p_{j,i}·x^i
//   E_i = Σ_j p_{j,i}·C_j + Com(0; ρ_i)          (garbage commitments)
//   Σ_j p_j(x)·C_j − Σ_i x^i·E_i = Com(0; x^k·r* − Σ_i x^i·ρ_i) =: C*
// so the whole statement reduces to ONE zero-opening proof on C* (the same
// LatticeZk primitive that proves balance), with witness bound
//   B* = kKappa^k·β_w + Σ_{i<k} kKappa^i.
//
// Bit well-formedness rides on two vector commitments and the classical GK
// identity f(x−f) = x·[a(1−2δ)] − a² (degree-2 term vanishes iff δ∈{0,1}):
//   xB + A opens to f⃗   with z_B = x·r_B + r_A
//   xC + D opens to f⃗(x−f⃗) with z_C = x·r_C + r_D
// A and D are NOT transmitted — the verifier reconstructs them from the
// verification equations and re-checks the Fiat-Shamir hash (the same
// commitment-recovery trick the scalar proof uses), which removes two vector
// commitments (~1/3 of the proof) from the wire.
//
// Size: 2 vector commitments + k scalar commitments + k masked bits +
// 2 vector responses + 1 aggregate proof ≈ O(log N), all bit-packed
// (LatticePack). Crossover vs the OR proof is ~N=16; at N=64 it is ~3x
// smaller and the gap grows linearly in N.
//
// Norm growth: the aggregate witness carries kKappa^k, which is what sizes
// q (48-bit) and caps k ≈ 6 (N = 64) at the current parameters. Larger
// Phase 3 windows use the β-ary generalization (β^k = N with small k, e.g.
// β=16, k=3 for N=4096: kKappa³ ≈ 2^14) — a parameter/loop change on this
// same skeleton, not a new protocol.
//
// *** GROUNDWORK — NOT CONSENSUS. Parameters provisional; see LatticeRing.h. ***

#include <array>
#include <cstdint>
#include <vector>

#include "LatticeZk.h"

namespace CryptoPQ {
namespace Lattice {

// Masked-bit mask magnitude and the vector-response mask magnitude.
constexpr uint64_t kGkAlpha  = kGamma;  // f masks
constexpr uint64_t kGkGammaR = kGamma;  // r_A / r_D masks

// Statement-derived bounds for the aggregate zero-opening leg.
struct GkAggregateBounds {
  uint64_t witnessBound;  // B* = kKappa^k·β_w + Σ_{i<k} kKappa^i
  uint64_t maskGamma;     // covering mask for the aggregate proof
};
GkAggregateBounds gkAggregateBounds(std::size_t k, uint64_t witnessNormBound);

struct LogOneOutOfManyProof {
  std::array<uint8_t, 32> challengeSeed{};
  VecCommitment B;             // bit commitment (sent; A recomputed)
  VecCommitment C;             // product-term commitment (sent; D recomputed)
  std::vector<Commitment> E;   // k garbage commitments
  std::vector<Poly> f;         // k masked bits, box(kGkAlpha−2)
  std::vector<Poly> zB, zC;    // vecRandLen(k) responses, box(zBound-style)
  ZeroOpeningProof aggregate;  // zero-opening on C*
};

// Optional denomination shortcut: when every statement is C_j = c − d_j·G (the
// membership-in-D case), the aggregate C* is computed with the Σ_j p_j = x^k
// collapse instead of a per-statement commitment-scaling — a ~4x cut in the
// verifier's dominant cost, bit-identical to the generic path. `statements`
// must still be the same shifted set (it binds the Fiat-Shamir transcript);
// the hint only changes how C* is *computed*, never what is proven.
struct DenomAggregateHint {
  const Commitment*            c;
  const std::vector<uint64_t>* denominations;
};

// Prove statements[secretIndex] = Com(0; r) with ‖r‖∞ ≤ witnessNormBound.
// statements.size() must be a power of two (callers pad; see valueInSet).
// vecKey must have ell == log2(statements.size()). `denomHint` (optional) is the
// consensus-path shortcut described above; nullptr keeps the generic aggregate.
LogOneOutOfManyProof proveLogOneOutOfMany(
    const CommitKey& key, const VecCommitKey& vecKey,
    const std::vector<Commitment>& statements, std::size_t secretIndex,
    const Randomness& r, uint64_t witnessNormBound,
    const std::vector<uint8_t>& context, const std::array<uint8_t, 32>& rngSeed,
    const DenomAggregateHint* denomHint = nullptr);

bool verifyLogOneOutOfMany(const CommitKey& key, const VecCommitKey& vecKey,
                           const std::vector<Commitment>& statements,
                           const LogOneOutOfManyProof& proof,
                           uint64_t witnessNormBound,
                           const std::vector<uint8_t>& context,
                           const DenomAggregateHint* denomHint = nullptr);

// --- Denomination membership (log-size) -------------------------------------
// Same statement as proveValueInSet in LatticeOneOutOfMany: the committed
// value of C is one of `denominations`. Non-power-of-two sets are padded by
// repeating the last denomination (a multiset — membership is unchanged).
LogOneOutOfManyProof proveValueInSetLog(
    const CommitKey& key, const VecCommitKey& vecKey, const Commitment& c,
    const std::vector<uint64_t>& denominations, std::size_t secretIndex,
    const Randomness& r, const std::vector<uint8_t>& context,
    const std::array<uint8_t, 32>& rngSeed);

bool verifyValueInSetLog(const CommitKey& key, const VecCommitKey& vecKey,
                         const Commitment& c,
                         const std::vector<uint64_t>& denominations,
                         const LogOneOutOfManyProof& proof,
                         const std::vector<uint8_t>& context);

// --- Wire serialization (bit-packed) -----------------------------------------
// Layout is fixed by (k, witnessNormBound); parse rejects malformed input.
std::vector<uint8_t> serializeLogProof(const LogOneOutOfManyProof& proof,
                                       std::size_t k, uint64_t witnessNormBound);
bool parseLogProof(const std::vector<uint8_t>& bytes, std::size_t k,
                   uint64_t witnessNormBound, LogOneOutOfManyProof& out);

// --- Pair variant (Phase 3 shielded spend) ------------------------------------
// Two statement vectors over the SAME hidden index:
//   statements1[l] = Com(0; r1)   and   statements2[l] = Com(0; r2).
// One shared bit structure (B, C, f and one challenge x) drives both legs, so a
// single extracted bit vector opens both — the index binding is structural, not
// an extra clause. Each leg keeps its own garbage commitments and its own
// aggregate zero-opening so the witness norm bounds stay per-leg:
//   * folding the legs with a random challenge weight (RLC) would multiply the
//     witness bound by kKappa and push k = 6 out of the maskGamma < q/4
//     envelope (kKappa^6·(1+2·kKappa) ≈ 2^33.2 vs the ≈ 2^29.3 that fits);
//   * an UNWEIGHTED sum of the two legs is forgeable: the prover picks the
//     second-leg commitment after seeing the first, so it can shift committed
//     message between the legs (serial malleability + value inflation).
// Two legs sharing bits cost k extra garbage commitments and one extra
// zero-opening — the honest price of the binding.
struct LogPairProof {
  std::array<uint8_t, 32> challengeSeed{};
  VecCommitment B;                  // shared bit commitment (A recomputed)
  VecCommitment C;                  // shared product-term commitment (D recomputed)
  std::vector<Commitment> E1, E2;   // k garbage commitments per leg
  std::vector<Poly> f;              // k masked bits
  std::vector<Poly> zB, zC;         // vecRandLen(k) responses
  ZeroOpeningProof aggregate1;      // zero-opening on C1*
  ZeroOpeningProof aggregate2;      // zero-opening on C2*
};

// Prove statements1[secretIndex] = Com(0; r1) AND statements2[secretIndex] =
// Com(0; r2), ‖r1‖∞ ≤ witnessNormBound1, ‖r2‖∞ ≤ witnessNormBound2. Both
// vectors must have the same power-of-two size (callers pad; multiset padding).
LogPairProof proveLogPair(const CommitKey& key, const VecCommitKey& vecKey,
                          const std::vector<Commitment>& statements1,
                          const std::vector<Commitment>& statements2,
                          std::size_t secretIndex,
                          const Randomness& r1, uint64_t witnessNormBound1,
                          const Randomness& r2, uint64_t witnessNormBound2,
                          const std::vector<uint8_t>& context,
                          const std::array<uint8_t, 32>& rngSeed);

bool verifyLogPair(const CommitKey& key, const VecCommitKey& vecKey,
                   const std::vector<Commitment>& statements1,
                   const std::vector<Commitment>& statements2,
                   const LogPairProof& proof,
                   uint64_t witnessNormBound1, uint64_t witnessNormBound2,
                   const std::vector<uint8_t>& context);

// Layout fixed by (k, witnessNormBound1, witnessNormBound2); parse enforces
// canonical bytes (exact length, in-box coefficients, re-serialize-equal).
std::vector<uint8_t> serializeLogPairProof(const LogPairProof& proof,
                                           std::size_t k,
                                           uint64_t witnessNormBound1,
                                           uint64_t witnessNormBound2);
bool parseLogPairProof(const std::vector<uint8_t>& bytes, std::size_t k,
                       uint64_t witnessNormBound1, uint64_t witnessNormBound2,
                       LogPairProof& out);

}  // namespace Lattice
}  // namespace CryptoPQ
