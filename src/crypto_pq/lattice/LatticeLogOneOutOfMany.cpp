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

#include "LatticeLogOneOutOfMany.h"

#include <cassert>
#include <cstring>

#include "../PqHash.h"
#include "LatticePack.h"

namespace CryptoPQ {
namespace Lattice {

namespace {

constexpr char kDomainFsGk[]          = "discrete-pq-ct-fs-gk-v1";
constexpr char kDomainFsGkAggregate[] = "discrete-pq-ct-fs-gk-agg-v1";
// Pair variant (Phase 3 shielded spend): its own transcript domain plus one
// domain per aggregate leg, so no pair transcript can collide with a Phase 2
// single-set transcript and no leg can be replayed as the other.
constexpr char kDomainFsGkPair[]      = "discrete-pq-ct-fs-gk2-v1";
constexpr char kDomainFsGkPairAgg1[]  = "discrete-pq-ct-fs-gk2-agg1-v1";
constexpr char kDomainFsGkPairAgg2[]  = "discrete-pq-ct-fs-gk2-agg2-v1";

// Masked bits carry signal ‖x·δ‖∞ ≤ 1 (δ is a 0/1 constant), so the
// acceptance box is kGkAlpha − 2.
constexpr uint64_t kFBound = kGkAlpha - 2;
// Vector responses carry signal ‖x·r‖∞ ≤ kKappa (r ternary).
constexpr uint64_t kZVecBound = kGkGammaR - 1 - kKappa * kEta;

// Prover nonce layout: survives the <<8 shift inside the vector samplers.
uint64_t nonceOf(uint64_t attempt, uint64_t tag, uint64_t idx) {
  return (attempt << 24) | (tag << 16) | idx;
}

std::size_t levelsOf(std::size_t n) {
  std::size_t k = 0;
  while ((std::size_t(1) << k) < n) ++k;
  return k;
}

Commitment commitScale(const Poly& s, const Commitment& c) {
  Commitment r;
  for (std::size_t i = 0; i < kMu; ++i) r.t0[i] = polyMul(s, c.t0[i]);
  r.t1 = polyMul(s, c.t1);
  return r;
}

Hash256 masterHash(const std::vector<uint8_t>& context, const CommitKey& key,
                   const VecCommitKey& vecKey,
                   const std::vector<Commitment>& statements,
                   const VecCommitment& b, const VecCommitment& c,
                   const std::vector<Commitment>& e, const VecCommitment& a,
                   const VecCommitment& d,
                   const DenomAggregateHint* denomHint) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), kDomainFsGk, kDomainFsGk + std::strlen(kDomainFsGk));
  buf.insert(buf.end(), key.seed.begin(), key.seed.end());
  buf.insert(buf.end(), vecKey.seed.begin(), vecKey.seed.end());
  const uint64_t n = statements.size();
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((n >> (8 * i)) & 0xFF));
  const uint32_t ctxLen = static_cast<uint32_t>(context.size());
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((ctxLen >> (8 * i)) & 0xFF));
  buf.insert(buf.end(), context.begin(), context.end());
  // Statement binding. The Fiat-Shamir transcript must fix the statement set so
  // the prover cannot adapt it to the challenge. For the denomination case the
  // whole set is DETERMINED by (c, denominations) — statements[j] = c − d_j·G —
  // so binding c once plus the public denomination values is equivalent to
  // binding all 2^k derived commitments, and avoids re-serializing c.t0 64×
  // (~524 KB → ~9 KB). The generic path still binds every statement.
  if (denomHint) {
    commitmentAppendBytes(buf, *denomHint->c);
    for (uint64_t dv : *denomHint->denominations) {
      for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((dv >> (8 * i)) & 0xFF));
    }
  } else {
    for (const auto& s : statements) commitmentAppendBytes(buf, s);
  }
  vecCommitmentAppendBytes(buf, b);
  vecCommitmentAppendBytes(buf, c);
  for (const auto& ei : e) commitmentAppendBytes(buf, ei);
  vecCommitmentAppendBytes(buf, a);
  vecCommitmentAppendBytes(buf, d);
  return sha3_256(buf.data(), buf.size());
}

// All p_j(x) = Π_μ (bit_μ(j) ? f_μ : x−f_μ), j = 0..2^k−1, computed with a
// product tree: 2^{k+1}−2 ring multiplications instead of the 2^k·(k−1) of
// independent per-index evaluation (126 vs 320 at k=6). Bit-identical to the
// naive Π, so it changes cost only, never the result.
std::vector<Poly> computeAllPj(const std::vector<Poly>& f, std::size_t k,
                               const Poly& x) {
  std::vector<Poly> prod(1, polyConst(1));
  for (std::size_t mu = 0; mu < k; ++mu) {
    const Poly xmf = polySub(x, f[mu]);   // bit_μ = 0 term
    const std::size_t half = prod.size();  // 2^μ
    std::vector<Poly> next(half * 2);
    for (std::size_t i = 0; i < half; ++i) {
      next[i]        = polyMul(prod[i], xmf);    // bit_μ = 0
      next[i + half] = polyMul(prod[i], f[mu]);  // bit_μ = 1 (new high bit)
    }
    prod = std::move(next);
  }
  return prod;
}

// Subtract the garbage-commitment leg Σ_i x^i·E_i from `acc` (shared tail).
void subtractGarbageLeg(Commitment& acc, const std::vector<Commitment>& e,
                        std::size_t k, const Poly& x) {
  Poly xPow = polyConst(1);
  for (std::size_t i = 0; i < k; ++i) {
    acc = commitSub(acc, commitScale(xPow, e[i]));
    xPow = polyMul(xPow, x);
  }
}

// C* = Σ_j p_j(x)·C_j − Σ_i x^i·E_i — the derived aggregate statement, for
// ARBITRARY statements (Phase 3 coin membership). Uses the product tree for the
// p_j but still pays one commitment-scaling per statement.
Commitment aggregateStatement(const std::vector<Commitment>& statements,
                              const std::vector<Commitment>& e,
                              const std::vector<Poly>& f, std::size_t k,
                              const Poly& x) {
  const std::vector<Poly> pj = computeAllPj(f, k, x);
  Commitment acc;  // zero
  for (std::size_t j = 0; j < statements.size(); ++j) {
    acc = commitAdd(acc, commitScale(pj[j], statements[j]));
  }
  subtractGarbageLeg(acc, e, k, x);
  return acc;
}

// DENOMINATION fast path: when every statement is C_j = c − publicValue(d_j)
// (the membership-in-D case, the consensus hot path), all C_j share the same
// c and differ only by the public scalar d_j in the message coordinate. The GK
// identity Σ_j p_j(x) = x^k then collapses the per-statement leg:
//
//   Σ_j p_j(x)·C_j = ( x^k·c.t0 ,  x^k·c.t1 − Σ_j d_j·p_j(x) )
//
// so the 2^k commitment-scalings (2^k·(kMu+1) ring mults) become kMu+1
// scalings of the shared c plus 2^k *scalar* poly scalings (no NTT). This is
// the lattice analog of precomputing the ECC denomination ring: the fixed
// structure of the statement set is exploited so the verifier stops redoing
// per-denomination heavy work. Bit-identical to aggregateStatement over the
// same shifted statements.
Commitment aggregateStatementDenom(const Commitment& c,
                                   const std::vector<uint64_t>& denoms,
                                   const std::vector<Commitment>& e,
                                   const std::vector<Poly>& f, std::size_t k,
                                   const Poly& x) {
  const std::vector<Poly> pj = computeAllPj(f, k, x);
  Poly xk = polyConst(1);
  for (std::size_t i = 0; i < k; ++i) xk = polyMul(xk, x);

  Commitment acc;
  for (std::size_t i = 0; i < kMu; ++i) acc.t0[i] = polyMul(xk, c.t0[i]);
  Poly t1 = polyMul(xk, c.t1);
  const std::size_t n = std::size_t(1) << k;
  for (std::size_t j = 0; j < n; ++j) {
    // Padded slots (j ≥ denoms.size()) repeat the last denomination — the same
    // multiset padding shiftedStatements() applies.
    const uint64_t dj = j < denoms.size() ? denoms[j] : denoms.back();
    t1 = polySub(t1, polyScale(pj[j], dj));
  }
  acc.t1 = t1;

  subtractGarbageLeg(acc, e, k, x);
  return acc;
}

std::vector<uint8_t> aggregateContext(const std::vector<uint8_t>& context,
                                      const std::array<uint8_t, 32>& seed) {
  std::vector<uint8_t> ctx = context;
  ctx.insert(ctx.end(), seed.begin(), seed.end());
  return ctx;
}

}  // namespace

GkAggregateBounds gkAggregateBounds(std::size_t k, uint64_t witnessNormBound) {
  GkAggregateBounds b;
  uint64_t kpow = 1;  // kKappa^i
  uint64_t sum = 0;   // Σ_{i<k} kKappa^i
  for (std::size_t i = 0; i < k; ++i) {
    sum += kpow;
    kpow *= kKappa;
  }
  b.witnessBound = kpow * witnessNormBound + sum;
  // Covering mask: acceptance ≈ exp(−d·λ·κ·B*/γ) — 2·κ·d·λ·B* gives ~0.6.
  // Callers must check maskGamma < kQ/4 (the parameter envelope); it is NOT
  // asserted here so a verifier can reject an out-of-envelope k gracefully.
  b.maskGamma = 2 * kKappa * (kD * kLambda) * b.witnessBound;
  return b;
}

namespace {
// The aggregate C*, using the denomination shortcut when present.
Commitment aggregateFor(const std::vector<Commitment>& statements,
                        const std::vector<Commitment>& e,
                        const std::vector<Poly>& f, std::size_t k, const Poly& x,
                        const DenomAggregateHint* hint) {
  if (hint) {
    return aggregateStatementDenom(*hint->c, *hint->denominations, e, f, k, x);
  }
  return aggregateStatement(statements, e, f, k, x);
}
}  // namespace

LogOneOutOfManyProof proveLogOneOutOfMany(
    const CommitKey& key, const VecCommitKey& vecKey,
    const std::vector<Commitment>& statements, std::size_t secretIndex,
    const Randomness& r, uint64_t witnessNormBound,
    const std::vector<uint8_t>& context, const std::array<uint8_t, 32>& rngSeed,
    const DenomAggregateHint* denomHint) {
  const std::size_t n = statements.size();
  const std::size_t k = levelsOf(n);
  assert(k >= 1 && k <= 8 && (std::size_t(1) << k) == n && vecKey.ell == k);
  assert(secretIndex < n);
  const GkAggregateBounds agg = gkAggregateBounds(k, witnessNormBound);
  assert(agg.maskGamma < kQ / 4);

  LogOneOutOfManyProof proof;
  for (uint64_t attempt = 0;; ++attempt) {
    // --- First message ------------------------------------------------------
    std::vector<Poly> delta(k), a(k), u(k), v(k);
    for (std::size_t mu = 0; mu < k; ++mu) {
      const bool bit = (secretIndex >> mu) & 1;
      delta[mu] = polyConst(bit ? 1 : 0);
      a[mu] = polyBox(rngSeed.data(), rngSeed.size(), kDomainFsGk,
                      nonceOf(attempt, 1, mu), kGkAlpha - 1);
      u[mu] = bit ? polyNeg(a[mu]) : a[mu];  // a(1−2δ)
      v[mu] = polyNeg(polyMul(a[mu], a[mu]));  // −a²
    }
    const VecRand rA = sampleVecBox(k, rngSeed.data(), rngSeed.size(),
                                    nonceOf(attempt, 2, 0), kGkGammaR - 1);
    const VecRand rB = sampleVecTernary(k, rngSeed.data(), rngSeed.size(),
                                        nonceOf(attempt, 3, 0));
    const VecRand rC = sampleVecTernary(k, rngSeed.data(), rngSeed.size(),
                                        nonceOf(attempt, 4, 0));
    const VecRand rD = sampleVecBox(k, rngSeed.data(), rngSeed.size(),
                                    nonceOf(attempt, 5, 0), kGkGammaR - 1);
    const VecCommitment A = commitVec(vecKey, a, rA);
    proof.B = commitVec(vecKey, delta, rB);
    const VecCommitment Cc = commitVec(vecKey, u, rC);
    proof.C = Cc;
    const VecCommitment D = commitVec(vecKey, v, rD);

    // Coefficients p_{j,i} (i < k) of p_j(x) — prover-side, uses the bits.
    // P is the running product of (t1·x + t0) terms, as x-coefficient lists.
    std::vector<Randomness> rho(k);
    proof.E.assign(k, Commitment{});
    {
      std::vector<std::vector<Poly>> coeffs(n);
      for (std::size_t j = 0; j < n; ++j) {
        std::vector<Poly> P{polyConst(1)};
        for (std::size_t mu = 0; mu < k; ++mu) {
          const bool jbit = (j >> mu) & 1;
          const Poly t0 = jbit ? a[mu] : polyNeg(a[mu]);
          const Poly t1 = jbit ? delta[mu] : polySub(polyConst(1), delta[mu]);
          std::vector<Poly> Pn(P.size() + 1);
          for (std::size_t i = 0; i < P.size(); ++i) {
            Pn[i] = polyAdd(Pn[i], polyMul(P[i], t0));
            Pn[i + 1] = polyAdd(Pn[i + 1], polyMul(P[i], t1));
          }
          P = std::move(Pn);
        }
        coeffs[j] = std::move(P);
      }
      for (std::size_t i = 0; i < k; ++i) {
        rho[i] = sampleRandomness(rngSeed.data(), rngSeed.size(),
                                  nonceOf(attempt, 6, i));
        Commitment gi = commit(key, polyConst(0), rho[i]);
        for (std::size_t j = 0; j < n; ++j) {
          gi = commitAdd(gi, commitScale(coeffs[j][i], statements[j]));
        }
        proof.E[i] = gi;
      }
    }

    // --- Challenge ----------------------------------------------------------
    const Hash256 master =
        masterHash(context, key, vecKey, statements, proof.B, proof.C, proof.E, A, D, denomHint);
    std::memcpy(proof.challengeSeed.data(), master.data(), 32);
    const Poly x = polyChallenge(master.data(), master.size(), kDomainFsGk);

    // --- Responses (rejection-sampled) --------------------------------------
    bool ok = true;
    proof.f.assign(k, Poly{});
    for (std::size_t mu = 0; mu < k && ok; ++mu) {
      proof.f[mu] = polyAdd(polyMul(x, delta[mu]), a[mu]);
      ok = polyInfNorm(proof.f[mu]) <= kFBound;
    }
    const std::size_t lv = vecRandLen(k);
    proof.zB.assign(lv, Poly{});
    proof.zC.assign(lv, Poly{});
    for (std::size_t t = 0; t < lv && ok; ++t) {
      proof.zB[t] = polyAdd(polyMul(x, rB[t]), rA[t]);
      proof.zC[t] = polyAdd(polyMul(x, rC[t]), rD[t]);
      ok = polyInfNorm(proof.zB[t]) <= kZVecBound &&
           polyInfNorm(proof.zC[t]) <= kZVecBound;
    }
    if (!ok) {
      continue;  // abort: restart with fresh masks
    }

    // --- Aggregate zero-opening on C* ---------------------------------------
    Poly xPow = polyConst(1);
    std::vector<Poly> xPows(k + 1);
    for (std::size_t i = 0; i <= k; ++i) {
      xPows[i] = xPow;
      xPow = polyMul(xPow, x);
    }
    Randomness wStar;
    for (std::size_t t = 0; t < kLambda; ++t) {
      Poly acc = polyMul(xPows[k], r[t]);
      for (std::size_t i = 0; i < k; ++i) {
        acc = polySub(acc, polyMul(xPows[i], rho[i][t]));
      }
      wStar[t] = acc;
    }
    const Commitment cStar = aggregateFor(statements, proof.E, proof.f, k, x, denomHint);

    // Fresh seed for the inner proof's masks, bound to this attempt.
    std::vector<uint8_t> aseed(rngSeed.begin(), rngSeed.end());
    const char tag[] = "gk-agg";
    aseed.insert(aseed.end(), tag, tag + sizeof(tag));
    for (int i = 0; i < 8; ++i) aseed.push_back(static_cast<uint8_t>((attempt >> (8 * i)) & 0xFF));
    const Hash256 innerSeedH = sha3_256(aseed.data(), aseed.size());
    std::array<uint8_t, 32> innerSeed;
    std::memcpy(innerSeed.data(), innerSeedH.data(), 32);

    proof.aggregate = proveZeroOpening(
        key, cStar, wStar, agg.witnessBound, kDomainFsGkAggregate,
        aggregateContext(context, proof.challengeSeed), innerSeed, agg.maskGamma);
    return proof;
  }
}

bool verifyLogOneOutOfMany(const CommitKey& key, const VecCommitKey& vecKey,
                           const std::vector<Commitment>& statements,
                           const LogOneOutOfManyProof& proof,
                           uint64_t witnessNormBound,
                           const std::vector<uint8_t>& context,
                           const DenomAggregateHint* denomHint) {
  const std::size_t n = statements.size();
  const std::size_t k = levelsOf(n);
  // k ≤ 8 also keeps the u64 bound arithmetic in gkAggregateBounds exact.
  if (k < 1 || k > 8 || (std::size_t(1) << k) != n || vecKey.ell != k) {
    return false;
  }
  const std::size_t lv = vecRandLen(k);
  if (proof.E.size() != k || proof.f.size() != k || proof.zB.size() != lv ||
      proof.zC.size() != lv || proof.B.t0.size() != kMu ||
      proof.B.t.size() != k || proof.C.t0.size() != kMu || proof.C.t.size() != k) {
    return false;
  }
  const GkAggregateBounds agg = gkAggregateBounds(k, witnessNormBound);
  if (agg.maskGamma >= kQ / 4) {
    return false;  // statement out of the parameter envelope
  }

  // Norm checks on every transmitted response.
  for (std::size_t mu = 0; mu < k; ++mu) {
    if (polyInfNorm(proof.f[mu]) > kFBound) {
      return false;
    }
  }
  for (std::size_t t = 0; t < lv; ++t) {
    if (polyInfNorm(proof.zB[t]) > kZVecBound ||
        polyInfNorm(proof.zC[t]) > kZVecBound) {
      return false;
    }
  }

  const Poly x = polyChallenge(proof.challengeSeed.data(),
                               proof.challengeSeed.size(), kDomainFsGk);

  // Reconstruct the untransmitted first-message commitments:
  //   A = Com(f⃗; z_B) − x·B,   D = Com(h⃗; z_C) − x·C,  h_μ = f_μ(x − f_μ).
  const VecCommitment A =
      vecCommitSub(commitVec(vecKey, proof.f, proof.zB),
                   vecCommitScale(x, proof.B));
  std::vector<Poly> h(k);
  for (std::size_t mu = 0; mu < k; ++mu) {
    h[mu] = polyMul(proof.f[mu], polySub(x, proof.f[mu]));
  }
  const VecCommitment D =
      vecCommitSub(commitVec(vecKey, h, proof.zC), vecCommitScale(x, proof.C));

  // Re-derive the Fiat-Shamir hash over the full first message.
  const Hash256 master =
      masterHash(context, key, vecKey, statements, proof.B, proof.C, proof.E, A, D, denomHint);
  if (std::memcmp(master.data(), proof.challengeSeed.data(), 32) != 0) {
    return false;
  }

  // Aggregate statement and its zero-opening proof.
  const Commitment cStar = aggregateFor(statements, proof.E, proof.f, k, x, denomHint);
  return verifyZeroOpening(key, cStar, proof.aggregate, agg.witnessBound,
                           kDomainFsGkAggregate,
                           aggregateContext(context, proof.challengeSeed),
                           agg.maskGamma);
}

namespace {

std::vector<Commitment> shiftedStatements(const Commitment& c,
                                          const std::vector<uint64_t>& denoms) {
  std::vector<Commitment> statements;
  std::size_t n = 1;
  while (n < denoms.size()) n <<= 1;
  if (n < 2) n = 2;
  statements.reserve(n);
  for (uint64_t d : denoms) {
    statements.push_back(commitSub(c, publicValueCommitment(d)));
  }
  while (statements.size() < n) {
    statements.push_back(statements.back());  // multiset padding
  }
  return statements;
}

}  // namespace

LogOneOutOfManyProof proveValueInSetLog(
    const CommitKey& key, const VecCommitKey& vecKey, const Commitment& c,
    const std::vector<uint64_t>& denominations, std::size_t secretIndex,
    const Randomness& r, const std::vector<uint8_t>& context,
    const std::array<uint8_t, 32>& rngSeed) {
  const DenomAggregateHint hint{&c, &denominations};
  return proveLogOneOutOfMany(key, vecKey, shiftedStatements(c, denominations),
                              secretIndex, r, kEta, context, rngSeed, &hint);
}

bool verifyValueInSetLog(const CommitKey& key, const VecCommitKey& vecKey,
                         const Commitment& c,
                         const std::vector<uint64_t>& denominations,
                         const LogOneOutOfManyProof& proof,
                         const std::vector<uint8_t>& context) {
  const DenomAggregateHint hint{&c, &denominations};
  return verifyLogOneOutOfMany(key, vecKey, shiftedStatements(c, denominations),
                               proof, kEta, context, &hint);
}

std::vector<uint8_t> serializeLogProof(const LogOneOutOfManyProof& proof,
                                       std::size_t k, uint64_t witnessNormBound) {
  const GkAggregateBounds agg = gkAggregateBounds(k, witnessNormBound);
  const uint64_t zAggBound = zBound(agg.witnessBound, agg.maskGamma);
  BitWriter w;
  for (uint8_t b : proof.challengeSeed) w.write(b, 8);
  for (const auto& p : proof.B.t0) packPolyFull(w, p);
  for (const auto& p : proof.B.t) packPolyFull(w, p);
  for (const auto& p : proof.C.t0) packPolyFull(w, p);
  for (const auto& p : proof.C.t) packPolyFull(w, p);
  for (const auto& e : proof.E) {
    for (const auto& p : e.t0) packPolyFull(w, p);
    packPolyFull(w, e.t1);
  }
  bool ok = true;
  for (const auto& p : proof.f) ok &= packPolyCentered(w, p, kFBound);
  for (const auto& p : proof.zB) ok &= packPolyCentered(w, p, kZVecBound);
  for (const auto& p : proof.zC) ok &= packPolyCentered(w, p, kZVecBound);
  for (uint8_t b : proof.aggregate.challengeHash) w.write(b, 8);
  for (const auto& p : proof.aggregate.z) ok &= packPolyCentered(w, p, zAggBound);
  assert(ok);
  (void)ok;
  return w.take();
}

bool parseLogProof(const std::vector<uint8_t>& bytes, std::size_t k,
                   uint64_t witnessNormBound, LogOneOutOfManyProof& out) {
  const GkAggregateBounds agg = gkAggregateBounds(k, witnessNormBound);
  const uint64_t zAggBound = zBound(agg.witnessBound, agg.maskGamma);
  const std::size_t lv = vecRandLen(k);
  BitReader r(bytes);
  for (auto& b : out.challengeSeed) b = static_cast<uint8_t>(r.read(8));
  out.B.t0.resize(kMu);
  out.B.t.resize(k);
  out.C.t0.resize(kMu);
  out.C.t.resize(k);
  bool ok = true;
  for (auto& p : out.B.t0) ok &= unpackPolyFull(r, p);
  for (auto& p : out.B.t) ok &= unpackPolyFull(r, p);
  for (auto& p : out.C.t0) ok &= unpackPolyFull(r, p);
  for (auto& p : out.C.t) ok &= unpackPolyFull(r, p);
  out.E.assign(k, Commitment{});
  for (auto& e : out.E) {
    for (auto& p : e.t0) ok &= unpackPolyFull(r, p);
    ok &= unpackPolyFull(r, e.t1);
  }
  out.f.assign(k, Poly{});
  out.zB.assign(lv, Poly{});
  out.zC.assign(lv, Poly{});
  for (auto& p : out.f) ok &= unpackPolyCentered(r, p, kFBound);
  for (auto& p : out.zB) ok &= unpackPolyCentered(r, p, kZVecBound);
  for (auto& p : out.zC) ok &= unpackPolyCentered(r, p, kZVecBound);
  for (auto& b : out.aggregate.challengeHash) b = static_cast<uint8_t>(r.read(8));
  for (auto& p : out.aggregate.z) ok &= unpackPolyCentered(r, p, zAggBound);
  if (!ok || !r.ok()) {
    return false;
  }
  // Canonical bytes: exact length and zero padding bits, so each proof value
  // has exactly ONE representation (same discipline as parseZeroOpeningProof).
  return serializeLogProof(out, k, witnessNormBound) == bytes;
}

// --- Pair variant --------------------------------------------------------------

namespace {

Hash256 masterHashPair(const std::vector<uint8_t>& context, const CommitKey& key,
                       const VecCommitKey& vecKey,
                       const std::vector<Commitment>& statements1,
                       const std::vector<Commitment>& statements2,
                       const VecCommitment& b, const VecCommitment& c,
                       const std::vector<Commitment>& e1,
                       const std::vector<Commitment>& e2,
                       const VecCommitment& a, const VecCommitment& d) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), kDomainFsGkPair,
             kDomainFsGkPair + std::strlen(kDomainFsGkPair));
  buf.insert(buf.end(), key.seed.begin(), key.seed.end());
  buf.insert(buf.end(), vecKey.seed.begin(), vecKey.seed.end());
  const uint64_t n = statements1.size();
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((n >> (8 * i)) & 0xFF));
  const uint32_t ctxLen = static_cast<uint32_t>(context.size());
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((ctxLen >> (8 * i)) & 0xFF));
  buf.insert(buf.end(), context.begin(), context.end());
  // Both statement sets are bound in full (generic path — no fixed structure to
  // exploit like the denomination shortcut; a Merkle-root binding hint over the
  // consensus window is a later size/speed knob, not a soundness need).
  for (const auto& s : statements1) commitmentAppendBytes(buf, s);
  for (const auto& s : statements2) commitmentAppendBytes(buf, s);
  vecCommitmentAppendBytes(buf, b);
  vecCommitmentAppendBytes(buf, c);
  for (const auto& ei : e1) commitmentAppendBytes(buf, ei);
  for (const auto& ei : e2) commitmentAppendBytes(buf, ei);
  vecCommitmentAppendBytes(buf, a);
  vecCommitmentAppendBytes(buf, d);
  return sha3_256(buf.data(), buf.size());
}

std::array<uint8_t, 32> pairInnerSeed(const std::array<uint8_t, 32>& rngSeed,
                                      const char* tag, uint64_t attempt) {
  std::vector<uint8_t> aseed(rngSeed.begin(), rngSeed.end());
  aseed.insert(aseed.end(), tag, tag + std::strlen(tag) + 1);
  for (int i = 0; i < 8; ++i) aseed.push_back(static_cast<uint8_t>((attempt >> (8 * i)) & 0xFF));
  const Hash256 h = sha3_256(aseed.data(), aseed.size());
  std::array<uint8_t, 32> seed;
  std::memcpy(seed.data(), h.data(), 32);
  return seed;
}

}  // namespace

LogPairProof proveLogPair(const CommitKey& key, const VecCommitKey& vecKey,
                          const std::vector<Commitment>& statements1,
                          const std::vector<Commitment>& statements2,
                          std::size_t secretIndex,
                          const Randomness& r1, uint64_t witnessNormBound1,
                          const Randomness& r2, uint64_t witnessNormBound2,
                          const std::vector<uint8_t>& context,
                          const std::array<uint8_t, 32>& rngSeed) {
  const std::size_t n = statements1.size();
  const std::size_t k = levelsOf(n);
  assert(statements2.size() == n);
  assert(k >= 1 && k <= 8 && (std::size_t(1) << k) == n && vecKey.ell == k);
  assert(secretIndex < n);
  const GkAggregateBounds agg1 = gkAggregateBounds(k, witnessNormBound1);
  const GkAggregateBounds agg2 = gkAggregateBounds(k, witnessNormBound2);
  assert(agg1.maskGamma < kQ / 4 && agg2.maskGamma < kQ / 4);

  LogPairProof proof;
  for (uint64_t attempt = 0;; ++attempt) {
    // --- Shared first message (identical structure to the single variant) ----
    std::vector<Poly> delta(k), a(k), u(k), v(k);
    for (std::size_t mu = 0; mu < k; ++mu) {
      const bool bit = (secretIndex >> mu) & 1;
      delta[mu] = polyConst(bit ? 1 : 0);
      a[mu] = polyBox(rngSeed.data(), rngSeed.size(), kDomainFsGkPair,
                      nonceOf(attempt, 1, mu), kGkAlpha - 1);
      u[mu] = bit ? polyNeg(a[mu]) : a[mu];
      v[mu] = polyNeg(polyMul(a[mu], a[mu]));
    }
    const VecRand rA = sampleVecBox(k, rngSeed.data(), rngSeed.size(),
                                    nonceOf(attempt, 2, 0), kGkGammaR - 1);
    const VecRand rB = sampleVecTernary(k, rngSeed.data(), rngSeed.size(),
                                        nonceOf(attempt, 3, 0));
    const VecRand rC = sampleVecTernary(k, rngSeed.data(), rngSeed.size(),
                                        nonceOf(attempt, 4, 0));
    const VecRand rD = sampleVecBox(k, rngSeed.data(), rngSeed.size(),
                                    nonceOf(attempt, 5, 0), kGkGammaR - 1);
    const VecCommitment A = commitVec(vecKey, a, rA);
    proof.B = commitVec(vecKey, delta, rB);
    proof.C = commitVec(vecKey, u, rC);
    const VecCommitment D = commitVec(vecKey, v, rD);

    // p_{j,i} coefficients once; two garbage legs weighted with the SAME
    // coefficients — this is what welds the two legs to one index.
    std::vector<Randomness> rho1(k), rho2(k);
    proof.E1.assign(k, Commitment{});
    proof.E2.assign(k, Commitment{});
    {
      std::vector<std::vector<Poly>> coeffs(n);
      for (std::size_t j = 0; j < n; ++j) {
        std::vector<Poly> P{polyConst(1)};
        for (std::size_t mu = 0; mu < k; ++mu) {
          const bool jbit = (j >> mu) & 1;
          const Poly t0 = jbit ? a[mu] : polyNeg(a[mu]);
          const Poly t1 = jbit ? delta[mu] : polySub(polyConst(1), delta[mu]);
          std::vector<Poly> Pn(P.size() + 1);
          for (std::size_t i = 0; i < P.size(); ++i) {
            Pn[i] = polyAdd(Pn[i], polyMul(P[i], t0));
            Pn[i + 1] = polyAdd(Pn[i + 1], polyMul(P[i], t1));
          }
          P = std::move(Pn);
        }
        coeffs[j] = std::move(P);
      }
      for (std::size_t i = 0; i < k; ++i) {
        rho1[i] = sampleRandomness(rngSeed.data(), rngSeed.size(),
                                   nonceOf(attempt, 6, i));
        rho2[i] = sampleRandomness(rngSeed.data(), rngSeed.size(),
                                   nonceOf(attempt, 7, i));
        Commitment g1 = commit(key, polyConst(0), rho1[i]);
        Commitment g2 = commit(key, polyConst(0), rho2[i]);
        for (std::size_t j = 0; j < n; ++j) {
          g1 = commitAdd(g1, commitScale(coeffs[j][i], statements1[j]));
          g2 = commitAdd(g2, commitScale(coeffs[j][i], statements2[j]));
        }
        proof.E1[i] = g1;
        proof.E2[i] = g2;
      }
    }

    // --- Challenge ------------------------------------------------------------
    const Hash256 master = masterHashPair(context, key, vecKey, statements1,
                                          statements2, proof.B, proof.C,
                                          proof.E1, proof.E2, A, D);
    std::memcpy(proof.challengeSeed.data(), master.data(), 32);
    const Poly x = polyChallenge(master.data(), master.size(), kDomainFsGkPair);

    // --- Responses (rejection-sampled) -----------------------------------------
    bool ok = true;
    proof.f.assign(k, Poly{});
    for (std::size_t mu = 0; mu < k && ok; ++mu) {
      proof.f[mu] = polyAdd(polyMul(x, delta[mu]), a[mu]);
      ok = polyInfNorm(proof.f[mu]) <= kFBound;
    }
    const std::size_t lv = vecRandLen(k);
    proof.zB.assign(lv, Poly{});
    proof.zC.assign(lv, Poly{});
    for (std::size_t t = 0; t < lv && ok; ++t) {
      proof.zB[t] = polyAdd(polyMul(x, rB[t]), rA[t]);
      proof.zC[t] = polyAdd(polyMul(x, rC[t]), rD[t]);
      ok = polyInfNorm(proof.zB[t]) <= kZVecBound &&
           polyInfNorm(proof.zC[t]) <= kZVecBound;
    }
    if (!ok) {
      continue;  // abort: restart with fresh masks
    }

    // --- Two aggregate zero-openings -------------------------------------------
    std::vector<Poly> xPows(k + 1);
    {
      Poly xPow = polyConst(1);
      for (std::size_t i = 0; i <= k; ++i) {
        xPows[i] = xPow;
        xPow = polyMul(xPow, x);
      }
    }
    Randomness wStar1, wStar2;
    for (std::size_t t = 0; t < kLambda; ++t) {
      Poly acc1 = polyMul(xPows[k], r1[t]);
      Poly acc2 = polyMul(xPows[k], r2[t]);
      for (std::size_t i = 0; i < k; ++i) {
        acc1 = polySub(acc1, polyMul(xPows[i], rho1[i][t]));
        acc2 = polySub(acc2, polyMul(xPows[i], rho2[i][t]));
      }
      wStar1[t] = acc1;
      wStar2[t] = acc2;
    }
    const Commitment c1Star = aggregateStatement(statements1, proof.E1, proof.f, k, x);
    const Commitment c2Star = aggregateStatement(statements2, proof.E2, proof.f, k, x);

    const std::vector<uint8_t> aggCtx = aggregateContext(context, proof.challengeSeed);
    proof.aggregate1 = proveZeroOpening(
        key, c1Star, wStar1, agg1.witnessBound, kDomainFsGkPairAgg1, aggCtx,
        pairInnerSeed(rngSeed, "gk2-agg1", attempt), agg1.maskGamma);
    proof.aggregate2 = proveZeroOpening(
        key, c2Star, wStar2, agg2.witnessBound, kDomainFsGkPairAgg2, aggCtx,
        pairInnerSeed(rngSeed, "gk2-agg2", attempt), agg2.maskGamma);
    return proof;
  }
}

bool verifyLogPair(const CommitKey& key, const VecCommitKey& vecKey,
                   const std::vector<Commitment>& statements1,
                   const std::vector<Commitment>& statements2,
                   const LogPairProof& proof,
                   uint64_t witnessNormBound1, uint64_t witnessNormBound2,
                   const std::vector<uint8_t>& context) {
  const std::size_t n = statements1.size();
  const std::size_t k = levelsOf(n);
  if (statements2.size() != n) {
    return false;
  }
  if (k < 1 || k > 8 || (std::size_t(1) << k) != n || vecKey.ell != k) {
    return false;
  }
  const std::size_t lv = vecRandLen(k);
  if (proof.E1.size() != k || proof.E2.size() != k || proof.f.size() != k ||
      proof.zB.size() != lv || proof.zC.size() != lv ||
      proof.B.t0.size() != kMu || proof.B.t.size() != k ||
      proof.C.t0.size() != kMu || proof.C.t.size() != k) {
    return false;
  }
  const GkAggregateBounds agg1 = gkAggregateBounds(k, witnessNormBound1);
  const GkAggregateBounds agg2 = gkAggregateBounds(k, witnessNormBound2);
  if (agg1.maskGamma >= kQ / 4 || agg2.maskGamma >= kQ / 4) {
    return false;  // statement out of the parameter envelope
  }

  for (std::size_t mu = 0; mu < k; ++mu) {
    if (polyInfNorm(proof.f[mu]) > kFBound) {
      return false;
    }
  }
  for (std::size_t t = 0; t < lv; ++t) {
    if (polyInfNorm(proof.zB[t]) > kZVecBound ||
        polyInfNorm(proof.zC[t]) > kZVecBound) {
      return false;
    }
  }

  const Poly x = polyChallenge(proof.challengeSeed.data(),
                               proof.challengeSeed.size(), kDomainFsGkPair);

  const VecCommitment A =
      vecCommitSub(commitVec(vecKey, proof.f, proof.zB),
                   vecCommitScale(x, proof.B));
  std::vector<Poly> h(k);
  for (std::size_t mu = 0; mu < k; ++mu) {
    h[mu] = polyMul(proof.f[mu], polySub(x, proof.f[mu]));
  }
  const VecCommitment D =
      vecCommitSub(commitVec(vecKey, h, proof.zC), vecCommitScale(x, proof.C));

  const Hash256 master = masterHashPair(context, key, vecKey, statements1,
                                        statements2, proof.B, proof.C,
                                        proof.E1, proof.E2, A, D);
  if (std::memcmp(master.data(), proof.challengeSeed.data(), 32) != 0) {
    return false;
  }

  const Commitment c1Star = aggregateStatement(statements1, proof.E1, proof.f, k, x);
  const Commitment c2Star = aggregateStatement(statements2, proof.E2, proof.f, k, x);
  const std::vector<uint8_t> aggCtx = aggregateContext(context, proof.challengeSeed);
  return verifyZeroOpening(key, c1Star, proof.aggregate1, agg1.witnessBound,
                           kDomainFsGkPairAgg1, aggCtx, agg1.maskGamma) &&
         verifyZeroOpening(key, c2Star, proof.aggregate2, agg2.witnessBound,
                           kDomainFsGkPairAgg2, aggCtx, agg2.maskGamma);
}

std::vector<uint8_t> serializeLogPairProof(const LogPairProof& proof,
                                           std::size_t k,
                                           uint64_t witnessNormBound1,
                                           uint64_t witnessNormBound2) {
  const GkAggregateBounds agg1 = gkAggregateBounds(k, witnessNormBound1);
  const GkAggregateBounds agg2 = gkAggregateBounds(k, witnessNormBound2);
  const uint64_t zAgg1Bound = zBound(agg1.witnessBound, agg1.maskGamma);
  const uint64_t zAgg2Bound = zBound(agg2.witnessBound, agg2.maskGamma);
  BitWriter w;
  for (uint8_t b : proof.challengeSeed) w.write(b, 8);
  for (const auto& p : proof.B.t0) packPolyFull(w, p);
  for (const auto& p : proof.B.t) packPolyFull(w, p);
  for (const auto& p : proof.C.t0) packPolyFull(w, p);
  for (const auto& p : proof.C.t) packPolyFull(w, p);
  for (const auto& e : proof.E1) {
    for (const auto& p : e.t0) packPolyFull(w, p);
    packPolyFull(w, e.t1);
  }
  for (const auto& e : proof.E2) {
    for (const auto& p : e.t0) packPolyFull(w, p);
    packPolyFull(w, e.t1);
  }
  bool ok = true;
  for (const auto& p : proof.f) ok &= packPolyCentered(w, p, kFBound);
  for (const auto& p : proof.zB) ok &= packPolyCentered(w, p, kZVecBound);
  for (const auto& p : proof.zC) ok &= packPolyCentered(w, p, kZVecBound);
  for (uint8_t b : proof.aggregate1.challengeHash) w.write(b, 8);
  for (const auto& p : proof.aggregate1.z) ok &= packPolyCentered(w, p, zAgg1Bound);
  for (uint8_t b : proof.aggregate2.challengeHash) w.write(b, 8);
  for (const auto& p : proof.aggregate2.z) ok &= packPolyCentered(w, p, zAgg2Bound);
  assert(ok);
  (void)ok;
  return w.take();
}

bool parseLogPairProof(const std::vector<uint8_t>& bytes, std::size_t k,
                       uint64_t witnessNormBound1, uint64_t witnessNormBound2,
                       LogPairProof& out) {
  const GkAggregateBounds agg1 = gkAggregateBounds(k, witnessNormBound1);
  const GkAggregateBounds agg2 = gkAggregateBounds(k, witnessNormBound2);
  const uint64_t zAgg1Bound = zBound(agg1.witnessBound, agg1.maskGamma);
  const uint64_t zAgg2Bound = zBound(agg2.witnessBound, agg2.maskGamma);
  const std::size_t lv = vecRandLen(k);
  BitReader r(bytes);
  for (auto& b : out.challengeSeed) b = static_cast<uint8_t>(r.read(8));
  out.B.t0.resize(kMu);
  out.B.t.resize(k);
  out.C.t0.resize(kMu);
  out.C.t.resize(k);
  bool ok = true;
  for (auto& p : out.B.t0) ok &= unpackPolyFull(r, p);
  for (auto& p : out.B.t) ok &= unpackPolyFull(r, p);
  for (auto& p : out.C.t0) ok &= unpackPolyFull(r, p);
  for (auto& p : out.C.t) ok &= unpackPolyFull(r, p);
  out.E1.assign(k, Commitment{});
  out.E2.assign(k, Commitment{});
  for (auto& e : out.E1) {
    for (auto& p : e.t0) ok &= unpackPolyFull(r, p);
    ok &= unpackPolyFull(r, e.t1);
  }
  for (auto& e : out.E2) {
    for (auto& p : e.t0) ok &= unpackPolyFull(r, p);
    ok &= unpackPolyFull(r, e.t1);
  }
  out.f.assign(k, Poly{});
  out.zB.assign(lv, Poly{});
  out.zC.assign(lv, Poly{});
  for (auto& p : out.f) ok &= unpackPolyCentered(r, p, kFBound);
  for (auto& p : out.zB) ok &= unpackPolyCentered(r, p, kZVecBound);
  for (auto& p : out.zC) ok &= unpackPolyCentered(r, p, kZVecBound);
  for (auto& b : out.aggregate1.challengeHash) b = static_cast<uint8_t>(r.read(8));
  for (auto& p : out.aggregate1.z) ok &= unpackPolyCentered(r, p, zAgg1Bound);
  for (auto& b : out.aggregate2.challengeHash) b = static_cast<uint8_t>(r.read(8));
  for (auto& p : out.aggregate2.z) ok &= unpackPolyCentered(r, p, zAgg2Bound);
  if (!ok || !r.ok()) {
    return false;
  }
  return serializeLogPairProof(out, k, witnessNormBound1, witnessNormBound2) ==
         bytes;
}

}  // namespace Lattice
}  // namespace CryptoPQ
