// Copyright (c) 2026, The Discrete developers
//
// Tests for the Phase 2/3 lattice crypto groundwork (src/crypto_pq/lattice):
// ring/NTT arithmetic, the Module-SIS/LWE commitment, the FS-with-aborts
// zero-opening and balance proofs, the one-out-of-many denomination-membership
// proof, the Phase 3 serial prototype, and the commitment Merkle tree.
//
// The module is groundwork — NOT consensus. These tests pin correctness
// (completeness, homomorphism, reject-on-tamper) and the parameter sanity
// facts the design depends on; they do NOT constitute a security review.

#include "gtest/gtest.h"

#include "CryptoNoteConfig.h"

#include "crypto_pq/lattice/LatticeRing.h"
#include "crypto_pq/lattice/LatticePack.h"
#include "crypto_pq/lattice/LatticeCommit.h"
#include "crypto_pq/lattice/LatticeZk.h"
#include "crypto_pq/lattice/LatticeOneOutOfMany.h"
#include "crypto_pq/lattice/LatticeLogOneOutOfMany.h"
#include "crypto_pq/lattice/ShieldedSerial.h"
#include "crypto_pq/lattice/CommitmentTree.h"

#include <array>
#include <cstdint>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace CryptoPQ;
using namespace CryptoPQ::Lattice;

namespace {

std::array<uint8_t, 32> seedPat(uint8_t v) {
  std::array<uint8_t, 32> s;
  for (std::size_t i = 0; i < 32; ++i) s[i] = static_cast<uint8_t>(v + i);
  return s;
}

// Deterministic Miller-Rabin FOR n == kQ specifically: reuses the module's
// 128-bit-safe mod-kQ arithmetic (mulMod/powMod). The witness set
// {2,3,5,7,11,13,17} is deterministic for all n < 3.4·10^14 > kQ.
bool kQIsPrime() {
  uint64_t d = kQ - 1;
  int r = 0;
  while ((d & 1) == 0) {
    d >>= 1;
    ++r;
  }
  for (uint64_t a : {2ull, 3ull, 5ull, 7ull, 11ull, 13ull, 17ull}) {
    if (kQ % a == 0) return false;
    uint64_t x = powMod(a, d);
    if (x == 1 || x == kQ - 1) continue;
    bool composite = true;
    for (int i = 0; i < r - 1; ++i) {
      x = mulMod(x, x);
      if (x == kQ - 1) {
        composite = false;
        break;
      }
    }
    if (composite) return false;
  }
  return true;
}

}  // namespace

// --- Parameters --------------------------------------------------------------

TEST(PqLattice, ParamsSane) {
  EXPECT_TRUE(kQIsPrime());
  EXPECT_LT(kQ, uint64_t(1) << 48);  // packing/sampling assume a 48-bit q
  // A primitive 2d-th root of unity must exist: q ≡ 1 (mod 2d).
  EXPECT_EQ(kQ % (2 * kD), 1u);
  // CRT-large-Q route: q must exceed the total atomic supply so the mod-q
  // balance identity implies integer equality.
  EXPECT_GT(kQ, CryptoNote::parameters::EMISSION_CURVE_TARGET);
  // The FS acceptance box must stay meaningfully wide for the largest witness
  // bound used in tests/protocols (a 32+64-term balance residual).
  EXPECT_GT(zBound(kEta * 96), kGamma / 2);
  // The log-N membership proof's aggregate mask must fit the modulus for the
  // largest supported level count (k = 6, N = 64).
  EXPECT_LT(gkAggregateBounds(6, kEta).maskGamma, kQ / 4);
}

// --- Ring arithmetic ----------------------------------------------------------

TEST(PqLattice, NttMulMatchesSchoolbook) {
  const auto seed = seedPat(1);
  for (uint64_t n = 0; n < 4; ++n) {
    const Poly a = polyUniform(seed.data(), seed.size(), "test-a", n);
    const Poly b = polyUniform(seed.data(), seed.size(), "test-b", n);
    EXPECT_EQ(polyMul(a, b), polyMulSchoolbook(a, b));
  }
}

TEST(PqLattice, NegacyclicWraparound) {
  // X^(d-1) · X = X^d = −1 in R_q.
  Poly x, xd1;
  x.c[1] = 1;
  xd1.c[kD - 1] = 1;
  const Poly p = polyMul(x, xd1);
  Poly minusOne;
  minusOne.c[0] = kQ - 1;
  EXPECT_EQ(p, minusOne);
}

TEST(PqLattice, SamplersRespectBounds) {
  const auto seed = seedPat(2);
  const Poly t = polyTernary(seed.data(), seed.size(), "test-t", 7);
  EXPECT_LE(polyInfNorm(t), kEta);
  const Poly m = polyBox(seed.data(), seed.size(), "test-m", 7, kGamma - 1);
  EXPECT_LE(polyInfNorm(m), kGamma - 1);
  const Poly c = polyChallenge(seed.data(), seed.size(), "test-c");
  EXPECT_LE(polyInfNorm(c), 1u);
  std::size_t nonzero = 0;
  for (std::size_t i = 0; i < kD; ++i) nonzero += c.c[i] != 0;
  EXPECT_EQ(nonzero, kKappa);
}

// --- Commitment ----------------------------------------------------------------

TEST(PqLattice, CommitOpenRoundtrip) {
  const CommitKey key = expandCommitKey(seedPat(3));
  const auto rs = seedPat(4);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Poly m = polyConst(123456789);
  const Commitment c = commit(key, m, r);

  EXPECT_TRUE(verifyOpen(key, c, m, r));
  EXPECT_FALSE(verifyOpen(key, c, polyConst(123456788), r));
  const Randomness r2 = sampleRandomness(rs.data(), rs.size(), 2);
  EXPECT_FALSE(verifyOpen(key, c, m, r2));
}

TEST(PqLattice, CommitHomomorphic) {
  const CommitKey key = expandCommitKey(seedPat(3));
  const auto rs = seedPat(5);
  const Randomness r1 = sampleRandomness(rs.data(), rs.size(), 1);
  const Randomness r2 = sampleRandomness(rs.data(), rs.size(), 2);
  const Commitment c1 = commitValue(key, 700, r1);
  const Commitment c2 = commitValue(key, 42, r2);

  // commit(700;r1) + commit(42;r2) opens to 742 with r1+r2 (norm ≤ 2η).
  EXPECT_TRUE(verifyOpen(key, commitAdd(c1, c2), polyConst(742),
                         randAdd(r1, r2), 2 * kEta));
  // Subtracting the public value 742 leaves a zero-message commitment.
  const Commitment shifted =
      commitSub(commitAdd(c1, c2), publicValueCommitment(742));
  EXPECT_TRUE(verifyOpen(key, shifted, polyConst(0), randAdd(r1, r2), 2 * kEta));
}

// --- Zero-opening proof ---------------------------------------------------------

TEST(PqLattice, ZeroOpeningProofRoundtrip) {
  const CommitKey key = expandCommitKey(seedPat(6));
  const auto rs = seedPat(7);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 9);
  const Commitment c = commit(key, polyConst(0), r);
  const std::vector<uint8_t> ctx = {0xAA, 0xBB};

  const ZeroOpeningProof proof =
      proveZeroOpening(key, c, r, kEta, kDomainFsOpening, ctx, seedPat(8));
  EXPECT_TRUE(verifyZeroOpening(key, c, proof, kEta, kDomainFsOpening, ctx));

  // Wrong statement, wrong context, and a tampered response must all fail.
  const Randomness r2 = sampleRandomness(rs.data(), rs.size(), 10);
  const Commitment other = commit(key, polyConst(0), r2);
  EXPECT_FALSE(verifyZeroOpening(key, other, proof, kEta, kDomainFsOpening, ctx));
  EXPECT_FALSE(verifyZeroOpening(key, c, proof, kEta, kDomainFsOpening, {0xAA}));
  ZeroOpeningProof bad = proof;
  bad.z[0].c[0] = addMod(bad.z[0].c[0], 1);
  EXPECT_FALSE(verifyZeroOpening(key, c, bad, kEta, kDomainFsOpening, ctx));
}

TEST(PqLattice, NonZeroMessageCannotProveZero) {
  const CommitKey key = expandCommitKey(seedPat(6));
  const auto rs = seedPat(7);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 11);
  // C commits to 1, not 0 — an honest prover run on the false statement must
  // not produce a verifying proof.
  const Commitment c = commit(key, polyConst(1), r);
  const ZeroOpeningProof proof =
      proveZeroOpening(key, c, r, kEta, kDomainFsOpening, {}, seedPat(8));
  EXPECT_FALSE(verifyZeroOpening(key, c, proof, kEta, kDomainFsOpening, {}));
}

// --- Balance proof ---------------------------------------------------------------

TEST(PqLattice, BalanceProofRoundtrip) {
  const CommitKey key = expandCommitKey(seedPat(9));
  const auto rs = seedPat(10);
  const Randomness rIn1 = sampleRandomness(rs.data(), rs.size(), 1);
  const Randomness rIn2 = sampleRandomness(rs.data(), rs.size(), 2);
  const Randomness rOut1 = sampleRandomness(rs.data(), rs.size(), 3);
  const Randomness rOut2 = sampleRandomness(rs.data(), rs.size(), 4);

  // 3000 + 1250 = 4000 + 249 + fee(1)  — the flat-fee world's typical shape.
  const std::vector<Commitment> ins = {commitValue(key, 3000, rIn1),
                                       commitValue(key, 1250, rIn2)};
  const std::vector<Commitment> outs = {commitValue(key, 4000, rOut1),
                                        commitValue(key, 249, rOut2)};
  const std::vector<uint8_t> ctx = {0x01, 0x02, 0x03};

  const ZeroOpeningProof proof = proveBalance(key, ins, {rIn1, rIn2}, outs,
                                              {rOut1, rOut2}, 1, ctx, seedPat(11));
  EXPECT_TRUE(verifyBalance(key, ins, outs, 1, 2, 2, proof, ctx));
  // Claiming a different fee changes the residual: must fail.
  EXPECT_FALSE(verifyBalance(key, ins, outs, 2, 2, 2, proof, ctx));
}

TEST(PqLattice, BalanceProofRejectsInflation) {
  const CommitKey key = expandCommitKey(seedPat(9));
  const auto rs = seedPat(12);
  const Randomness rIn = sampleRandomness(rs.data(), rs.size(), 1);
  const Randomness rOut = sampleRandomness(rs.data(), rs.size(), 2);

  // Output exceeds input: no honest proof of the (false) balance statement
  // can verify.
  const std::vector<Commitment> ins = {commitValue(key, 100, rIn)};
  const std::vector<Commitment> outs = {commitValue(key, 150, rOut)};
  const ZeroOpeningProof proof =
      proveBalance(key, ins, {rIn}, outs, {rOut}, 1, {}, seedPat(13));
  EXPECT_FALSE(verifyBalance(key, ins, outs, 1, 1, 1, proof, {}));
}

// --- One-out-of-many / denomination membership ------------------------------------

TEST(PqLattice, ValueInSetRoundtripEveryIndex) {
  const CommitKey key = expandCommitKey(seedPat(14));
  const auto rs = seedPat(15);
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const std::vector<uint8_t> ctx = {0x42};

  for (std::size_t idx = 0; idx < denoms.size(); ++idx) {
    const Randomness r = sampleRandomness(rs.data(), rs.size(), idx + 1);
    const Commitment c = commitValue(key, denoms[idx], r);
    const OneOutOfManyProof proof =
        proveValueInSet(key, c, denoms, idx, r, ctx, seedPat(16));
    EXPECT_TRUE(verifyValueInSet(key, c, denoms, proof, ctx))
        << "index " << idx;
  }
}

TEST(PqLattice, ValueNotInSetRejected) {
  const CommitKey key = expandCommitKey(seedPat(14));
  const auto rs = seedPat(15);
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 77);
  // 7 is not a listed denomination: no branch statement opens to zero.
  const Commitment c = commitValue(key, 7, r);
  const OneOutOfManyProof proof =
      proveValueInSet(key, c, denoms, 2, r, {}, seedPat(16));
  EXPECT_FALSE(verifyValueInSet(key, c, denoms, proof, {}));
}

TEST(PqLattice, OneOutOfManyRejectsTamper) {
  const CommitKey key = expandCommitKey(seedPat(14));
  const auto rs = seedPat(15);
  const std::vector<uint64_t> denoms = {1, 2, 5, 10};
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 5);
  const Commitment c = commitValue(key, 5, r);
  const OneOutOfManyProof good =
      proveValueInSet(key, c, denoms, 2, r, {}, seedPat(16));
  ASSERT_TRUE(verifyValueInSet(key, c, denoms, good, {}));

  OneOutOfManyProof badSeed = good;
  badSeed.branchSeeds[0][0] ^= 0x01;
  EXPECT_FALSE(verifyValueInSet(key, c, denoms, badSeed, {}));

  OneOutOfManyProof badZ = good;
  badZ.z[1][0].c[0] = addMod(badZ.z[1][0].c[0], 1);
  EXPECT_FALSE(verifyValueInSet(key, c, denoms, badZ, {}));

  // The same proof must not transplant onto a different commitment.
  const Randomness r2 = sampleRandomness(rs.data(), rs.size(), 6);
  const Commitment c2 = commitValue(key, 5, r2);
  EXPECT_FALSE(verifyValueInSet(key, c2, denoms, good, {}));
}

TEST(PqLattice, SimulatedResponsesNotDerivableFromBranchSeeds) {
  // ZK regression: were a simulated branch's z derivable from its PUBLIC
  // branch seed, a verifier could recompute it per branch and unmask the real
  // one (the real branch's z never matches its seed-derived stream).
  const CommitKey key = expandCommitKey(seedPat(14));
  const auto rs = seedPat(15);
  const std::vector<uint64_t> denoms = {1, 2, 5, 10};
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 5);
  const Commitment c = commitValue(key, 5, r);
  const OneOutOfManyProof proof =
      proveValueInSet(key, c, denoms, 2, r, {}, seedPat(16));

  const uint64_t bound = zBound(kEta);
  for (std::size_t j = 0; j < denoms.size(); ++j) {
    bool matchesSeedStream = true;
    for (std::size_t i = 0; i < kLambda && matchesSeedStream; ++i) {
      const Poly fromSeed = polyBox(proof.branchSeeds[j].data(),
                                    proof.branchSeeds[j].size(),
                                    kDomainFsOneOutOfMany, i, bound);
      matchesSeedStream = fromSeed == proof.z[j][i];
    }
    EXPECT_FALSE(matchesSeedStream) << "branch " << j;
  }
}

// --- Pair one-out-of-many (Phase 3 spend primitive) ------------------------------

namespace {

// Two statement vectors that both open to zero at `zeroIndex` (leg 1 with
// ternary r1, leg 2 with a norm-2 difference r2), other slots random.
struct PairStatements {
  std::vector<Commitment> s1, s2;
  Randomness r1{}, r2{};
};

PairStatements makePairStatements(const CommitKey& key, std::size_t n,
                                  std::size_t zeroIndex, uint8_t seedTag) {
  PairStatements ps;
  const auto rs = seedPat(seedTag);
  ps.r1 = sampleRandomness(rs.data(), rs.size(), 1000);
  // Leg 2 witness models rValue − rPseudo: sum of two ternary vectors, norm ≤ 2.
  ps.r2 = randAdd(sampleRandomness(rs.data(), rs.size(), 2000),
                  sampleRandomness(rs.data(), rs.size(), 2001));
  for (std::size_t j = 0; j < n; ++j) {
    if (j == zeroIndex) {
      ps.s1.push_back(commit(key, polyConst(0), ps.r1));
      ps.s2.push_back(commit(key, polyConst(0), ps.r2));
    } else {
      const Randomness rj1 = sampleRandomness(rs.data(), rs.size(), 3000 + j);
      const Randomness rj2 = sampleRandomness(rs.data(), rs.size(), 4000 + j);
      ps.s1.push_back(commit(key, polyUniform(rs.data(), rs.size(), "t-msg1", j), rj1));
      ps.s2.push_back(commit(key, polyUniform(rs.data(), rs.size(), "t-msg2", j), rj2));
    }
  }
  return ps;
}

}  // namespace

TEST(PqLattice, LogPairRoundtripEveryIndex) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::size_t n = 8, k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  const std::vector<uint8_t> ctx = {0x43};

  for (std::size_t idx = 0; idx < n; ++idx) {
    const PairStatements ps = makePairStatements(key, n, idx, 50);
    const LogPairProof proof =
        proveLogPair(key, vecKey, ps.s1, ps.s2, idx, ps.r1, 1, ps.r2, 2, ctx,
                     seedPat(51));
    EXPECT_TRUE(verifyLogPair(key, vecKey, ps.s1, ps.s2, proof, 1, 2, ctx))
        << "index " << idx;
    // Wrong context and wrong bounds must fail.
    EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, proof, 1, 2, {0x99}));
    EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, proof, 2, 2, ctx));
    EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, proof, 1, 1, ctx));
  }
}

TEST(PqLattice, LogPairTranscriptIndependentlyRecomputed) {
  // Independent recomputation of the pair Fiat-Shamir layout: rebuild the
  // masterHashPair input byte-for-byte from public data (reconstructing the
  // untransmitted A and D the way the verifier does) and check it reproduces
  // the challenge seed. Fails on ANY transcript drift.
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::size_t n = 8, k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  const std::vector<uint8_t> ctx = {0xAB, 0xCD};
  const PairStatements ps = makePairStatements(key, n, 5, 52);
  const LogPairProof proof =
      proveLogPair(key, vecKey, ps.s1, ps.s2, 5, ps.r1, 1, ps.r2, 2, ctx,
                   seedPat(53));
  ASSERT_TRUE(verifyLogPair(key, vecKey, ps.s1, ps.s2, proof, 1, 2, ctx));

  const char* domain = "discrete-pq-ct-fs-gk2-v1";
  const Poly x = polyChallenge(proof.challengeSeed.data(), 32, domain);
  const VecCommitment A = vecCommitSub(commitVec(vecKey, proof.f, proof.zB),
                                       vecCommitScale(x, proof.B));
  std::vector<Poly> h(k);
  for (std::size_t mu = 0; mu < k; ++mu) {
    h[mu] = polyMul(proof.f[mu], polySub(x, proof.f[mu]));
  }
  const VecCommitment D = vecCommitSub(commitVec(vecKey, h, proof.zC),
                                       vecCommitScale(x, proof.C));

  std::vector<uint8_t> buf;
  buf.insert(buf.end(), domain, domain + std::strlen(domain));
  buf.insert(buf.end(), key.seed.begin(), key.seed.end());
  buf.insert(buf.end(), vecKey.seed.begin(), vecKey.seed.end());
  const uint64_t nn = n;
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((nn >> (8 * i)) & 0xFF));
  const uint32_t cl = static_cast<uint32_t>(ctx.size());
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((cl >> (8 * i)) & 0xFF));
  buf.insert(buf.end(), ctx.begin(), ctx.end());
  for (const auto& s : ps.s1) commitmentAppendBytes(buf, s);
  for (const auto& s : ps.s2) commitmentAppendBytes(buf, s);
  vecCommitmentAppendBytes(buf, proof.B);
  vecCommitmentAppendBytes(buf, proof.C);
  for (const auto& e : proof.E1) commitmentAppendBytes(buf, e);
  for (const auto& e : proof.E2) commitmentAppendBytes(buf, e);
  vecCommitmentAppendBytes(buf, A);
  vecCommitmentAppendBytes(buf, D);
  const Hash256 replica = sha3_256(buf.data(), buf.size());
  EXPECT_EQ(std::memcmp(replica.data(), proof.challengeSeed.data(), 32), 0);
}

TEST(PqLattice, LogPairSerializationCanonical) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::size_t n = 8, k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  const PairStatements ps = makePairStatements(key, n, 3, 54);
  const LogPairProof proof =
      proveLogPair(key, vecKey, ps.s1, ps.s2, 3, ps.r1, 1, ps.r2, 2, {},
                   seedPat(55));

  const std::vector<uint8_t> bytes = serializeLogPairProof(proof, k, 1, 2);
  LogPairProof parsed;
  ASSERT_TRUE(parseLogPairProof(bytes, k, 1, 2, parsed));
  EXPECT_TRUE(verifyLogPair(key, vecKey, ps.s1, ps.s2, parsed, 1, 2, {}));

  // Deterministic bytes for a fixed seed; different seed still verifies.
  const LogPairProof again =
      proveLogPair(key, vecKey, ps.s1, ps.s2, 3, ps.r1, 1, ps.r2, 2, {},
                   seedPat(55));
  EXPECT_EQ(serializeLogPairProof(again, k, 1, 2), bytes);
  const LogPairProof other =
      proveLogPair(key, vecKey, ps.s1, ps.s2, 3, ps.r1, 1, ps.r2, 2, {},
                   seedPat(56));
  EXPECT_NE(serializeLogPairProof(other, k, 1, 2), bytes);
  EXPECT_TRUE(verifyLogPair(key, vecKey, ps.s1, ps.s2, other, 1, 2, {}));

  // Truncated / extended / bound-mismatched input fails to parse.
  std::vector<uint8_t> shorter(bytes.begin(), bytes.end() - 8);
  EXPECT_FALSE(parseLogPairProof(shorter, k, 1, 2, parsed));
  std::vector<uint8_t> longer = bytes;
  longer.push_back(0);
  EXPECT_FALSE(parseLogPairProof(longer, k, 1, 2, parsed));
  EXPECT_FALSE(parseLogPairProof(bytes, k, 2, 2, parsed));
  EXPECT_FALSE(parseLogPairProof(bytes, k, 1, 1, parsed));
  // Non-canonical trailing padding bits are rejected (re-serialize-equal).
  std::vector<uint8_t> pad = bytes;
  pad.back() ^= 0x80;
  if (parseLogPairProof(pad, k, 1, 2, parsed)) {
    EXPECT_EQ(serializeLogPairProof(parsed, k, 1, 2), pad);  // unreachable if canonical
  }
}

TEST(PqLatticeAdversarial, LogPairIndexBindingEnforced) {
  // Leg 1 opens to zero at index 2, leg 2 at index 5 — no single index opens
  // both, so no proof exists: a prover committing to EITHER index fails.
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::size_t n = 8, k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  PairStatements a = makePairStatements(key, n, 2, 57);   // leg-1 zero at 2
  PairStatements b = makePairStatements(key, n, 5, 58);   // leg-2 zero at 5
  std::vector<Commitment> s1 = a.s1;                      // zero at 2 (r = a.r1)
  std::vector<Commitment> s2 = b.s2;                      // zero at 5 (r = b.r2)

  const LogPairProof asIf2 =
      proveLogPair(key, vecKey, s1, s2, 2, a.r1, 1, b.r2, 2, {}, seedPat(59));
  EXPECT_FALSE(verifyLogPair(key, vecKey, s1, s2, asIf2, 1, 2, {}));
  const LogPairProof asIf5 =
      proveLogPair(key, vecKey, s1, s2, 5, a.r1, 1, b.r2, 2, {}, seedPat(60));
  EXPECT_FALSE(verifyLogPair(key, vecKey, s1, s2, asIf5, 1, 2, {}));
}

TEST(PqLatticeAdversarial, LogPairCrossLegAndCrossProofSwapsRejected) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::size_t n = 8, k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  const PairStatements ps = makePairStatements(key, n, 4, 61);
  const LogPairProof good =
      proveLogPair(key, vecKey, ps.s1, ps.s2, 4, ps.r1, 1, ps.r2, 2, {},
                   seedPat(62));
  ASSERT_TRUE(verifyLogPair(key, vecKey, ps.s1, ps.s2, good, 1, 2, {}));

  // Swapping the two garbage legs breaks the transcript.
  LogPairProof bad = good;
  std::swap(bad.E1, bad.E2);
  EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, bad, 1, 2, {}));

  // Swapping the two aggregate proofs: distinct domains + bounds reject both.
  bad = good;
  std::swap(bad.aggregate1, bad.aggregate2);
  EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, bad, 1, 2, {}));

  // Swapping the statement VECTORS under a fixed proof also fails.
  EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s2, ps.s1, good, 2, 1, {}));

  // Transplanting an aggregate from another (valid) pair proof fails.
  const PairStatements ps2 = makePairStatements(key, n, 4, 63);
  const LogPairProof donor =
      proveLogPair(key, vecKey, ps2.s1, ps2.s2, 4, ps2.r1, 1, ps2.r2, 2, {},
                   seedPat(64));
  bad = good;
  bad.aggregate2 = donor.aggregate2;
  EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, bad, 1, 2, {}));

  // Reordered statements (a swapped pair of slots) breaks the binding even
  // when the hidden index is untouched.
  std::vector<Commitment> r1 = ps.s1, r2 = ps.s2;
  std::swap(r1[0], r1[1]);
  std::swap(r2[0], r2[1]);
  EXPECT_FALSE(verifyLogPair(key, vecKey, r1, r2, good, 1, 2, {}));

  // Per-component tamper on each new proof element.
  bad = good;
  bad.E2[0].t1.c[0] = addMod(bad.E2[0].t1.c[0], 1);
  EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, bad, 1, 2, {}));
  bad = good;
  bad.aggregate2.z[0].c[0] = addMod(bad.aggregate2.z[0].c[0], 1);
  EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, bad, 1, 2, {}));
}

TEST(PqLatticeAdversarial, LogPairEnvelopeGuard) {
  // k = 7 (n = 128) exceeds maskGamma < q/4 for every witness bound — the
  // verifier must reject the shape gracefully, never overflow into it.
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::size_t n = 128, k = 7;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  const PairStatements ps = makePairStatements(key, n, 9, 65);
  LogPairProof dummy;
  dummy.B.t0.assign(kMu, Poly{});
  dummy.B.t.assign(k, Poly{});
  dummy.C.t0.assign(kMu, Poly{});
  dummy.C.t.assign(k, Poly{});
  dummy.E1.assign(k, Commitment{});
  dummy.E2.assign(k, Commitment{});
  dummy.f.assign(k, Poly{});
  dummy.zB.assign(vecRandLen(k), Poly{});
  dummy.zC.assign(vecRandLen(k), Poly{});
  EXPECT_FALSE(verifyLogPair(key, vecKey, ps.s1, ps.s2, dummy, 1, 2, {}));
  EXPECT_GE(gkAggregateBounds(7, 1).maskGamma, kQ / 4);
  EXPECT_LT(gkAggregateBounds(6, 3).maskGamma, kQ / 4);
  EXPECT_GE(gkAggregateBounds(6, 4).maskGamma, kQ / 4);
}

// --- Phase 3 serial helpers -----------------------------------------------------

TEST(PqLattice, SerialDeterministicAndDistinct) {
  const SerialSecret s0 = seedPat(20);
  const SerialSecret s1 = seedPat(21);

  const Hash256 S0 = serialFromSecret(s0);
  EXPECT_EQ(S0, serialFromSecret(s0));
  EXPECT_NE(S0, serialFromSecret(s1));
  // The spent-marker tag must not equal its secret (domain-tagged hash).
  EXPECT_NE(0, std::memcmp(S0.data(), s0.data(), 32));
}

TEST(PqLattice, SerialCommitOpensAndBinds) {
  const CommitKey key = expandCommitKey(seedPat(22));
  const auto rs = seedPat(23);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const SerialSecret s = seedPat(20);
  const Commitment c = commitSerial(key, s, r);
  EXPECT_TRUE(verifyOpen(key, c, serialSecretToPoly(s), r));

  // A leaf never opens to a different serial (binding = serial uniqueness).
  const SerialSecret s2 = seedPat(21);
  EXPECT_FALSE(verifyOpen(key, c, serialSecretToPoly(s2), r));

  // poly(s) is injective on the 32 packed coefficients.
  Poly ps = serialSecretToPoly(s);
  for (std::size_t i = 0; i < 32; ++i) EXPECT_EQ(ps.c[i], s[i]);
  for (std::size_t i = 32; i < kD; ++i) EXPECT_EQ(ps.c[i], 0u);
}

// --- Commitment tree -----------------------------------------------------------------

TEST(PqLattice, CommitmentTreePathsVerify) {
  CommitmentTree tree;
  EXPECT_EQ(tree.root(), Hash256{});

  std::vector<std::vector<uint8_t>> leaves;
  for (uint8_t i = 0; i < 5; ++i) {
    leaves.push_back({static_cast<uint8_t>(i + 1), 0xCC, i});
    EXPECT_EQ(tree.append(leaves.back()), i);
  }
  const Hash256 root = tree.root();
  EXPECT_NE(root, Hash256{});

  for (std::size_t i = 0; i < leaves.size(); ++i) {
    const auto path = tree.path(i);
    EXPECT_TRUE(CommitmentTree::verifyPath(CommitmentTree::hashLeaf(leaves[i]),
                                           path, root))
        << "leaf " << i;
    // A different leaf on the same path must fail.
    EXPECT_FALSE(CommitmentTree::verifyPath(
        CommitmentTree::hashLeaf({0xDE, 0xAD}), path, root));
  }

  // Appending changes the root (append-only evolution).
  tree.append({0xFF});
  EXPECT_NE(tree.root(), root);
}

// --- Bit-packing ---------------------------------------------------------------

TEST(PqLattice, PackCenteredRoundtrip) {
  const auto seed = seedPat(30);
  for (uint64_t bound : {uint64_t(1), kGamma - 1, uint64_t(1) << 36}) {
    const Poly p = polyBox(seed.data(), seed.size(), "pack-test", bound, bound);
    BitWriter w;
    ASSERT_TRUE(packPolyCentered(w, p, bound));
    const std::vector<uint8_t> bytes = w.take();
    EXPECT_EQ(bytes.size(), (kD * bitsForBound(bound) + 7) / 8);
    BitReader r(bytes);
    Poly q;
    ASSERT_TRUE(unpackPolyCentered(r, q, bound));
    EXPECT_EQ(p, q);
  }
}

TEST(PqLattice, PackFullRoundtrip) {
  const auto seed = seedPat(31);
  const Poly p = polyUniform(seed.data(), seed.size(), "pack-test", 0);
  BitWriter w;
  packPolyFull(w, p);
  const std::vector<uint8_t> bytes = w.take();
  EXPECT_EQ(bytes.size(), kD * bitsForQ() / 8);
  BitReader r(bytes);
  Poly q;
  ASSERT_TRUE(unpackPolyFull(r, q));
  EXPECT_EQ(p, q);
}

// --- Log-size one-out-of-many ---------------------------------------------------

TEST(PqLattice, LogValueInSetRoundtripEveryIndex) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), 3);  // log2(8)
  const auto rs = seedPat(42);
  const std::vector<uint8_t> ctx = {0x42};

  for (std::size_t idx = 0; idx < denoms.size(); ++idx) {
    const Randomness r = sampleRandomness(rs.data(), rs.size(), idx + 1);
    const Commitment c = commitValue(key, denoms[idx], r);
    const LogOneOutOfManyProof proof =
        proveValueInSetLog(key, vecKey, c, denoms, idx, r, ctx, seedPat(43));
    EXPECT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, proof, ctx))
        << "index " << idx;
  }
}

TEST(PqLattice, LogValueNotInSetRejected) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), 3);
  const auto rs = seedPat(42);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 77);
  // 7 is not a listed denomination: no shifted statement opens to zero.
  const Commitment c = commitValue(key, 7, r);
  const LogOneOutOfManyProof proof =
      proveValueInSetLog(key, vecKey, c, denoms, 2, r, {}, seedPat(43));
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, proof, {}));
}

TEST(PqLattice, LogOneOutOfManyRejectsTamper) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), 2);
  const auto rs = seedPat(42);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 5);
  const Commitment c = commitValue(key, 5, r);
  const LogOneOutOfManyProof good =
      proveValueInSetLog(key, vecKey, c, denoms, 2, r, {}, seedPat(43));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, good, {}));

  LogOneOutOfManyProof bad = good;
  bad.f[0].c[0] = addMod(bad.f[0].c[0], 1);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));

  bad = good;
  bad.E[1].t1.c[3] = addMod(bad.E[1].t1.c[3], 1);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));

  bad = good;
  bad.zB[0].c[0] = addMod(bad.zB[0].c[0], 1);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));

  bad = good;
  bad.aggregate.z[0].c[0] = addMod(bad.aggregate.z[0].c[0], 1);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));

  // The proof must not transplant onto a different commitment.
  const Randomness r2 = sampleRandomness(rs.data(), rs.size(), 6);
  const Commitment c2 = commitValue(key, 5, r2);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c2, denoms, good, {}));

  // Wrong context must fail.
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, good, {0x99}));
}

TEST(PqLattice, LogProofSerializationRoundtrip) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const std::size_t k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  const auto rs = seedPat(42);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 4);
  const Commitment c = commitValue(key, denoms[3], r);
  const LogOneOutOfManyProof proof =
      proveValueInSetLog(key, vecKey, c, denoms, 3, r, {}, seedPat(43));

  const std::vector<uint8_t> bytes = serializeLogProof(proof, k, kEta);
  LogOneOutOfManyProof parsed;
  ASSERT_TRUE(parseLogProof(bytes, k, kEta, parsed));
  EXPECT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, parsed, {}));

  // Truncated input must fail to parse.
  std::vector<uint8_t> shorter(bytes.begin(), bytes.end() - 8);
  EXPECT_FALSE(parseLogProof(shorter, k, kEta, parsed));
}

TEST(PqLattice, LogProofSmallerThanOrProof) {
  const CommitKey key = expandCommitKey(seedPat(40));
  const auto rs = seedPat(42);
  const std::vector<uint8_t> ctx = {0x01};

  struct Row {
    std::size_t n;
    std::size_t orBytes;
    std::size_t logBytes;
  };
  std::vector<Row> rows;
  for (std::size_t n : {std::size_t(8), std::size_t(16), std::size_t(64)}) {
    std::vector<uint64_t> denoms(n);
    for (std::size_t i = 0; i < n; ++i) denoms[i] = (i + 1) * 10;
    std::size_t k = 0;
    while ((std::size_t(1) << k) < n) ++k;
    const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
    const Randomness r = sampleRandomness(rs.data(), rs.size(), n);
    const Commitment c = commitValue(key, denoms[1], r);

    const OneOutOfManyProof orProof =
        proveValueInSet(key, c, denoms, 1, r, ctx, seedPat(43));
    ASSERT_TRUE(verifyValueInSet(key, c, denoms, orProof, ctx));
    const LogOneOutOfManyProof logProof =
        proveValueInSetLog(key, vecKey, c, denoms, 1, r, ctx, seedPat(43));
    ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, logProof, ctx));

    rows.push_back({n, serializeOneOutOfManyProof(orProof, kEta).size(),
                    serializeLogProof(logProof, k, kEta).size()});
  }
  for (const Row& row : rows) {
    std::printf("[ SIZE     ] N=%3zu  OR=%7zu B  log=%7zu B  (%.2fx)\n", row.n,
                row.orBytes, row.logBytes,
                double(row.orBytes) / double(row.logBytes));
  }
  // The log proof must beat the OR proof from N=16 up, and by a growing
  // factor: at N=64 it must be at least 2.5x smaller.
  const Row& n16 = rows[1];
  const Row& n64 = rows[2];
  EXPECT_LT(n16.logBytes, n16.orBytes);
  EXPECT_LT(n64.logBytes * 5 / 2, n64.orBytes);
}

// Denomination membership verify has a fast path (DenomAggregateHint): the
// Σ_j p_j = x^k aggregate collapse plus a compact (c, denoms) Fiat-Shamir
// binding instead of re-hashing all 2^k derived statements. Each transcript is
// self-consistent (a proof is bound to the path that made it); this test builds
// one proof per configuration, checks each accepts under its own path and that
// the fast proof is bound (does not verify generically), rejects tampering, and
// times both to quantify the validation speedup — the consensus hot path.
TEST(PqLattice, DenomAggregateFastPathMatchesAndIsFaster) {
  const std::size_t n = 64, k = 6;
  const CommitKey key = expandCommitKey(seedPat(40));
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(41), k);
  std::vector<uint64_t> denoms(n);
  for (std::size_t i = 0; i < n; ++i) denoms[i] = (i + 1) * 10;
  const auto rs = seedPat(42);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), n);
  const Commitment c = commitValue(key, denoms[23], r);
  const std::vector<uint8_t> ctx = {0x07};
  std::vector<Commitment> statements;
  for (uint64_t d : denoms) statements.push_back(commitSub(c, publicValueCommitment(d)));
  const DenomAggregateHint hint{&c, &denoms};

  // Baseline = old behavior (bind every statement + per-statement aggregate).
  const LogOneOutOfManyProof genProof =
      proveLogOneOutOfMany(key, vecKey, statements, 23, r, kEta, ctx, seedPat(43), nullptr);
  // Optimized = compact (c, denoms) binding + collapsed aggregate.
  const LogOneOutOfManyProof fastProof =
      proveLogOneOutOfMany(key, vecKey, statements, 23, r, kEta, ctx, seedPat(43), &hint);

  EXPECT_TRUE(verifyLogOneOutOfMany(key, vecKey, statements, genProof, kEta, ctx, nullptr));
  EXPECT_TRUE(verifyLogOneOutOfMany(key, vecKey, statements, fastProof, kEta, ctx, &hint));
  // A proof is bound to its transcript: the fast proof must NOT pass generic
  // verification (different Fiat-Shamir challenge), and vice versa.
  EXPECT_FALSE(verifyLogOneOutOfMany(key, vecKey, statements, fastProof, kEta, ctx, nullptr));
  EXPECT_FALSE(verifyLogOneOutOfMany(key, vecKey, statements, genProof, kEta, ctx, &hint));
  // Tamper rejected on the fast path.
  LogOneOutOfManyProof bad = fastProof;
  bad.f[0].c[0] = addMod(bad.f[0].c[0], 1);
  EXPECT_FALSE(verifyLogOneOutOfMany(key, vecKey, statements, bad, kEta, ctx, &hint));

  const int iters = 40;
  auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < iters; ++i)
    (void)verifyLogOneOutOfMany(key, vecKey, statements, genProof, kEta, ctx, nullptr);
  auto t1 = std::chrono::steady_clock::now();
  for (int i = 0; i < iters; ++i)
    (void)verifyLogOneOutOfMany(key, vecKey, statements, fastProof, kEta, ctx, &hint);
  auto t2 = std::chrono::steady_clock::now();
  const double genUs = std::chrono::duration<double, std::micro>(t1 - t0).count() / iters;
  const double fastUs = std::chrono::duration<double, std::micro>(t2 - t1).count() / iters;
  std::printf("[ VERIFY   ] N=64  baseline=%.0f us  optimized=%.0f us  (%.2fx)\n",
              genUs, fastUs, genUs / fastUs);
  EXPECT_LT(fastUs, genUs);  // the optimized path must be strictly faster
}

// --- Adversarial corpus (ported from the BTX/SMILE2 attack suites) -------------
//
// Scenario classes lifted from btxchain/btx src/test/smile2_{adversarial,deep_
// adversarial,extreme_adversarial,realworld_attack,comprehensive_gap,audit}
// _tests.cpp and re-aimed at our primitives: recomputed-FS-seed forgeries,
// forged selectors, cross-proof component swaps, oversized/undersized shapes,
// norm-boundary bypasses, context/key/domain-binding mismatches, serialization
// malleability, and fabricated proofs. Each test attacks the verifier with data
// an adversary could actually construct from public values.

namespace {

// Little-endian append helpers for the transcript replicas below.
void appendLe32T(std::vector<uint8_t>& buf, uint32_t v) {
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}
void appendLe64T(std::vector<uint8_t>& buf, uint64_t v) {
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

// Independent replica of the zero-opening Fiat-Shamir transcript
// (LatticeZk.cpp transcriptHash). Serves two purposes: it pins the normative
// transcript layout (the honest-proof assertion below fails if the
// implementation drifts), and it lets the tests mount the strongest possible
// "recompute the FS seed after tampering" forgery — the f2 scenario.
Hash256 zkTranscriptReplica(const char* domain, const std::vector<uint8_t>& ctx,
                            const CommitKey& key, const Commitment& statement,
                            uint64_t witnessNormBound, uint64_t maskGamma,
                            const Commitment& w) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), domain, domain + std::strlen(domain));
  buf.insert(buf.end(), key.seed.begin(), key.seed.end());
  appendLe32T(buf, static_cast<uint32_t>(ctx.size()));
  buf.insert(buf.end(), ctx.begin(), ctx.end());
  appendLe64T(buf, witnessNormBound);
  appendLe64T(buf, maskGamma);
  commitmentAppendBytes(buf, statement);
  commitmentAppendBytes(buf, w);
  return sha3_256(buf.data(), buf.size());
}

// Independent replica of the log-N one-out-of-many master hash
// (LatticeLogOneOutOfMany.cpp masterHash), denomination-hint path.
constexpr char kGkDomainReplica[] = "discrete-pq-ct-fs-gk-v1";
Hash256 gkMasterReplica(const std::vector<uint8_t>& ctx, const CommitKey& key,
                        const VecCommitKey& vecKey, uint64_t nStatements,
                        const Commitment& c, const std::vector<uint64_t>& denoms,
                        const VecCommitment& b, const VecCommitment& cc,
                        const std::vector<Commitment>& e, const VecCommitment& a,
                        const VecCommitment& d) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), kGkDomainReplica,
             kGkDomainReplica + std::strlen(kGkDomainReplica));
  buf.insert(buf.end(), key.seed.begin(), key.seed.end());
  buf.insert(buf.end(), vecKey.seed.begin(), vecKey.seed.end());
  appendLe64T(buf, nStatements);
  appendLe32T(buf, static_cast<uint32_t>(ctx.size()));
  buf.insert(buf.end(), ctx.begin(), ctx.end());
  commitmentAppendBytes(buf, c);
  for (uint64_t dv : denoms) appendLe64T(buf, dv);
  vecCommitmentAppendBytes(buf, b);
  vecCommitmentAppendBytes(buf, cc);
  for (const auto& ei : e) commitmentAppendBytes(buf, ei);
  vecCommitmentAppendBytes(buf, a);
  vecCommitmentAppendBytes(buf, d);
  return sha3_256(buf.data(), buf.size());
}

// The verifier's reconstruction of the untransmitted GK first-message
// commitments, from public proof data only (what an attacker also has).
void gkReconstructAD(const VecCommitKey& vecKey, const LogOneOutOfManyProof& p,
                     const Poly& x, VecCommitment& A, VecCommitment& D) {
  A = vecCommitSub(commitVec(vecKey, p.f, p.zB), vecCommitScale(x, p.B));
  std::vector<Poly> h(p.f.size());
  for (std::size_t mu = 0; mu < p.f.size(); ++mu) {
    h[mu] = polyMul(p.f[mu], polySub(x, p.f[mu]));
  }
  D = vecCommitSub(commitVec(vecKey, h, p.zC), vecCommitScale(x, p.C));
}

std::array<uint8_t, 32> toSeed(const Hash256& h) {
  std::array<uint8_t, 32> s;
  std::memcpy(s.data(), h.data(), 32);
  return s;
}

}  // namespace

// c6 port: commitment keys are deterministic in their seed and differ across
// seeds — "nothing up my sleeve" depends on exactly this.
TEST(PqLatticeAdversarial, CommitKeyDeterminism) {
  const CommitKey k1 = expandCommitKey(seedPat(50));
  const CommitKey k2 = expandCommitKey(seedPat(50));
  EXPECT_EQ(k1.A0p[0][0], k2.A0p[0][0]);
  EXPECT_EQ(k1.a1p[0], k2.a1p[0]);
  const CommitKey k3 = expandCommitKey(seedPat(51));
  EXPECT_NE(k1.A0p[0][0], k3.A0p[0][0]);

  const VecCommitKey v1 = expandVecCommitKey(seedPat(50), 3);
  const VecCommitKey v2 = expandVecCommitKey(seedPat(50), 3);
  EXPECT_EQ(v1.A0p[0][0], v2.A0p[0][0]);
  EXPECT_EQ(v1.a1p[0], v2.a1p[0]);
}

// t5/l3 port: a proof is bound to the commitment KEY it was made under. A
// verifier with a different (scalar or vector) key must reject.
TEST(PqLatticeAdversarial, WrongKeyRejected) {
  const CommitKey key = expandCommitKey(seedPat(52));
  const CommitKey otherKey = expandCommitKey(seedPat(53));
  const auto rs = seedPat(54);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);

  const Commitment c = commit(key, polyConst(0), r);
  const ZeroOpeningProof zp =
      proveZeroOpening(key, c, r, kEta, kDomainFsOpening, {}, seedPat(55));
  ASSERT_TRUE(verifyZeroOpening(key, c, zp, kEta, kDomainFsOpening, {}));
  EXPECT_FALSE(verifyZeroOpening(otherKey, c, zp, kEta, kDomainFsOpening, {}));

  const std::vector<uint64_t> denoms = {1, 2, 5, 10};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(52), 2);
  const VecCommitKey otherVecKey = expandVecCommitKey(seedPat(53), 2);
  const Commitment cv = commitValue(key, 5, r);
  const LogOneOutOfManyProof lp =
      proveValueInSetLog(key, vecKey, cv, denoms, 2, r, {}, seedPat(55));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, cv, denoms, lp, {}));
  EXPECT_FALSE(verifyValueInSetLog(otherKey, vecKey, cv, denoms, lp, {}));
  EXPECT_FALSE(verifyValueInSetLog(key, otherVecKey, cv, denoms, lp, {}));
}

// d7/t5 port: the same statement proven under one Fiat-Shamir domain must not
// verify under another (opening vs balance domains here).
TEST(PqLatticeAdversarial, CrossDomainProofRejected) {
  const CommitKey key = expandCommitKey(seedPat(56));
  const auto rs = seedPat(57);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commit(key, polyConst(0), r);
  const std::vector<uint8_t> ctx = {0x01};

  const ZeroOpeningProof po =
      proveZeroOpening(key, c, r, kEta, kDomainFsOpening, ctx, seedPat(58));
  ASSERT_TRUE(verifyZeroOpening(key, c, po, kEta, kDomainFsOpening, ctx));
  EXPECT_FALSE(verifyZeroOpening(key, c, po, kEta, kDomainFsBalance, ctx));

  const ZeroOpeningProof pb =
      proveZeroOpening(key, c, r, kEta, kDomainFsBalance, ctx, seedPat(58));
  ASSERT_TRUE(verifyZeroOpening(key, c, pb, kEta, kDomainFsBalance, ctx));
  EXPECT_FALSE(verifyZeroOpening(key, c, pb, kEta, kDomainFsOpening, ctx));
}

// The norm bounds are statement parameters: a proof made for one
// (witnessNormBound, maskGamma) must not be accepted under any other — even a
// looser one (the transcript binds both). Balance wrapper: the claimed
// input/output counts feed the bound, so inflated counts must reject too.
TEST(PqLatticeAdversarial, NormBoundsAreTranscriptBound) {
  const CommitKey key = expandCommitKey(seedPat(59));
  const auto rs = seedPat(60);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commit(key, polyConst(0), r);

  const ZeroOpeningProof proof =
      proveZeroOpening(key, c, r, kEta, kDomainFsOpening, {}, seedPat(61));
  ASSERT_TRUE(verifyZeroOpening(key, c, proof, kEta, kDomainFsOpening, {}));
  EXPECT_FALSE(verifyZeroOpening(key, c, proof, kEta + 1, kDomainFsOpening, {}));
  EXPECT_FALSE(verifyZeroOpening(key, c, proof, kEta, kDomainFsOpening, {},
                                 2 * kGamma));

  const Randomness rIn = sampleRandomness(rs.data(), rs.size(), 2);
  const Randomness rOut = sampleRandomness(rs.data(), rs.size(), 3);
  const std::vector<Commitment> ins = {commitValue(key, 100, rIn)};
  const std::vector<Commitment> outs = {commitValue(key, 99, rOut)};
  const ZeroOpeningProof bp =
      proveBalance(key, ins, {rIn}, outs, {rOut}, 1, {}, seedPat(62));
  ASSERT_TRUE(verifyBalance(key, ins, outs, 1, 1, 1, bp, {}));
  EXPECT_FALSE(verifyBalance(key, ins, outs, 1, 2, 1, bp, {}));
  EXPECT_FALSE(verifyBalance(key, ins, outs, 1, 1, 2, bp, {}));
}

// f1/f2 port — the strongest malleability attack: tamper a response and then
// RECOMPUTE the Fiat-Shamir hash the way the verifier would, iterating the
// fixed-point map a few times. Verification must fail at every iterate: the
// challenge feeds the reconstruction of w, which feeds the hash, so a
// consistent forged transcript is a hash fixed point the attacker cannot find.
// The replica-vs-honest assertion doubles as an independent recomputation of
// the transcript (it fails if the normative layout drifts).
TEST(PqLatticeAdversarial, RecomputedSeedForgeryZeroOpening) {
  const CommitKey key = expandCommitKey(seedPat(63));
  const auto rs = seedPat(64);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commit(key, polyConst(0), r);
  const std::vector<uint8_t> ctx = {0xC7};

  const ZeroOpeningProof proof =
      proveZeroOpening(key, c, r, kEta, kDomainFsOpening, ctx, seedPat(65));
  ASSERT_TRUE(verifyZeroOpening(key, c, proof, kEta, kDomainFsOpening, ctx));

  // Replica sanity: recompute the honest transcript independently.
  {
    const Poly ch = polyChallenge(proof.challengeHash.data(),
                                  proof.challengeHash.size(), kDomainFsOpening);
    const Commitment w = detail::reconstructW(key, c, ch, proof.z);
    const Hash256 replica =
        zkTranscriptReplica(kDomainFsOpening, ctx, key, c, kEta, kGamma, w);
    EXPECT_EQ(std::memcmp(replica.data(), proof.challengeHash.data(), 32), 0)
        << "transcript replica drifted from the implementation";
  }

  // Attack: tamper one response coefficient, then recompute the seed.
  ZeroOpeningProof forged = proof;
  forged.z[0].c[0] = addMod(forged.z[0].c[0], 1);
  EXPECT_FALSE(verifyZeroOpening(key, c, forged, kEta, kDomainFsOpening, ctx));
  for (int iter = 0; iter < 4; ++iter) {
    const Poly ch = polyChallenge(forged.challengeHash.data(),
                                  forged.challengeHash.size(), kDomainFsOpening);
    const Commitment w = detail::reconstructW(key, c, ch, forged.z);
    const Hash256 next =
        zkTranscriptReplica(kDomainFsOpening, ctx, key, c, kEta, kGamma, w);
    std::memcpy(forged.challengeHash.data(), next.data(), 32);
    EXPECT_FALSE(verifyZeroOpening(key, c, forged, kEta, kDomainFsOpening, ctx))
        << "recomputed-seed forgery accepted at iterate " << iter;
  }
}

// f2 port for the log-N membership proof: tamper a garbage commitment, then
// recompute the master hash exactly as the verifier would (A/D reconstructed
// from public data). Every fixed-point iterate must still be rejected.
TEST(PqLatticeAdversarial, RecomputedSeedForgeryLogProof) {
  const CommitKey key = expandCommitKey(seedPat(66));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(67), 3);
  const auto rs = seedPat(68);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commitValue(key, 50, r);
  const std::vector<uint8_t> ctx = {0xC8};

  const LogOneOutOfManyProof proof =
      proveValueInSetLog(key, vecKey, c, denoms, 5, r, ctx, seedPat(69));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, proof, ctx));

  // Replica sanity: recompute the honest master hash independently.
  {
    const Poly x = polyChallenge(proof.challengeSeed.data(),
                                 proof.challengeSeed.size(), kGkDomainReplica);
    VecCommitment A, D;
    gkReconstructAD(vecKey, proof, x, A, D);
    const Hash256 replica = gkMasterReplica(ctx, key, vecKey, denoms.size(), c,
                                            denoms, proof.B, proof.C, proof.E,
                                            A, D);
    EXPECT_EQ(std::memcmp(replica.data(), proof.challengeSeed.data(), 32), 0)
        << "master-hash replica drifted from the implementation";
  }

  LogOneOutOfManyProof forged = proof;
  forged.E[0].t1.c[0] = addMod(forged.E[0].t1.c[0], 1);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, forged, ctx));
  for (int iter = 0; iter < 3; ++iter) {
    const Poly x = polyChallenge(forged.challengeSeed.data(),
                                 forged.challengeSeed.size(), kGkDomainReplica);
    VecCommitment A, D;
    gkReconstructAD(vecKey, forged, x, A, D);
    const Hash256 next = gkMasterReplica(ctx, key, vecKey, denoms.size(), c,
                                         denoms, forged.B, forged.C, forged.E,
                                         A, D);
    forged.challengeSeed = toSeed(next);
    EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, forged, ctx))
        << "recomputed-seed forgery accepted at iterate " << iter;
  }
}

// Forged-selector port: the GK masked bits f_mu are the proof's index
// selector. Substituting f <-> x-f flips which branch every p_j favors;
// permuting or shifting the f must likewise die (the bit commitments B/C and
// the reconstructed A/D no longer match the transcript).
TEST(PqLatticeAdversarial, LogProofSelectorForgeryRejected) {
  const CommitKey key = expandCommitKey(seedPat(70));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(71), 3);
  const auto rs = seedPat(72);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commitValue(key, 50, r);  // index 5 = bits 101

  const LogOneOutOfManyProof good =
      proveValueInSetLog(key, vecKey, c, denoms, 5, r, {}, seedPat(73));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, good, {}));
  const Poly x = polyChallenge(good.challengeSeed.data(),
                               good.challengeSeed.size(), kGkDomainReplica);

  // Bit flip: f' = x - f targets the sibling index at that level.
  LogOneOutOfManyProof bad = good;
  bad.f[0] = polySub(x, good.f[0]);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));

  // Level permutation: claim the bit pattern in a different order.
  bad = good;
  std::swap(bad.f[0], bad.f[2]);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));

  // Out-of-range "bit": f' = f + x encodes delta = 2.
  bad = good;
  bad.f[1] = polyAdd(good.f[1], x);
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));
}

// c3-5/d1/d2 port: components of two independently valid proofs must not be
// mixable. Swap every swappable component class and expect rejection on both
// statements.
TEST(PqLatticeAdversarial, LogProofCrossProofSwapRejected) {
  const CommitKey key = expandCommitKey(seedPat(74));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(75), 3);
  const auto rs = seedPat(76);
  const Randomness r1 = sampleRandomness(rs.data(), rs.size(), 1);
  const Randomness r2 = sampleRandomness(rs.data(), rs.size(), 2);
  const Commitment c1 = commitValue(key, 5, r1);
  const Commitment c2 = commitValue(key, 100, r2);
  const std::vector<uint8_t> ctx = {0x33};

  const LogOneOutOfManyProof p1 =
      proveValueInSetLog(key, vecKey, c1, denoms, 2, r1, ctx, seedPat(77));
  const LogOneOutOfManyProof p2 =
      proveValueInSetLog(key, vecKey, c2, denoms, 6, r2, ctx, seedPat(78));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c1, denoms, p1, ctx));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c2, denoms, p2, ctx));

  LogOneOutOfManyProof mixed = p1;
  mixed.aggregate = p2.aggregate;
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c1, denoms, mixed, ctx));

  mixed = p1;
  mixed.B = p2.B;
  mixed.C = p2.C;
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c1, denoms, mixed, ctx));

  mixed = p1;
  mixed.E = p2.E;
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c1, denoms, mixed, ctx));

  mixed = p1;
  mixed.challengeSeed = p2.challengeSeed;
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c1, denoms, mixed, ctx));

  mixed = p1;
  mixed.f = p2.f;
  mixed.zB = p2.zB;
  mixed.zC = p2.zC;
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c1, denoms, mixed, ctx));
}

// c5/i3/g port — "oversized shape": every vector in the proof and the
// statement set itself is length-checked before any algebra. Also covers the
// parameter envelope: a k = 8 statement set is structurally valid but outside
// the mask envelope at the current q, and must be rejected gracefully
// (no assert, no allocation blowup).
TEST(PqLatticeAdversarial, LogProofShapeAttacksRejected) {
  const CommitKey key = expandCommitKey(seedPat(79));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(80), 3);
  const auto rs = seedPat(81);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commitValue(key, 10, r);

  const LogOneOutOfManyProof good =
      proveValueInSetLog(key, vecKey, c, denoms, 3, r, {}, seedPat(82));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, good, {}));

  LogOneOutOfManyProof bad = good;
  bad.E.push_back(Commitment{});
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));
  bad = good;
  bad.E.pop_back();
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));
  bad = good;
  bad.f.push_back(Poly{});
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));
  bad = good;
  bad.zB.pop_back();
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));
  bad = good;
  bad.zC.push_back(Poly{});
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));
  bad = good;
  bad.B.t.push_back(Poly{});
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));
  bad = good;
  bad.C.t0.pop_back();
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, bad, {}));

  // Statement-set shapes: non-power-of-two, too small, vecKey mismatch. The
  // proof came from proveValueInSetLog, so it is bound to the denomination-
  // hint transcript — verify through the same hint.
  const DenomAggregateHint hint{&c, &denoms};
  std::vector<Commitment> statements;
  for (uint64_t d : denoms) statements.push_back(commitSub(c, publicValueCommitment(d)));
  ASSERT_TRUE(verifyLogOneOutOfMany(key, vecKey, statements, good, kEta, {}, &hint));
  std::vector<Commitment> seven(statements.begin(), statements.end() - 1);
  EXPECT_FALSE(verifyLogOneOutOfMany(key, vecKey, seven, good, kEta, {}, &hint));
  EXPECT_FALSE(verifyLogOneOutOfMany(key, vecKey, {statements[0]}, good, kEta, {}, &hint));
  const VecCommitKey vecKey2 = expandVecCommitKey(seedPat(80), 2);
  EXPECT_FALSE(verifyLogOneOutOfMany(key, vecKey2, statements, good, kEta, {}, &hint));

  // k = 8 (N = 256): outside the aggregate-mask envelope at the current q.
  // A correctly-shaped all-zero proof must be rejected without incident.
  const VecCommitKey vecKey8 = expandVecCommitKey(seedPat(80), 8);
  std::vector<Commitment> big(256);
  LogOneOutOfManyProof zero8;
  zero8.B.t0.resize(kMu);
  zero8.B.t.resize(8);
  zero8.C.t0.resize(kMu);
  zero8.C.t.resize(8);
  zero8.E.resize(8);
  zero8.f.resize(8);
  zero8.zB.resize(vecRandLen(8));
  zero8.zC.resize(vecRandLen(8));
  EXPECT_FALSE(verifyLogOneOutOfMany(key, vecKey8, big, zero8, kEta, {}));
}

// Shape checks for the OR baseline, plus its (now transcript-bound) witness
// norm bound.
TEST(PqLatticeAdversarial, OrProofShapeAndBoundBindingRejected) {
  const CommitKey key = expandCommitKey(seedPat(83));
  const auto rs = seedPat(84);
  const std::vector<uint64_t> denoms = {1, 2, 5, 10};
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commitValue(key, 2, r);

  const OneOutOfManyProof good =
      proveValueInSet(key, c, denoms, 1, r, {}, seedPat(85));
  ASSERT_TRUE(verifyValueInSet(key, c, denoms, good, {}));

  std::vector<Commitment> statements;
  for (uint64_t d : denoms) statements.push_back(commitSub(c, publicValueCommitment(d)));
  ASSERT_TRUE(verifyOneOutOfMany(key, statements, good, kEta, {}));
  // Statement-parameter binding: verifying under a looser bound must fail.
  EXPECT_FALSE(verifyOneOutOfMany(key, statements, good, kEta + 1, {}));

  OneOutOfManyProof bad = good;
  bad.branchSeeds.push_back({});
  EXPECT_FALSE(verifyOneOutOfMany(key, statements, bad, kEta, {}));
  bad = good;
  bad.z.pop_back();
  EXPECT_FALSE(verifyOneOutOfMany(key, statements, bad, kEta, {}));
  EXPECT_FALSE(verifyOneOutOfMany(key, {}, good, kEta, {}));
}

// c4/k1-k3 port: norm-boundary behavior, on both the verifier and the packing
// layer. A coefficient at the box edge is fine; one past it is rejected by
// pack, unpack, and verify alike.
TEST(PqLatticeAdversarial, NormBoundaryEnforced) {
  const CommitKey key = expandCommitKey(seedPat(86));
  const auto rs = seedPat(87);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commit(key, polyConst(0), r);
  const ZeroOpeningProof good =
      proveZeroOpening(key, c, r, kEta, kDomainFsOpening, {}, seedPat(88));
  ASSERT_TRUE(verifyZeroOpening(key, c, good, kEta, kDomainFsOpening, {}));
  const uint64_t bound = zBound(kEta);

  // Out-of-box response coefficients — positive and negative side.
  ZeroOpeningProof bad = good;
  bad.z[0].c[0] = bound + 1;
  EXPECT_FALSE(verifyZeroOpening(key, c, bad, kEta, kDomainFsOpening, {}));
  bad = good;
  bad.z[0].c[0] = kQ - (bound + 1);
  EXPECT_FALSE(verifyZeroOpening(key, c, bad, kEta, kDomainFsOpening, {}));

  // Packing layer: exactly at the bound round-trips; past it is rejected on
  // write; a crafted over-range field is rejected on read.
  Poly edge;
  edge.c[0] = bound;
  edge.c[1] = kQ - bound;
  {
    BitWriter w;
    ASSERT_TRUE(packPolyCentered(w, edge, bound));
    const std::vector<uint8_t> bytes = w.take();
    BitReader rd(bytes);
    Poly back;
    ASSERT_TRUE(unpackPolyCentered(rd, back, bound));
    EXPECT_EQ(edge, back);
  }
  {
    Poly over;
    over.c[0] = bound + 1;
    BitWriter w;
    EXPECT_FALSE(packPolyCentered(w, over, bound));
  }
  {
    // The bit width can represent values past 2*bound; the reader must reject
    // them (non-canonical field encoding).
    const unsigned bits = bitsForBound(bound);
    ASSERT_GT((uint64_t(1) << bits) - 1, 2 * bound);
    BitWriter w;
    w.write(2 * bound + 1, bits);
    for (std::size_t i = 1; i < kD; ++i) w.write(0, bits);
    const std::vector<uint8_t> bytes = w.take();
    BitReader rd(bytes);
    Poly p;
    EXPECT_FALSE(unpackPolyCentered(rd, p, bound));
  }
}

// d15 port: fabricated proofs — all-zero and random-noise — must never verify
// against a non-trivial statement.
TEST(PqLatticeAdversarial, FabricatedProofsRejected) {
  const CommitKey key = expandCommitKey(seedPat(89));
  const auto rs = seedPat(90);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commit(key, polyConst(0), r);

  ZeroOpeningProof zero{};
  EXPECT_FALSE(verifyZeroOpening(key, c, zero, kEta, kDomainFsOpening, {}));

  const uint64_t bound = zBound(kEta);
  for (uint64_t i = 0; i < 64; ++i) {
    ZeroOpeningProof noise;
    const Hash256 h = sha3_256(&i, sizeof(i));
    std::memcpy(noise.challengeHash.data(), h.data(), 32);
    for (std::size_t j = 0; j < kLambda; ++j) {
      noise.z[j] = polyBox(h.data(), h.size(), "fabricated", (i << 8) | j, bound);
    }
    ASSERT_FALSE(verifyZeroOpening(key, c, noise, kEta, kDomainFsOpening, {}))
        << "random-noise proof accepted at iteration " << i;
  }

  const std::vector<uint64_t> denoms = {1, 2, 5, 10};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(91), 2);
  const Commitment cv = commitValue(key, 5, r);
  LogOneOutOfManyProof zeroLog;
  zeroLog.B.t0.resize(kMu);
  zeroLog.B.t.resize(2);
  zeroLog.C.t0.resize(kMu);
  zeroLog.C.t.resize(2);
  zeroLog.E.resize(2);
  zeroLog.f.resize(2);
  zeroLog.zB.resize(vecRandLen(2));
  zeroLog.zC.resize(vecRandLen(2));
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, cv, denoms, zeroLog, {}));
}

// The denomination-hint transcript binds (c, denominations) themselves, not
// just the derived statement set. The translation (c + DG, d_j + D) yields the
// IDENTICAL derived statements — the generic path correctly accepts it (same
// mathematical statement), while the hint path must reject it, and reordering
// the set must reject on both paths. This is the t5 "binds to set order" port
// plus the sharpest hint-binding case an attacker could try.
TEST(PqLatticeAdversarial, DenomHintBindsSetAndOrder) {
  const CommitKey key = expandCommitKey(seedPat(92));
  const std::vector<uint64_t> denoms = {10, 20, 50, 100};
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(93), 2);
  const auto rs = seedPat(94);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commitValue(key, 50, r);  // index 2
  const std::vector<uint8_t> ctx = {0x44};

  const uint64_t shift = 1000;
  std::vector<uint64_t> denomsShifted;
  for (uint64_t d : denoms) denomsShifted.push_back(d + shift);
  const Commitment cShifted = commitAdd(c, publicValueCommitment(shift));

  // The derived statement sets are identical.
  std::vector<Commitment> statements, statementsShifted;
  for (std::size_t j = 0; j < denoms.size(); ++j) {
    statements.push_back(commitSub(c, publicValueCommitment(denoms[j])));
    statementsShifted.push_back(
        commitSub(cShifted, publicValueCommitment(denomsShifted[j])));
    ASSERT_EQ(statements[j], statementsShifted[j]);
  }

  // Generic path: same statement set, so the proof correctly transfers.
  const LogOneOutOfManyProof generic = proveLogOneOutOfMany(
      key, vecKey, statements, 2, r, kEta, ctx, seedPat(95), nullptr);
  EXPECT_TRUE(verifyLogOneOutOfMany(key, vecKey, statementsShifted, generic,
                                    kEta, ctx, nullptr));

  // Hint path: the transcript binds (c, denoms) — the translated presentation
  // is a DIFFERENT claimed value opening and must be rejected.
  const LogOneOutOfManyProof hinted =
      proveValueInSetLog(key, vecKey, c, denoms, 2, r, ctx, seedPat(95));
  ASSERT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, hinted, ctx));
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, cShifted, denomsShifted,
                                   hinted, ctx));

  // Set-order binding (both paths reject a reordered table).
  std::vector<uint64_t> reordered = {20, 10, 50, 100};
  EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, reordered, hinted, ctx));
}

// d5 port: amounts are residue classes mod q. commitValue(v) == commitValue(v
// + q) is a FACT of the algebra, so the mod-q balance identity alone cannot
// stop +q inflation. The design containment is exactly: every hidden value is
// membership-proven against a table of denominations < q, output counts are
// capped, and q > total supply (pinned in ParamsSane) — so honest sums never
// wrap and a wrapped claim cannot pass membership.
TEST(PqLatticeAdversarial, ModQWrapFactPinned) {
  const CommitKey key = expandCommitKey(seedPat(96));
  const auto rs = seedPat(97);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  EXPECT_EQ(commitValue(key, 7, r), commitValue(key, kQ + 7, r));
  EXPECT_EQ(publicValueCommitment(0), publicValueCommitment(kQ));

  // The wrapped output balances against the unwrapped input — mod-q algebra
  // cannot tell 100 from q+100. Membership against a sub-q table is what
  // makes this unreachable on chain.
  const Randomness rIn = sampleRandomness(rs.data(), rs.size(), 2);
  const Randomness rOut = sampleRandomness(rs.data(), rs.size(), 3);
  const std::vector<Commitment> ins = {commitValue(key, 100, rIn)};
  const std::vector<Commitment> outs = {commitValue(key, kQ + 100, rOut)};
  const ZeroOpeningProof proof =
      proveBalance(key, ins, {rIn}, outs, {rOut}, 0, {}, seedPat(98));
  EXPECT_TRUE(verifyBalance(key, ins, outs, 0, 1, 1, proof, {}));
}

// c7/g/a0 port: serialization is canonical — exact length, zero padding bits,
// in-range fields. Bit flips anywhere in the byte stream must fail parse or
// verification; trailing bytes and padding-bit tampering must fail parse.
TEST(PqLatticeAdversarial, LogProofBytesCanonicalAndTamperEvident) {
  const CommitKey key = expandCommitKey(seedPat(99));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const std::size_t k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(100), k);
  const auto rs = seedPat(101);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commitValue(key, 20, r);
  const LogOneOutOfManyProof proof =
      proveValueInSetLog(key, vecKey, c, denoms, 4, r, {}, seedPat(102));
  const std::vector<uint8_t> bytes = serializeLogProof(proof, k, kEta);

  LogOneOutOfManyProof parsed;
  ASSERT_TRUE(parseLogProof(bytes, k, kEta, parsed));

  // Trailing byte: non-canonical length must fail parse.
  std::vector<uint8_t> longer = bytes;
  longer.push_back(0);
  EXPECT_FALSE(parseLogProof(longer, k, kEta, parsed));
  // Nonzero padding bits in the final byte must fail parse.
  std::vector<uint8_t> pad = bytes;
  pad.back() ^= 0x80;
  if (parseLogProof(pad, k, kEta, parsed)) {
    // 0x80 was a used bit — then it is a value flip and must fail verify.
    EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, parsed, {}));
  }
  // Wrong layout parameters reject the same bytes.
  EXPECT_FALSE(parseLogProof(bytes, k, kEta + 1, parsed));
  EXPECT_FALSE(parseLogProof(bytes, k - 1, kEta, parsed));

  // Bit-flip sweep across the whole stream (sampled): every flip must fail
  // parse or fail verification — no malleable bit positions.
  for (std::size_t pos = 0; pos < bytes.size() * 8; pos += 4999) {
    std::vector<uint8_t> flipped = bytes;
    flipped[pos / 8] ^= static_cast<uint8_t>(1u << (pos % 8));
    LogOneOutOfManyProof fp;
    if (!parseLogProof(flipped, k, kEta, fp)) {
      continue;
    }
    EXPECT_FALSE(verifyValueInSetLog(key, vecKey, c, denoms, fp, {}))
        << "malleable bit at position " << pos;
  }
}

// c8/t4 port: deterministic proving (same seed -> identical bytes; different
// seed -> different bytes, both valid), and the serialized size must not
// depend on the secret index (metadata side channel).
TEST(PqLatticeAdversarial, ProofDeterminismAndSizeUniformity) {
  const CommitKey key = expandCommitKey(seedPat(103));
  const std::vector<uint64_t> denoms = {1, 2, 5, 10, 20, 50, 100, 200};
  const std::size_t k = 3;
  const VecCommitKey vecKey = expandVecCommitKey(seedPat(104), k);
  const auto rs = seedPat(105);

  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const Commitment c = commitValue(key, 5, r);
  const auto p1 = proveValueInSetLog(key, vecKey, c, denoms, 2, r, {}, seedPat(106));
  const auto p2 = proveValueInSetLog(key, vecKey, c, denoms, 2, r, {}, seedPat(106));
  EXPECT_EQ(serializeLogProof(p1, k, kEta), serializeLogProof(p2, k, kEta));
  const auto p3 = proveValueInSetLog(key, vecKey, c, denoms, 2, r, {}, seedPat(107));
  EXPECT_NE(serializeLogProof(p1, k, kEta), serializeLogProof(p3, k, kEta));
  EXPECT_TRUE(verifyValueInSetLog(key, vecKey, c, denoms, p3, {}));

  // Size uniformity across secret indices (first vs last).
  const Randomness r0 = sampleRandomness(rs.data(), rs.size(), 2);
  const Commitment c0 = commitValue(key, denoms.front(), r0);
  const auto pFirst =
      proveValueInSetLog(key, vecKey, c0, denoms, 0, r0, {}, seedPat(108));
  const Randomness r7 = sampleRandomness(rs.data(), rs.size(), 3);
  const Commitment c7 = commitValue(key, denoms.back(), r7);
  const auto pLast =
      proveValueInSetLog(key, vecKey, c7, denoms, denoms.size() - 1, r7, {},
                         seedPat(109));
  EXPECT_EQ(serializeLogProof(pFirst, k, kEta).size(),
            serializeLogProof(pLast, k, kEta).size());
}

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
