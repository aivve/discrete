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

// --- Phase 3 serial prototype -------------------------------------------------------

TEST(PqLattice, SerialDeterministicAndDistinct) {
  const auto master = seedPat(20);
  const SerialSecret s0 = deriveSerialSecret(master, 0);
  const SerialSecret s1 = deriveSerialSecret(master, 1);
  EXPECT_EQ(s0, deriveSerialSecret(master, 0));
  EXPECT_NE(s0, s1);
  EXPECT_NE(deriveSerialSecret(seedPat(21), 0), s0);

  const Hash256 S0 = serialFromSecret(s0);
  EXPECT_EQ(S0, serialFromSecret(s0));
  EXPECT_NE(S0, serialFromSecret(s1));
  // The revealed serial must not equal its secret (domain-tagged hash).
  EXPECT_NE(0, std::memcmp(S0.data(), s0.data(), 32));
}

TEST(PqLattice, SerialCommitOpensAndBinds) {
  const CommitKey key = expandCommitKey(seedPat(22));
  const auto rs = seedPat(23);
  const Randomness r = sampleRandomness(rs.data(), rs.size(), 1);
  const SerialSecret s = deriveSerialSecret(seedPat(20), 5);
  const Commitment c = commitSerial(key, s, r);
  EXPECT_TRUE(verifyOpen(key, c, serialSecretToPoly(s), r));

  const SerialSecret s2 = deriveSerialSecret(seedPat(20), 6);
  EXPECT_FALSE(verifyOpen(key, c, serialSecretToPoly(s2), r));

  // coinCommitDraft binds every component.
  const std::vector<uint8_t> spendPub(64, 0x11);
  const std::array<uint8_t, 32> rho = seedPat(24);
  const Hash256 vroot = sha3_256("vroot", 5);
  const Hash256 cc = coinCommitDraft(spendPub, rho, vroot, c);
  EXPECT_EQ(cc, coinCommitDraft(spendPub, rho, vroot, c));
  std::vector<uint8_t> spendPub2 = spendPub;
  spendPub2[0] ^= 1;
  EXPECT_NE(cc, coinCommitDraft(spendPub2, rho, vroot, c));
  EXPECT_NE(cc, coinCommitDraft(spendPub, rho, sha3_256("other", 5), c));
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

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
