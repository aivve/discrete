// Copyright (c) 2026, The Discrete developers
//
// Tests for the Phase 3 shielded-coin crypto (src/crypto_pq/PqShield.*):
// build / scan of shielded outputs, the pair one-out-of-many spend proof over
// a pool window, and the adversarial corpus for the serial scheme (the BTX
// SMILE2 f1–f5 forgeable-nullifier class, which this design makes structurally
// inexpressible — these tests pin that the machinery rejects every nearby
// shape anyway).
//
// DRAFT tier — no transaction version carries these objects yet. These tests
// pin correctness and reject-on-tamper behavior; they are not a security
// review.

#include "gtest/gtest.h"

#include "Denominations.h"
#include "crypto_pq/PqShield.h"
#include "crypto_pq/PqSeed.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace CryptoPQ;

namespace {

std::array<uint8_t, 32> seedPat(uint8_t v) {
  std::array<uint8_t, 32> s;
  for (std::size_t i = 0; i < 32; ++i) s[i] = static_cast<uint8_t>(v + i);
  return s;
}

Hash256 hashPat(uint8_t v) {
  Hash256 h{};
  for (std::size_t i = 0; i < 32; ++i) h[i] = static_cast<uint8_t>(v ^ i);
  return h;
}

std::vector<uint64_t> denomTable() {
  return std::vector<uint64_t>(CryptoNote::DENOMINATIONS.begin(),
                               CryptoNote::DENOMINATIONS.end());
}

// A deterministic wallet identity (the shielded tier only uses the KEM pair).
struct TestWallet {
  KemPublicKey viewPub;
  KemSecretKey viewSk;

  explicit TestWallet(uint8_t tag) {
    const SeedMaster seed = seedPat(tag);
    auto view = deriveViewKeys(seed);
    viewPub = view.first;
    viewSk = view.second;
  }
};

// One deterministic shielded output owned by `w` (derand KEM for stability).
PqBuiltShieldedOutput buildCoin(const TestWallet& w, const Hash256& inputsHash,
                                uint32_t outputIndex, uint8_t denomIdx,
                                uint64_t subaddrT = 0, uint8_t kemTag = 0x51) {
  auto enc = kem_encaps_derand(w.viewPub, hashPat(kemTag));
  Rho rho = hashPat(static_cast<uint8_t>(0x90 + outputIndex));
  return buildPqShieldedOutput(enc.first, enc.second, inputsHash, outputIndex,
                               denomIdx, CryptoNote::DENOMINATIONS[denomIdx],
                               rho, subaddrT);
}

PqShieldScanOutput toScan(const PqBuiltShieldedOutput& b, uint32_t outputIndex) {
  PqShieldScanOutput s;
  s.outputIndex = outputIndex;
  s.kemCt = b.kemCt;
  s.encPayload = b.encPayload;
  s.leafCommit = b.leafCommit;
  s.valueCommit = b.valueCommit;
  return s;
}

PqOwnedShieldedCoin ownedFrom(const PqBuiltShieldedOutput& b,
                              uint32_t outputIndex) {
  PqOwnedShieldedCoin c;
  c.outputIndex = outputIndex;
  c.amount = b.value;
  c.denomIdx = b.denomIdx;
  c.rho = b.rho;
  c.outContext = b.outContext;
  c.blindSeed = b.blindSeed;
  c.leafSeed = b.leafSeed;
  c.serial = b.serial;
  return c;
}

// A pool window of `count` coins, ours at `ourIndex` (others owned by other
// deterministic wallets, mixed denominations).
struct TestWindow {
  PqShieldWindow window;
  PqBuiltShieldedOutput ours;

  TestWindow(std::size_t count, std::size_t ourIndex, uint8_t ourDenomIdx = 27,
             uint8_t tagBase = 100) {
    const Hash256 ih = hashPat(0x33);
    for (std::size_t i = 0; i < count; ++i) {
      const uint8_t tag = static_cast<uint8_t>(tagBase + i);
      TestWallet w(i == ourIndex ? 1 : tag);
      const uint8_t denomIdx =
          i == ourIndex ? ourDenomIdx : static_cast<uint8_t>(10 + (i % 20));
      PqBuiltShieldedOutput b =
          buildCoin(w, ih, static_cast<uint32_t>(i), denomIdx, 0, tag);
      if (i == ourIndex) ours = b;
      window.leaves.push_back(b.leafCommit);
      window.values.push_back(b.valueCommit);
    }
  }
};

}  // namespace

// --- Build / scan -----------------------------------------------------------------

TEST(PqShield, BuildAndScanShieldedOutput) {
  TestWallet me(1);
  const Hash256 ih = hashPat(0x11);
  const uint8_t denomIdx = 23;
  const PqBuiltShieldedOutput built = buildCoin(me, ih, 0, denomIdx);

  EXPECT_EQ(built.encPayload.size(), PQ_ENC_PAYLOAD_CT_SIZE);
  EXPECT_EQ(built.leafCommit.size(), PQ_CT_COMMIT_SIZE);
  EXPECT_EQ(built.valueCommit.size(), PQ_CT_COMMIT_SIZE);

  auto rec = scanPqShieldedOutput(me.viewSk, ih, toScan(built, 0), denomTable());
  ASSERT_TRUE(rec.has_value());
  EXPECT_EQ(rec->amount, CryptoNote::DENOMINATIONS[denomIdx]);
  EXPECT_EQ(rec->denomIdx, denomIdx);
  EXPECT_EQ(rec->subaddrIndexT, 0u);
  EXPECT_EQ(std::memcmp(rec->rho.data(), built.rho.data(), 32), 0);
  EXPECT_EQ(std::memcmp(rec->blindSeed.data(), built.blindSeed.data(), 32), 0);
  EXPECT_EQ(std::memcmp(rec->leafSeed.data(), built.leafSeed.data(), 32), 0);
  EXPECT_EQ(rec->serial, built.serial);

  // The recovered secrets re-open BOTH on-chain commitments (spend-time need).
  const auto rV = ctRandomness(rec->blindSeed);
  EXPECT_EQ(serializeCtCommitment(commitValue(ctCommitKey(), rec->amount, rV)),
            built.valueCommit);
  const auto rL = shieldLeafRandomness(rec->leafSeed);
  EXPECT_EQ(serializeCtCommitment(commitSerial(ctCommitKey(), rec->serial, rL)),
            built.leafCommit);

  // Another wallet sees nothing.
  TestWallet other(2);
  EXPECT_FALSE(
      scanPqShieldedOutput(other.viewSk, ih, toScan(built, 0), denomTable())
          .has_value());
}

TEST(PqShield, ScanTWindowFindsSubaddress) {
  TestWallet me(1);
  const Hash256 ih = hashPat(0x12);
  const PqBuiltShieldedOutput built = buildCoin(me, ih, 0, 20, /*T=*/7);

  EXPECT_FALSE(
      scanPqShieldedOutput(me.viewSk, ih, toScan(built, 0), denomTable())
          .has_value());  // T = 0 misses
  auto rec = scanPqShieldedOutputTWindow(me.viewSk, ih, toScan(built, 0),
                                         denomTable(), 16);
  ASSERT_TRUE(rec.has_value());
  EXPECT_EQ(rec->subaddrIndexT, 7u);
}

TEST(PqShield, ScanRejectsTamper) {
  TestWallet me(1);
  const Hash256 ih = hashPat(0x13);
  const PqBuiltShieldedOutput built = buildCoin(me, ih, 0, 23);

  // Tampered leaf commitment: AEAD aad breaks (and re-derivation would too).
  PqShieldScanOutput s = toScan(built, 0);
  s.leafCommit[100] ^= 1;
  EXPECT_FALSE(scanPqShieldedOutput(me.viewSk, ih, s, denomTable()).has_value());

  // Tampered value commitment.
  s = toScan(built, 0);
  s.valueCommit[100] ^= 1;
  EXPECT_FALSE(scanPqShieldedOutput(me.viewSk, ih, s, denomTable()).has_value());

  // Tampered payload.
  s = toScan(built, 0);
  s.encPayload[10] ^= 1;
  EXPECT_FALSE(scanPqShieldedOutput(me.viewSk, ih, s, denomTable()).has_value());

  // Wrong shapes.
  s = toScan(built, 0);
  s.leafCommit.pop_back();
  EXPECT_FALSE(scanPqShieldedOutput(me.viewSk, ih, s, denomTable()).has_value());
}

TEST(PqShield, SerialAndLeafSeedAreDomainSeparated) {
  // Same (ss, outContext) feeds three independent secrets; none may collide.
  TestWallet me(1);
  const Hash256 ih = hashPat(0x14);
  const PqBuiltShieldedOutput built = buildCoin(me, ih, 0, 23);
  EXPECT_NE(std::memcmp(built.serial.data(), built.blindSeed.data(), 32), 0);
  EXPECT_NE(std::memcmp(built.serial.data(), built.leafSeed.data(), 32), 0);
  EXPECT_NE(std::memcmp(built.leafSeed.data(), built.blindSeed.data(), 32), 0);

  // Distinct coins get distinct serials (outContext separation).
  const PqBuiltShieldedOutput built2 = buildCoin(me, ih, 1, 23);
  EXPECT_NE(built.serial, built2.serial);
  EXPECT_NE(Lattice::serialFromSecret(built.serial),
            Lattice::serialFromSecret(built2.serial));
}

// --- Spend ----------------------------------------------------------------------

TEST(PqShield, SpendProofVerifies) {
  TestWindow tw(8, 3);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 3);
  const std::vector<uint8_t> ctx = {0xD1, 0x6E, 0x57};

  auto spend = provePqShieldSpend(tw.window, 3, coin, ctx, seedPat(70));
  ASSERT_TRUE(spend.has_value());
  EXPECT_EQ(spend->serial, coin.serial);
  EXPECT_EQ(spend->cPseudo.size(), PQ_CT_COMMIT_SIZE);
  EXPECT_EQ(spend->proof.size(), pqShieldSpendProofSize(8));

  EXPECT_TRUE(verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                  spend->proof, ctx));

  // The pseudo-commitment opens to the coin's value with the returned
  // randomness — the balance-proof handoff.
  EXPECT_EQ(serializeCtCommitment(
                commitValue(ctCommitKey(), coin.amount, spend->rPseudo)),
            spend->cPseudo);

  // Context binding.
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                   spend->proof, {0x99}));
}

TEST(PqShield, SpendEveryIndexSmallWindow) {
  for (std::size_t idx = 0; idx < 4; ++idx) {
    TestWindow tw(4, idx);
    const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, static_cast<uint32_t>(idx));
    auto spend = provePqShieldSpend(tw.window, idx, coin, {}, seedPat(71));
    ASSERT_TRUE(spend.has_value()) << "index " << idx;
    EXPECT_TRUE(verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                    spend->proof, {}))
        << "index " << idx;
  }
}

TEST(PqShield, SpendPartialWindowPads) {
  // 5 coins pad (multiset) to n = 8; the last real coin is spendable.
  TestWindow tw(5, 4);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 4);
  auto spend = provePqShieldSpend(tw.window, 4, coin, {}, seedPat(72));
  ASSERT_TRUE(spend.has_value());
  EXPECT_EQ(spend->proof.size(), pqShieldSpendProofSize(5));
  EXPECT_TRUE(verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                  spend->proof, {}));
}

TEST(PqShield, SpendFullWindowMeasured) {
  TestWindow tw(PQ_SHIELD_MAX_WINDOW, 17);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 17);

  const auto t0 = std::chrono::steady_clock::now();
  auto spend = provePqShieldSpend(tw.window, 17, coin, {}, seedPat(73));
  const auto t1 = std::chrono::steady_clock::now();
  ASSERT_TRUE(spend.has_value());
  const bool ok = verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                      spend->proof, {});
  const auto t2 = std::chrono::steady_clock::now();
  EXPECT_TRUE(ok);
  EXPECT_EQ(spend->proof.size(), pqShieldSpendProofSize(PQ_SHIELD_MAX_WINDOW));

  std::printf(
      "[ shield ] N=%zu spend: proof %zu B + cPseudo %zu B + serial 32 B; "
      "prove %lld ms, verify %lld ms\n",
      PQ_SHIELD_MAX_WINDOW, spend->proof.size(), spend->cPseudo.size(),
      static_cast<long long>(
          std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count()),
      static_cast<long long>(
          std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t1).count()));
}

TEST(PqShield, SpendGuardsWindowShapes) {
  TestWindow tw(4, 1);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 1);

  // Index out of range.
  EXPECT_FALSE(provePqShieldSpend(tw.window, 4, coin, {}, seedPat(74)).has_value());

  // Mismatched leaves/values lengths.
  PqShieldWindow badw = tw.window;
  badw.values.pop_back();
  EXPECT_FALSE(provePqShieldSpend(badw, 1, coin, {}, seedPat(74)).has_value());

  // Empty window.
  EXPECT_FALSE(provePqShieldSpend(PqShieldWindow{}, 0, coin, {}, seedPat(74))
                   .has_value());

  // Over the launch cap: 65 coins.
  PqShieldWindow big = tw.window;
  while (big.leaves.size() <= PQ_SHIELD_MAX_WINDOW) {
    big.leaves.push_back(tw.window.leaves[0]);
    big.values.push_back(tw.window.values[0]);
  }
  EXPECT_FALSE(provePqShieldSpend(big, 1, coin, {}, seedPat(74)).has_value());
  EXPECT_FALSE(verifyPqShieldSpend(big, coin.serial,
                                   std::vector<uint8_t>(PQ_CT_COMMIT_SIZE, 0),
                                   {}, {}));

  // Malformed window bytes (non-canonical commitment) reject at verify.
  auto spend = provePqShieldSpend(tw.window, 1, coin, {}, seedPat(74));
  ASSERT_TRUE(spend.has_value());
  badw = tw.window;
  std::fill(badw.leaves[2].begin(), badw.leaves[2].end(), 0xFF);  // coeff >= q
  EXPECT_FALSE(verifyPqShieldSpend(badw, spend->serial, spend->cPseudo,
                                   spend->proof, {}));
}

TEST(PqShield, SpendProverRefusesForeignCoin) {
  // The prover's own-opening check: a coin record whose secrets do not open
  // the window entry at the claimed position is refused outright.
  TestWindow tw(4, 1);
  PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 1);
  EXPECT_FALSE(provePqShieldSpend(tw.window, 2, coin, {}, seedPat(75))
                   .has_value());  // wrong position
  coin.serial[0] ^= 1;             // forged serial: leaf no longer opens
  EXPECT_FALSE(provePqShieldSpend(tw.window, 1, coin, {}, seedPat(75))
                   .has_value());
}

// --- Adversarial corpus (serial + value forgery shapes) ----------------------------

TEST(PqShieldAdversarial, F1_ArbitrarySerialRejected) {
  // BTX f1: reveal an arbitrary serial with an otherwise-honest proof. The
  // serial shifts every leaf statement, so the transcript breaks.
  TestWindow tw(8, 2);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 2);
  auto spend = provePqShieldSpend(tw.window, 2, coin, {}, seedPat(76));
  ASSERT_TRUE(spend.has_value());

  Lattice::SerialSecret forged = spend->serial;
  forged[0] ^= 1;
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, forged, spend->cPseudo,
                                   spend->proof, {}));
  Lattice::SerialSecret zero{};
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, zero, spend->cPseudo,
                                   spend->proof, {}));
}

TEST(PqShieldAdversarial, F2_OtherCoinsSerialRejected) {
  // BTX f2: reveal ANOTHER coin's true serial against my membership proof —
  // the double-spend-by-proxy shape (spend my coin, mark yours spent).
  TestWindow tw(8, 2);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 2);
  auto spend = provePqShieldSpend(tw.window, 2, coin, {}, seedPat(77));
  ASSERT_TRUE(spend.has_value());

  // The window's coin 5 belongs to TestWallet(105); recover its serial the
  // owner's way and try to pass it off with our proof.
  TestWallet victim(105);
  const Hash256 ih = hashPat(0x33);
  const PqBuiltShieldedOutput victimCoin =
      buildCoin(victim, ih, 5, static_cast<uint8_t>(10 + (5 % 20)), 0,
                static_cast<uint8_t>(105));
  ASSERT_EQ(victimCoin.leafCommit, tw.window.leaves[5]);
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, victimCoin.serial, spend->cPseudo,
                                   spend->proof, {}));
}

TEST(PqShieldAdversarial, F3_ValueInflationViaPseudoRejected) {
  // Forge a pseudo-commitment to a LARGER denomination and try to ride an
  // honest membership proof (inflation). The value leg's statement shifts, so
  // the transcript breaks; without a proof no pseudo-value exists.
  TestWindow tw(8, 2, /*ourDenomIdx=*/21);  // 400
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 2);
  auto spend = provePqShieldSpend(tw.window, 2, coin, {}, seedPat(78));
  ASSERT_TRUE(spend.has_value());

  // cPseudo' = Com(1000; r') for a fresh r' the attacker knows.
  const auto rs = seedPat(79);
  const auto rP = Lattice::sampleRandomness(rs.data(), rs.size(), 1);
  const std::vector<uint8_t> forged =
      serializeCtCommitment(commitValue(ctCommitKey(), 1000, rP));
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spend->serial, forged,
                                   spend->proof, {}));

  // Additive tamper on the honest cPseudo bytes also fails (parse-canonical
  // or transcript mismatch).
  std::vector<uint8_t> tampered = spend->cPseudo;
  tampered[50] ^= 1;
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spend->serial, tampered,
                                   spend->proof, {}));
}

TEST(PqShieldAdversarial, F4_WindowSubstitutionRejected) {
  // Present the honest proof against a permuted or substituted window: the
  // statement sets are Fiat-Shamir-bound in consensus order.
  TestWindow tw(8, 2);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 2);
  auto spend = provePqShieldSpend(tw.window, 2, coin, {}, seedPat(80));
  ASSERT_TRUE(spend.has_value());

  PqShieldWindow perm = tw.window;
  std::swap(perm.leaves[0], perm.leaves[1]);
  std::swap(perm.values[0], perm.values[1]);
  EXPECT_FALSE(verifyPqShieldSpend(perm, spend->serial, spend->cPseudo,
                                   spend->proof, {}));

  // Swap one OTHER coin's value commitment for a different (valid) one:
  // pairing leaf_j <-> value_j is part of the bound statement.
  TestWindow tw2(8, 2, 27, /*tagBase=*/140);
  PqShieldWindow subst = tw.window;
  subst.values[6] = tw2.window.values[6];
  EXPECT_FALSE(verifyPqShieldSpend(subst, spend->serial, spend->cPseudo,
                                   spend->proof, {}));

  // Dropping the pad-equivalence: same coins in a SMALLER window prefix.
  PqShieldWindow prefix;
  prefix.leaves.assign(tw.window.leaves.begin(), tw.window.leaves.begin() + 4);
  prefix.values.assign(tw.window.values.begin(), tw.window.values.begin() + 4);
  EXPECT_FALSE(verifyPqShieldSpend(prefix, spend->serial, spend->cPseudo,
                                   spend->proof, {}));
}

TEST(PqShieldAdversarial, F5_ProofBytesCanonicalAndTamperEvident) {
  TestWindow tw(8, 2);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 2);
  auto spend = provePqShieldSpend(tw.window, 2, coin, {}, seedPat(81));
  ASSERT_TRUE(spend.has_value());

  // Truncated / extended proofs fail.
  std::vector<uint8_t> shorter(spend->proof.begin(), spend->proof.end() - 1);
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                   shorter, {}));
  std::vector<uint8_t> longer = spend->proof;
  longer.push_back(0);
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                   longer, {}));

  // Any single-bit flip across the proof is rejected (spot-check a spread).
  for (std::size_t pos = 0; pos < spend->proof.size();
       pos += spend->proof.size() / 7) {
    std::vector<uint8_t> flipped = spend->proof;
    flipped[pos] ^= 0x10;
    EXPECT_FALSE(verifyPqShieldSpend(tw.window, spend->serial, spend->cPseudo,
                                     flipped, {}))
        << "flip at " << pos;
  }
}

TEST(PqShieldAdversarial, DoubleSpendYieldsSameSerial) {
  // The serial is coin-determined: any two spends of one coin reveal the SAME
  // s (and thus the same spent-marker), whatever the prover randomness or the
  // pseudo-commitment — that is the whole double-spend defense. Distinct
  // proofs/pseudos keep the two spends otherwise unlinkable at the byte level.
  TestWindow tw(8, 2);
  const PqOwnedShieldedCoin coin = ownedFrom(tw.ours, 2);
  auto s1 = provePqShieldSpend(tw.window, 2, coin, {}, seedPat(82));
  auto s2 = provePqShieldSpend(tw.window, 2, coin, {}, seedPat(83));
  ASSERT_TRUE(s1.has_value() && s2.has_value());
  EXPECT_EQ(s1->serial, s2->serial);
  EXPECT_EQ(Lattice::serialFromSecret(s1->serial),
            Lattice::serialFromSecret(s2->serial));
  EXPECT_NE(s1->cPseudo, s2->cPseudo);
  EXPECT_NE(s1->proof, s2->proof);
  EXPECT_TRUE(verifyPqShieldSpend(tw.window, s1->serial, s1->cPseudo, s1->proof, {}));
  EXPECT_TRUE(verifyPqShieldSpend(tw.window, s2->serial, s2->cPseudo, s2->proof, {}));
}

TEST(PqShieldAdversarial, SpendProofDoesNotTransplantAcrossCoins) {
  // An honest spend of coin A must not verify as a spend of coin B even with
  // B's true serial and pseudo (cross-coin replay).
  TestWindow tw(8, 2);
  const PqOwnedShieldedCoin coinA = ownedFrom(tw.ours, 2);
  auto spendA = provePqShieldSpend(tw.window, 2, coinA, {}, seedPat(84));
  ASSERT_TRUE(spendA.has_value());

  // Rebuild coin 5's owner record and spend it honestly, then mix the parts.
  TestWallet victim(105);
  const Hash256 ih = hashPat(0x33);
  const PqBuiltShieldedOutput coinBBuilt =
      buildCoin(victim, ih, 5, static_cast<uint8_t>(10 + (5 % 20)), 0,
                static_cast<uint8_t>(105));
  ASSERT_EQ(coinBBuilt.leafCommit, tw.window.leaves[5]);
  const PqOwnedShieldedCoin coinB = ownedFrom(coinBBuilt, 5);
  auto spendB = provePqShieldSpend(tw.window, 5, coinB, {}, seedPat(85));
  ASSERT_TRUE(spendB.has_value());

  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spendB->serial, spendB->cPseudo,
                                   spendA->proof, {}));
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spendA->serial, spendB->cPseudo,
                                   spendB->proof, {}));
  EXPECT_FALSE(verifyPqShieldSpend(tw.window, spendB->serial, spendA->cPseudo,
                                   spendB->proof, {}));
  // The two honest spends themselves stand.
  EXPECT_TRUE(verifyPqShieldSpend(tw.window, spendA->serial, spendA->cPseudo,
                                  spendA->proof, {}));
  EXPECT_TRUE(verifyPqShieldSpend(tw.window, spendB->serial, spendB->cPseudo,
                                  spendB->proof, {}));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
