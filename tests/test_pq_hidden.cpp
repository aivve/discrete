// Copyright (c) 2026, The Discrete developers
//
// Tests for the Phase 2 hidden-amount output crypto (src/crypto_pq/PqCt.*):
// commitment serialization, sender build / receiver scan of hidden outputs,
// the denomination-membership and balance proofs at the transaction shapes the
// consensus layer will use, and the v2 signing digest.
//
// DRAFT tier — TRANSACTION_VERSION_2 is not frozen. These tests pin
// correctness and reject-on-tamper behavior; they are not a security review.

#include "gtest/gtest.h"

#include "Denominations.h"
#include "crypto_pq/PqCt.h"
#include "crypto_pq/PqSeed.h"

#include <array>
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

// A deterministic wallet identity for build/scan tests.
struct TestWallet {
  KemPublicKey viewPub;
  KemSecretKey viewSk;
  DsaPublicKey spendPub;

  explicit TestWallet(uint8_t tag) {
    const SeedMaster seed = seedPat(tag);
    auto view = deriveViewKeys(seed);
    viewPub = view.first;
    viewSk = view.second;
    spendPub = deriveSpendKeys(seed).first;
  }

  PqScanKeys scanKeys() const { return PqScanKeys{viewSk, spendPub}; }
};

// One deterministic hidden output to `w` (derand KEM so tests are stable).
PqBuiltHiddenOutput buildTo(const TestWallet& w, const Hash256& inputsHash,
                            uint32_t outputIndex, uint8_t denomIdx,
                            uint64_t subaddrT = 0, uint8_t kemTag = 0x51) {
  auto enc = kem_encaps_derand(w.viewPub, hashPat(kemTag));
  Rho rho = hashPat(static_cast<uint8_t>(0x90 + outputIndex));
  return buildPqHiddenOutput(enc.first, enc.second, w.spendPub, inputsHash,
                             outputIndex, denomIdx,
                             CryptoNote::DENOMINATIONS[denomIdx], rho, subaddrT);
}

PqCtScanOutput toScan(const PqBuiltHiddenOutput& b, uint32_t outputIndex) {
  PqCtScanOutput s;
  s.outputIndex = outputIndex;
  s.kemCt = b.kemCt;
  s.encPayload = b.encPayload;
  s.spendCommit = b.spendCommit;
  s.valueCommit = b.valueCommit;
  return s;
}

}  // namespace

// --- Commitment serialization --------------------------------------------------

TEST(PqHidden, CommitmentSerializationRoundtrip) {
  const auto r = ctRandomness(hashPat(1));
  const Lattice::Commitment c = commitValue(ctCommitKey(), 12345, r);
  const std::vector<uint8_t> bytes = serializeCtCommitment(c);
  EXPECT_EQ(bytes.size(), PQ_CT_COMMIT_SIZE);

  Lattice::Commitment back;
  ASSERT_TRUE(parseCtCommitment(bytes, back));
  EXPECT_TRUE(c == back);
}

TEST(PqHidden, CommitmentParseRejectsMalformed) {
  Lattice::Commitment c;
  // Wrong size.
  EXPECT_FALSE(parseCtCommitment(std::vector<uint8_t>(PQ_CT_COMMIT_SIZE - 1), c));
  EXPECT_FALSE(parseCtCommitment(std::vector<uint8_t>(PQ_CT_COMMIT_SIZE + 1), c));
  // Non-canonical coefficient: 48 bits of all-ones is >= q.
  std::vector<uint8_t> bad(PQ_CT_COMMIT_SIZE, 0xFF);
  EXPECT_FALSE(parseCtCommitment(bad, c));
  // All-zero parses (the zero commitment is canonical).
  EXPECT_TRUE(parseCtCommitment(std::vector<uint8_t>(PQ_CT_COMMIT_SIZE, 0), c));
}

// --- Build / scan ---------------------------------------------------------------

TEST(PqHidden, BuildAndScanHiddenOutput) {
  TestWallet me(1);
  const Hash256 ih = hashPat(0x11);
  const uint8_t denomIdx = 23;
  const PqBuiltHiddenOutput built = buildTo(me, ih, 0, denomIdx);

  EXPECT_EQ(built.encPayload.size(), PQ_ENC_PAYLOAD_CT_SIZE);
  EXPECT_EQ(built.valueCommit.size(), PQ_CT_COMMIT_SIZE);

  auto rec = scanPqHiddenOutput(me.scanKeys(), ih, toScan(built, 0), denomTable());
  ASSERT_TRUE(rec.has_value());
  EXPECT_EQ(rec->amount, CryptoNote::DENOMINATIONS[denomIdx]);
  EXPECT_EQ(rec->denomIdx, denomIdx);
  EXPECT_EQ(rec->subaddrIndexT, 0u);
  EXPECT_EQ(std::memcmp(rec->rho.data(), built.rho.data(), 32), 0);
  EXPECT_EQ(std::memcmp(rec->blindSeed.data(), built.blindSeed.data(), 32), 0);

  // The recovered blind seed opens the on-chain commitment (spend-time need).
  const auto r = ctRandomness(rec->blindSeed);
  EXPECT_EQ(serializeCtCommitment(commitValue(ctCommitKey(), rec->amount, r)),
            built.valueCommit);
}

TEST(PqHidden, ScanRejectsNonOwnerAndTampering) {
  TestWallet me(1), them(2);
  const Hash256 ih = hashPat(0x11);
  const PqBuiltHiddenOutput built = buildTo(me, ih, 0, 7);
  const auto denoms = denomTable();

  // Not mine.
  EXPECT_FALSE(scanPqHiddenOutput(them.scanKeys(), ih, toScan(built, 0), denoms));

  // Tampered commitment: AEAD binds the commitment root through the AAD.
  PqCtScanOutput t = toScan(built, 0);
  t.valueCommit[100] ^= 1;
  EXPECT_FALSE(scanPqHiddenOutput(me.scanKeys(), ih, t, denoms));

  // Tampered payload.
  t = toScan(built, 0);
  t.encPayload[5] ^= 1;
  EXPECT_FALSE(scanPqHiddenOutput(me.scanKeys(), ih, t, denoms));

  // Tampered spend commit (ownership binding).
  t = toScan(built, 0);
  t.spendCommit[0] ^= 1;
  EXPECT_FALSE(scanPqHiddenOutput(me.scanKeys(), ih, t, denoms));

  // Wrong output index (outContext mismatch).
  EXPECT_FALSE(scanPqHiddenOutput(me.scanKeys(), ih, toScan(built, 1), denoms));
}

TEST(PqHidden, ScanRejectsCommitmentValueMismatch) {
  // Adversarial sender: encrypts denomIdx 3 but commits to a DIFFERENT value.
  // The recipient must refuse the payment (it could never prove membership or
  // spend it against the on-chain commitment).
  TestWallet me(1);
  const Hash256 ih = hashPat(0x22);
  auto enc = kem_encaps_derand(me.viewPub, hashPat(0x51));
  const PqBuiltHiddenOutput built = buildPqHiddenOutput(
      enc.first, enc.second, me.spendPub, ih, 0, /*denomIdx=*/3,
      /*value=*/CryptoNote::DENOMINATIONS[4], hashPat(0x90), 0);
  EXPECT_FALSE(scanPqHiddenOutput(me.scanKeys(), ih, toScan(built, 0),
                                  denomTable()));
}

TEST(PqHidden, ScanTWindowFindsDepositIndex) {
  TestWallet me(1);
  const Hash256 ih = hashPat(0x33);
  const PqBuiltHiddenOutput built = buildTo(me, ih, 2, 10, /*subaddrT=*/3);
  const auto denoms = denomTable();

  // Exact-T scan with the wrong T misses; the window scan finds T = 3.
  EXPECT_FALSE(scanPqHiddenOutput(me.scanKeys(), ih, toScan(built, 2), denoms, 0));
  auto rec = scanPqHiddenOutputTWindow(me.scanKeys(), ih, toScan(built, 2),
                                       denoms, 8);
  ASSERT_TRUE(rec.has_value());
  EXPECT_EQ(rec->subaddrIndexT, 3u);
  EXPECT_EQ(rec->amount, CryptoNote::DENOMINATIONS[10]);
}

// --- Membership proof ------------------------------------------------------------

TEST(PqHidden, MembershipProofRoundtrip) {
  TestWallet me(1);
  const Hash256 ih = hashPat(0x44);
  const uint8_t denomIdx = 42;
  const PqBuiltHiddenOutput built = buildTo(me, ih, 0, denomIdx);
  const auto denoms = denomTable();
  const auto r = ctRandomness(built.blindSeed);
  const std::vector<uint8_t> ctx = ctMembershipContext(hashPat(0x55), 0);

  const std::vector<uint8_t> proof =
      proveCtMembership(built.valueCommit, denoms, denomIdx, r, ctx, seedPat(9));
  ASSERT_FALSE(proof.empty());
  EXPECT_TRUE(verifyCtMembership(built.valueCommit, denoms, proof, ctx));

  // Context binding: a different output index or digest must fail.
  EXPECT_FALSE(verifyCtMembership(built.valueCommit, denoms, proof,
                                  ctMembershipContext(hashPat(0x55), 1)));
  EXPECT_FALSE(verifyCtMembership(built.valueCommit, denoms, proof,
                                  ctMembershipContext(hashPat(0x56), 0)));

  // Tampered proof byte.
  std::vector<uint8_t> bad = proof;
  bad[40] ^= 1;
  EXPECT_FALSE(verifyCtMembership(built.valueCommit, denoms, bad, ctx));

  // Non-canonical encoding (trailing byte) must be rejected.
  bad = proof;
  bad.push_back(0);
  EXPECT_FALSE(verifyCtMembership(built.valueCommit, denoms, bad, ctx));

  // The proof must not verify against a different commitment.
  const PqBuiltHiddenOutput other = buildTo(me, ih, 1, denomIdx, 0, 0x52);
  EXPECT_FALSE(verifyCtMembership(other.valueCommit, denoms, proof, ctx));
}

TEST(PqHidden, MembershipProofRejectsNonDenomination) {
  // A commitment to a value OUTSIDE the table: proving is dishonest, so build
  // the proof for the nearest index and check the verifier rejects.
  const auto denoms = denomTable();
  const auto r = ctRandomness(hashPat(7));
  const uint64_t nonDenom = 123;  // not in the table (1..9 x 10^k and cap only)
  ASSERT_FALSE(CryptoNote::isCanonicalDenomination(nonDenom));
  const auto commit =
      serializeCtCommitment(commitValue(ctCommitKey(), nonDenom, r));
  const std::vector<uint8_t> ctx = ctMembershipContext(hashPat(0x55), 0);

  const std::vector<uint8_t> proof =
      proveCtMembership(commit, denoms, 20, r, ctx, seedPat(9));
  ASSERT_FALSE(proof.empty());
  EXPECT_FALSE(verifyCtMembership(commit, denoms, proof, ctx));
}

// --- Balance proof ----------------------------------------------------------------

namespace {

struct BalanceFixture {
  CtBalanceStatement st;
  std::vector<Lattice::Randomness> rIns, rOuts;

  // ins: 200 + 300 hidden, 50 plain. outs: 400 + 100 hidden, 40 plain, 10 fee.
  BalanceFixture() {
    addIn(200, 1);
    addIn(300, 2);
    addOut(400, 3);
    addOut(100, 4);
    st.plainInSum = 50;
    st.plainOutSum = 40;
    st.fee = 10;
  }

  void addIn(uint64_t v, uint8_t tag) {
    const auto r = ctRandomness(hashPat(tag));
    st.hiddenInCommits.push_back(
        serializeCtCommitment(commitValue(ctCommitKey(), v, r)));
    rIns.push_back(r);
  }
  void addOut(uint64_t v, uint8_t tag) {
    const auto r = ctRandomness(hashPat(tag));
    st.hiddenOutCommits.push_back(
        serializeCtCommitment(commitValue(ctCommitKey(), v, r)));
    rOuts.push_back(r);
  }
};

}  // namespace

TEST(PqHidden, BalanceProofRoundtrip) {
  BalanceFixture fx;
  const std::vector<uint8_t> ctx = ctBalanceContext(hashPat(0x66));
  const std::vector<uint8_t> proof =
      proveCtBalance(fx.st, fx.rIns, fx.rOuts, ctx, seedPat(11));
  ASSERT_FALSE(proof.empty());
  EXPECT_TRUE(verifyCtBalance(fx.st, proof, ctx));

  // Context binding.
  EXPECT_FALSE(verifyCtBalance(fx.st, proof, ctBalanceContext(hashPat(0x67))));

  // Any statement change invalidates the proof: fee, plain sums, commitments.
  CtBalanceStatement bad = fx.st;
  bad.fee = 11;
  EXPECT_FALSE(verifyCtBalance(bad, proof, ctx));
  bad = fx.st;
  bad.plainInSum = 51;
  EXPECT_FALSE(verifyCtBalance(bad, proof, ctx));
  bad = fx.st;
  bad.hiddenOutCommits[0][7] ^= 1;
  EXPECT_FALSE(verifyCtBalance(bad, proof, ctx));

  // Tampered / non-canonical proof bytes.
  std::vector<uint8_t> badProof = proof;
  badProof[33] ^= 1;
  EXPECT_FALSE(verifyCtBalance(fx.st, badProof, ctx));
  badProof = proof;
  badProof.push_back(0);
  EXPECT_FALSE(verifyCtBalance(fx.st, badProof, ctx));
}

TEST(PqHidden, BalanceProofRejectsInflation) {
  // A prover who lies about any value cannot balance: hidden outs exceed
  // hidden ins + plain in - plain out - fee by 1 atomic unit.
  BalanceFixture fx;
  fx.st.plainOutSum = 39;  // statement now unbalanced by 1
  const std::vector<uint8_t> ctx = ctBalanceContext(hashPat(0x66));
  const std::vector<uint8_t> proof =
      proveCtBalance(fx.st, fx.rIns, fx.rOuts, ctx, seedPat(11));
  // The prover can still EMIT bytes (it does not know it is lying), but the
  // residual no longer opens to zero, so verification must fail.
  ASSERT_FALSE(proof.empty());
  EXPECT_FALSE(verifyCtBalance(fx.st, proof, ctx));
}

TEST(PqHidden, BalanceProofShieldAndUnshieldShapes) {
  const std::vector<uint8_t> ctx = ctBalanceContext(hashPat(0x77));

  // Shield: plain in only, hidden outs (plain-in 500 -> hidden 300+190, fee 10).
  {
    CtBalanceStatement st;
    std::vector<Lattice::Randomness> rIns, rOuts;
    const auto r1 = ctRandomness(hashPat(21)), r2 = ctRandomness(hashPat(22));
    st.hiddenOutCommits.push_back(
        serializeCtCommitment(commitValue(ctCommitKey(), 300, r1)));
    st.hiddenOutCommits.push_back(
        serializeCtCommitment(commitValue(ctCommitKey(), 190, r2)));
    rOuts = {r1, r2};
    st.plainInSum = 500;
    st.fee = 10;
    const auto proof = proveCtBalance(st, rIns, rOuts, ctx, seedPat(12));
    ASSERT_FALSE(proof.empty());
    EXPECT_TRUE(verifyCtBalance(st, proof, ctx));
  }

  // Unshield: hidden in only, plain outs (hidden 500 -> plain 490, fee 10).
  {
    CtBalanceStatement st;
    std::vector<Lattice::Randomness> rIns, rOuts;
    const auto r1 = ctRandomness(hashPat(23));
    st.hiddenInCommits.push_back(
        serializeCtCommitment(commitValue(ctCommitKey(), 500, r1)));
    rIns = {r1};
    st.plainOutSum = 490;
    st.fee = 10;
    const auto proof = proveCtBalance(st, rIns, rOuts, ctx, seedPat(13));
    ASSERT_FALSE(proof.empty());
    EXPECT_TRUE(verifyCtBalance(st, proof, ctx));
  }
}

// --- v2 signing digest ---------------------------------------------------------

TEST(PqHidden, SigningDigestBindsHiddenFields) {
  UnsignedTxV2 tx;
  tx.fee = 10;
  DigestInput in{};
  in.prevTxid = seedPat(1);
  in.prevOutIndex = 0;
  tx.inputs.push_back(in);

  CtDigestOutput out{};
  out.type = 0x11;
  out.amount = 0;
  out.encPayload.assign(PQ_ENC_PAYLOAD_CT_SIZE, 0xAB);
  out.valueCommitRoot = hashPat(0x10);
  tx.outputs.push_back(out);

  const Hash256 base = ctTxSigningDigest(tx);

  // The commitment root is bound for hidden outputs.
  tx.outputs[0].valueCommitRoot = hashPat(0x20);
  EXPECT_NE(std::memcmp(ctTxSigningDigest(tx).data(), base.data(), 32), 0);
  tx.outputs[0].valueCommitRoot = hashPat(0x10);

  // The explicit fee is bound.
  tx.fee = 11;
  EXPECT_NE(std::memcmp(ctTxSigningDigest(tx).data(), base.data(), 32), 0);
  tx.fee = 10;

  // The output type byte is bound (0x10 also drops the root from the hash).
  tx.outputs[0].type = 0x10;
  EXPECT_NE(std::memcmp(ctTxSigningDigest(tx).data(), base.data(), 32), 0);
  tx.outputs[0].type = 0x11;

  EXPECT_EQ(std::memcmp(ctTxSigningDigest(tx).data(), base.data(), 32), 0);
}

// --- Adversarial corpus (ported from the BTX/SMILE2 attack suites) --------------
// Combined-tier statement attacks: the balance statement mixes hidden
// commitments with public plain sums and the explicit fee, and the membership
// proof is bound to the exact denomination table. These tests attack the
// statement-side inputs the way a malicious tx author (or a confused caller)
// could present them.

// d5/s8 port: the balance layer must reject any statement whose public sums
// step outside [0, q) — including uint64 overflow of plainOut + fee — and must
// still work AT the q−1 boundary (the algebra is mod q by design; consensus
// caps sums at the supply far below q).
TEST(PqHidden, BalanceStatementBoundariesEnforced) {
  const std::vector<uint8_t> ctx = ctBalanceContext(hashPat(0x88));
  const auto r = ctRandomness(hashPat(31));
  const auto commit100 =
      serializeCtCommitment(commitValue(ctCommitKey(), 100, r));

  // plainInSum = q: rejected on both sides.
  {
    CtBalanceStatement st;
    st.hiddenOutCommits.push_back(commit100);
    st.plainInSum = Lattice::kQ;
    EXPECT_TRUE(proveCtBalance(st, {}, {r}, ctx, seedPat(20)).empty());
    EXPECT_FALSE(verifyCtBalance(st, std::vector<uint8_t>(64, 0), ctx));
  }
  // plainOutSum + fee overflows uint64: rejected.
  {
    CtBalanceStatement st;
    st.hiddenInCommits.push_back(commit100);
    st.plainOutSum = UINT64_MAX;
    st.fee = 2;
    EXPECT_TRUE(proveCtBalance(st, {r}, {}, ctx, seedPat(20)).empty());
    EXPECT_FALSE(verifyCtBalance(st, std::vector<uint8_t>(64, 0), ctx));
  }
  // plainOutSum + fee = q: rejected.
  {
    CtBalanceStatement st;
    st.hiddenInCommits.push_back(commit100);
    st.plainOutSum = Lattice::kQ - 10;
    st.fee = 10;
    EXPECT_TRUE(proveCtBalance(st, {r}, {}, ctx, seedPat(20)).empty());
    EXPECT_FALSE(verifyCtBalance(st, std::vector<uint8_t>(64, 0), ctx));
  }
  // Honest statement at the boundary (q−1 public in) still proves/verifies:
  // shield of q−1−10 into one hidden output with fee 10.
  {
    CtBalanceStatement st;
    const auto rOut = ctRandomness(hashPat(32));
    st.hiddenOutCommits.push_back(serializeCtCommitment(
        commitValue(ctCommitKey(), Lattice::kQ - 11, rOut)));
    st.plainInSum = Lattice::kQ - 1;
    st.fee = 10;
    const auto proof = proveCtBalance(st, {}, {rOut}, ctx, seedPat(21));
    ASSERT_FALSE(proof.empty());
    EXPECT_TRUE(verifyCtBalance(st, proof, ctx));
  }
}

// c5/d9 port: statement-shape substitutions around a valid proof — swapping
// the hidden direction, duplicating a commitment, or dropping one — must all
// be rejected (the residual and the proof layout are statement-derived).
TEST(PqHidden, BalanceStatementSubstitutionRejected) {
  BalanceFixture fx;
  const std::vector<uint8_t> ctx = ctBalanceContext(hashPat(0x99));
  const std::vector<uint8_t> proof =
      proveCtBalance(fx.st, fx.rIns, fx.rOuts, ctx, seedPat(22));
  ASSERT_FALSE(proof.empty());
  ASSERT_TRUE(verifyCtBalance(fx.st, proof, ctx));

  // Direction swap: hidden ins presented as outs and vice versa.
  CtBalanceStatement bad = fx.st;
  std::swap(bad.hiddenInCommits, bad.hiddenOutCommits);
  std::swap(bad.plainInSum, bad.plainOutSum);
  EXPECT_FALSE(verifyCtBalance(bad, proof, ctx));

  // Duplicated input commitment: count changes the witness bound and the
  // proof layout — exact-size parse must reject.
  bad = fx.st;
  bad.hiddenInCommits.push_back(bad.hiddenInCommits[0]);
  EXPECT_FALSE(verifyCtBalance(bad, proof, ctx));

  // Dropped output commitment.
  bad = fx.st;
  bad.hiddenOutCommits.pop_back();
  EXPECT_FALSE(verifyCtBalance(bad, proof, ctx));

  // Reordering hidden commitments keeps the residual (addition commutes) —
  // pinned as ACCEPTED so the consensus layer knows order is not load-bearing
  // for balance (each commitment is separately bound by its own membership
  // proof and output slot).
  bad = fx.st;
  std::swap(bad.hiddenOutCommits[0], bad.hiddenOutCommits[1]);
  EXPECT_TRUE(verifyCtBalance(bad, proof, ctx));
}

// t5 port: the membership proof is bound to the exact denomination table —
// order, values, and size. Any table substitution must be rejected.
TEST(PqHidden, MembershipDenomTableBinding) {
  TestWallet me(1);
  const Hash256 ih = hashPat(0xAA);
  const uint8_t denomIdx = 30;
  const PqBuiltHiddenOutput built = buildTo(me, ih, 0, denomIdx);
  const auto denoms = denomTable();
  const auto r = ctRandomness(built.blindSeed);
  const std::vector<uint8_t> ctx = ctMembershipContext(hashPat(0xBB), 0);

  const std::vector<uint8_t> proof =
      proveCtMembership(built.valueCommit, denoms, denomIdx, r, ctx, seedPat(23));
  ASSERT_FALSE(proof.empty());
  ASSERT_TRUE(verifyCtMembership(built.valueCommit, denoms, proof, ctx));

  // Reversed table (same values, different order).
  std::vector<uint64_t> reversed(denoms.rbegin(), denoms.rend());
  EXPECT_FALSE(verifyCtMembership(built.valueCommit, reversed, proof, ctx));

  // One entry changed (not the secret one).
  std::vector<uint64_t> tweaked = denoms;
  tweaked[0] += 1;
  EXPECT_FALSE(verifyCtMembership(built.valueCommit, tweaked, proof, ctx));

  // Truncated table (different level count -> different proof layout).
  std::vector<uint64_t> half(denoms.begin(), denoms.begin() + 32);
  EXPECT_FALSE(verifyCtMembership(built.valueCommit, half, proof, ctx));
}

// Envelope guard: a denomination set needing k > 8 levels must be rejected
// up front (prove returns empty, verify returns false) — never reach the
// level-capped key cache or the lattice envelope with an out-of-range k.
TEST(PqHidden, MembershipRejectsOversizedDenomSet) {
  std::vector<uint64_t> big(300);
  for (std::size_t i = 0; i < big.size(); ++i) big[i] = i + 1;
  const auto r = ctRandomness(hashPat(41));
  const auto commit =
      serializeCtCommitment(commitValue(ctCommitKey(), 5, r));
  const std::vector<uint8_t> ctx = ctMembershipContext(hashPat(0xCC), 0);

  EXPECT_TRUE(proveCtMembership(commit, big, 4, r, ctx, seedPat(24)).empty());
  EXPECT_FALSE(verifyCtMembership(commit, big, std::vector<uint8_t>(64, 0), ctx));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
