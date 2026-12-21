// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// Auth-resilience RECOVERY path (DISCRETE-AUTH-SPEC-001 v0.6, section 8):
// TX_PQ_RECOVERY spends legacy outputs with one xi-proof per key group, a
// zero-knowledge proof of knowledge of the keygen seed xi behind the key.
//
// These tests pin the schedule and its gating, the wire form and its parser
// bounds, the semantic rules, acceptance of an honest recovery spend and
// rejection of every binding mutation listed in spec 8.4.

#include "gtest/gtest.h"

#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "CryptoNoteCore/CryptoNoteSerialization.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/PqValidation.h"
#include "Logging/ConsoleLogger.h"
#include "Serialization/SerializationTools.h"
#include "Wallet/PqSender.h"
#include "Wallet/PqTransactionBuilder.h"
#include "Wallet/PqWallet.h"
#include "crypto_pq/PqDerive.h"
#include "crypto_pq/PqSeed.h"
#include "crypto_pq/PqXiProof.h"
#include "CryptoNote.h"
#include "CryptoNoteConfig.h"
#include "PqTxType.h"

#include <cstring>
#include <limits>
#include <string>
#include <vector>

#ifdef ERROR
#undef ERROR  // windows.h; clashes with Logging::ERROR
#endif

using namespace CryptoNote;
namespace P = CryptoNote::parameters;

namespace {

CryptoPQ::SeedMaster seedBytes(uint8_t a, uint8_t b) {
  CryptoPQ::SeedMaster out{};
  for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(i * a + b);
  return out;
}

// A legacy key owner: the key, its ML-DSA secret (for normal-path comparisons)
// and the keygen seed xi (the recovery witness).
struct Owner {
  CryptoPQ::DsaPublicKey pub;
  CryptoPQ::DsaSecretKey sk;
  CryptoPQ::DsaKeypairSeed xi;
};

Owner ownerOf(uint8_t a, uint8_t b) {
  const auto seed = seedBytes(a, b);
  const auto keys = CryptoPQ::deriveSpendKeys(seed);
  return Owner{keys.first, keys.second, CryptoPQ::deriveSpendSeed(seed)};
}

struct Funded {
  PqSpendInput input;
  PqResolvedInput resolved;
};

Funded fundedBy(const CryptoPQ::DsaPublicKey& key, uint64_t amount, uint32_t n) {
  Funded f;
  for (std::size_t j = 0; j < 32; ++j) f.input.prevTxid.data[j] = static_cast<uint8_t>(j * 7 + 1);
  std::memcpy(f.input.prevTxid.data, &n, sizeof(n));
  f.input.prevOutIndex = n % 2;
  f.input.amount = amount;
  for (std::size_t j = 0; j < f.input.rho.size(); ++j) f.input.rho[j] = static_cast<uint8_t>(j * 13 + 5);
  std::memcpy(f.input.rho.data(), &n, sizeof(n));
  const CryptoPQ::Hash256 sc = CryptoPQ::spendCommit(key, f.input.rho);
  std::memcpy(f.resolved.spendCommit.data, sc.data(), 32);
  f.resolved.amount = amount;
  f.resolved.exists = true;
  f.resolved.isPqOutput = true;
  return f;
}

PqSendOutput payee(uint64_t amount) {
  return PqSendOutput{CryptoPQ::deriveViewKeys(seedBytes(71, 3)).first,
                      CryptoPQ::deriveSpendKeys(seedBytes(71, 3)).first, amount};
}

CryptoPQ::Hash256 chainA() {
  const char label[] = "xi-recovery test chain A";
  return CryptoPQ::sha3_256(label, sizeof(label) - 1);
}
CryptoPQ::Hash256 chainB() {
  const char label[] = "xi-recovery test chain B";
  return CryptoPQ::sha3_256(label, sizeof(label) - 1);
}

PqSigningContext recoveryContext(const CryptoPQ::Hash256& chain = chainA()) {
  PqSigningContext c;
  c.useV2 = true;
  c.groupedAuth = true;
  c.chainId = chain;
  c.txType = TX_PQ_RECOVERY;
  return c;
}

struct Built {
  Transaction tx;
  std::vector<PqResolvedInput> resolved;
};

Built buildRecovery(const std::vector<Funded>& funded, const std::vector<const Owner*>& owners,
                    uint64_t fee = 1, const PqSigningContext& signing = recoveryContext()) {
  std::vector<PqSpendInput> inputs;
  std::vector<PqRecoveryAuth> auth(funded.size());
  Built b;
  uint64_t total = 0;
  for (std::size_t i = 0; i < funded.size(); ++i) {
    inputs.push_back(funded[i].input);
    b.resolved.push_back(funded[i].resolved);
    auth[i].spendPub = owners[i]->pub;
    auth[i].xi = owners[i]->xi;
    total += funded[i].input.amount;
  }
  PqTransactionBuildResult r = buildPqRecoveryTransaction(inputs, {payee(total - fee)}, auth, {}, signing);
  b.tx = r.tx;
  return b;
}

// A recovery-shaped transaction without real proofs (for wire and shape tests
// that need no proof): a grouped v2 transfer, relabelled, with
// placeholder proofs in place of its signatures.
Built fakeRecovery(const std::vector<Funded>& funded, const std::vector<const Owner*>& owners,
                   std::size_t proofBytes = 1000) {
  std::vector<PqSpendInput> inputs;
  std::vector<PqInputAuth> auth(funded.size());
  Built b;
  uint64_t total = 0;
  for (std::size_t i = 0; i < funded.size(); ++i) {
    inputs.push_back(funded[i].input);
    b.resolved.push_back(funded[i].resolved);
    auth[i].spendPub = owners[i]->pub;
    auth[i].spendSk = owners[i]->sk;
    total += funded[i].input.amount;
  }
  PqSigningContext c = recoveryContext();
  c.txType = TX_PQ_V2;
  b.tx = buildPqTransaction(inputs, {payee(total - 1)}, auth, 0, {}, c);
  b.tx.txType = TX_PQ_RECOVERY;
  const std::size_t groups = b.tx.pqSignatures.size();
  b.tx.pqSignatures.clear();
  for (std::size_t k = 0; k < groups; ++k) {
    b.tx.pqXiProofs.push_back(std::vector<uint8_t>(proofBytes, static_cast<uint8_t>(0x5a + k)));
  }
  return b;
}

bool inputsAccepted(const Built& b, const PqSigningContext& signing, std::string* why = nullptr) {
  std::string err;
  if (!checkPqTransactionSemantic(b.tx, &err)) {
    if (why) *why = "semantic: " + err;
    return false;
  }
  std::vector<Crypto::Hash> nullifiers;
  if (!checkPqTransactionInputs(b.tx, b.resolved, 0, &nullifiers, &err, signing)) {
    if (why) *why = err;
    return false;
  }
  return true;
}

Transaction roundTrip(const Transaction& tx) {
  Transaction out;
  EXPECT_TRUE(fromBinaryArray(out, toBinaryArray(tx)));
  return out;
}

}  // namespace

// --- Schedule and gating -------------------------------------------------------

TEST(PqXiRecoverySchedule, UnscheduledOnEveryNetwork) {
  EXPECT_EQ(P::PQ_RECOVERY_ONLY_HEIGHT, std::numeric_limits<uint32_t>::max());
  EXPECT_EQ(P::PQ_RECOVERY_ONLY_HEIGHT_TESTNET, std::numeric_limits<uint32_t>::max());
  EXPECT_EQ(P::PQ_RECOVERY_ACTIVATION_DEPTH, 2 * P::CRYPTONOTE_FINALITY_DEPTH);
  Logging::ConsoleLogger logger(Logging::ERROR);
  const Currency mainnet = CurrencyBuilder(logger).currency();
  const Currency testnet = CurrencyBuilder(logger).testnet(true).currency();
  for (const Currency* c : {&mainnet, &testnet}) {
    EXPECT_EQ(c->pqUpgradeHeights().recoveryOnly, std::numeric_limits<uint32_t>::max());
    EXPECT_FALSE(c->isPqRecoveryActiveAt(std::numeric_limits<uint32_t>::max()));
    EXPECT_FALSE(c->isPqTransferTypeAllowedAt(TX_PQ_RECOVERY, std::numeric_limits<uint32_t>::max() - 1));
  }
}

TEST(PqXiRecoverySchedule, NormalPathEndsAtActivationRecoveryStartsKBlocksLater) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  const uint32_t R = 200;
  const uint32_t K = P::PQ_RECOVERY_ACTIVATION_DEPTH;
  const Currency c = CurrencyBuilder(logger)
                         .testnet(true)
                         .pqDeliveryV2Height(100)
                         .pqTranscriptV2Height(100)
                         .pqRecoveryOnlyHeight(R)
                         .currency();
  EXPECT_TRUE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, R - 1));
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, R));
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ, R - 1));  // pre-v2 delivery is long gone
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_RECOVERY, R));
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_RECOVERY, R + K - 1));
  EXPECT_TRUE(c.isPqTransferTypeAllowedAt(TX_PQ_RECOVERY, R + K));
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, R + K));
}

TEST(PqXiRecoverySchedule, ACanarySpendActivatesFromTheNextHeight) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  const uint32_t R = 200;
  const uint32_t K = P::PQ_RECOVERY_ACTIVATION_DEPTH;
  const uint32_t none = std::numeric_limits<uint32_t>::max();
  const Currency c = CurrencyBuilder(logger)
                         .testnet(true)
                         .pqDeliveryV2Height(100)
                         .pqTranscriptV2Height(100)
                         .pqRecoveryOnlyHeight(R)
                         .pqCanaryHeight(100)
                         .currency();
  EXPECT_EQ(c.pqRecoveryOnlyHeight(none), R);
  EXPECT_EQ(c.pqRecoveryOnlyHeight(150), 151u);
  EXPECT_EQ(c.pqRecoveryOnlyHeight(R), R);      // the schedule comes first
  EXPECT_EQ(c.pqRecoveryOnlyHeight(R + 50), R);
  EXPECT_TRUE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, 150, 150));   // the trigger block itself
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, 151, 150));
  EXPECT_TRUE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, 151, none));
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_RECOVERY, 151 + K - 1, 150));
  EXPECT_TRUE(c.isPqTransferTypeAllowedAt(TX_PQ_RECOVERY, 151 + K, 150));
  EXPECT_TRUE(c.isPqRecoveryActiveAt(151 + K, 150));
  EXPECT_FALSE(c.isPqRecoveryActiveAt(151 + K, none));
}

TEST(PqXiRecoverySchedule, CanaryIsUnarmedByDefaultAndCannotPrecedeGrouping) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  EXPECT_EQ(CurrencyBuilder(logger).currency().pqCanaryArmedHeight(), P::PQ_CANARY_HEIGHT);
  EXPECT_EQ(CurrencyBuilder(logger).testnet(true).currency().pqCanaryArmedHeight(), P::PQ_CANARY_HEIGHT_TESTNET);
  EXPECT_EQ(P::PQ_CANARY_HEIGHT, std::numeric_limits<uint32_t>::max());
  EXPECT_EQ(P::PQ_CANARY_HEIGHT_TESTNET, std::numeric_limits<uint32_t>::max());
  EXPECT_ANY_THROW(CurrencyBuilder(logger).testnet(true).pqDeliveryV2Height(100)
                       .pqTranscriptV2Height(100).pqCanaryHeight(99).currency());
  EXPECT_NO_THROW(CurrencyBuilder(logger).testnet(true).pqDeliveryV2Height(100)
                      .pqTranscriptV2Height(100).pqCanaryHeight(100).currency());
  EXPECT_ANY_THROW(CurrencyBuilder(logger).pqCanaryDrill(true).currency());
}

TEST(PqXiRecoverySchedule, RecoveryCannotPrecedeTranscriptGroupingOrDelivery) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  EXPECT_ANY_THROW(CurrencyBuilder(logger).testnet(true).pqDeliveryV2Height(100)
                       .pqTranscriptV2Height(100).pqRecoveryOnlyHeight(99).currency());
  EXPECT_ANY_THROW(CurrencyBuilder(logger).testnet(true).pqDeliveryV2Height(150)
                       .pqTranscriptV2Height(100).pqRecoveryOnlyHeight(120).currency());
  EXPECT_NO_THROW(CurrencyBuilder(logger).testnet(true).pqDeliveryV2Height(100)
                      .pqTranscriptV2Height(100).pqRecoveryOnlyHeight(100).currency());
}

// --- Wire form -----------------------------------------------------------------

TEST(PqXiRecoveryWire, ProofsRoundTripAndTheTransactionHashCoversThem) {
  const Owner a = ownerOf(3, 1);
  const Built b = fakeRecovery({fundedBy(a.pub, 1000, 1), fundedBy(a.pub, 2000, 2)}, {&a, &a});
  ASSERT_EQ(b.tx.pqXiProofs.size(), 1u);  // one key group
  const Transaction back = roundTrip(b.tx);
  EXPECT_EQ(back.txType, TX_PQ_RECOVERY);
  EXPECT_TRUE(back.pqSignatures.empty());
  EXPECT_EQ(back.pqXiProofs, b.tx.pqXiProofs);
  EXPECT_EQ(getObjectHash(back), getObjectHash(b.tx));

  Transaction changed = b.tx;
  changed.pqXiProofs[0][500] ^= 1;
  EXPECT_NE(getObjectHash(changed), getObjectHash(b.tx));  // a block commits to proof bytes
}

TEST(PqXiRecoveryWire, ParserBoundsTheProofLengthBeforeAllocating) {
  const Owner a = ownerOf(3, 1);
  Built ok = fakeRecovery({fundedBy(a.pub, 1000, 1)}, {&a}, P::MAX_XI_PROOF_SIZE);
  Transaction parsed;
  EXPECT_TRUE(fromBinaryArray(parsed, toBinaryArray(ok.tx)));

  Built big = fakeRecovery({fundedBy(a.pub, 1000, 1)}, {&a}, P::MAX_XI_PROOF_SIZE + 1);
  EXPECT_FALSE(fromBinaryArray(parsed, toBinaryArray(big.tx)));

  Built empty = fakeRecovery({fundedBy(a.pub, 1000, 1)}, {&a}, 0);
  EXPECT_FALSE(fromBinaryArray(parsed, toBinaryArray(empty.tx)));
}

// --- Semantic rules ------------------------------------------------------------

TEST(PqXiRecoverySemantic, ProofsReplaceSignaturesOneGroupOneProof) {
  const Owner a = ownerOf(3, 1);
  const Owner b = ownerOf(4, 9);
  std::string err;
  Built good = fakeRecovery({fundedBy(a.pub, 1000, 1), fundedBy(b.pub, 2000, 2)}, {&a, &b});
  EXPECT_TRUE(checkPqTransactionSemantic(good.tx, &err)) << err;

  Built withSig = good;
  withSig.tx.pqSignatures.resize(1);
  EXPECT_FALSE(checkPqTransactionSemantic(withSig.tx, &err));

  Built missing = good;
  missing.tx.pqXiProofs.pop_back();
  EXPECT_FALSE(checkPqTransactionSemantic(missing.tx, &err));

  Built normal = good;
  normal.tx.txType = TX_PQ_V2;  // xi-proofs on a normal-path transfer
  EXPECT_FALSE(checkPqTransactionSemantic(normal.tx, &err));
}

TEST(PqXiRecoverySemantic, AtMostFourKeyGroupsPerTransaction) {
  std::vector<Owner> owners;
  for (uint8_t i = 0; i < 5; ++i) owners.push_back(ownerOf(5 + i, i));
  std::vector<Funded> funded;
  std::vector<const Owner*> who;
  for (uint32_t i = 0; i < 5; ++i) {
    funded.push_back(fundedBy(owners[i].pub, 1000, i + 1));
    who.push_back(&owners[i]);
  }
  std::string err;
  Built five = fakeRecovery(funded, who);
  EXPECT_FALSE(checkPqTransactionSemantic(five.tx, &err));
  funded.pop_back();
  who.pop_back();
  Built four = fakeRecovery(funded, who);
  EXPECT_TRUE(checkPqTransactionSemantic(four.tx, &err)) << err;
}

TEST(PqXiRecoveryInputs, RefusedWithoutTranscriptV2AndGrouping) {
  const Owner a = ownerOf(3, 1);
  Built b = fakeRecovery({fundedBy(a.pub, 1000, 1)}, {&a});
  PqSigningContext noGroup = recoveryContext();
  noGroup.groupedAuth = false;
  std::string why;
  EXPECT_FALSE(inputsAccepted(b, noGroup, &why));
}

// --- Proofs ---------------------------------------------------------------------

class PqXiRecoveryProof : public ::testing::Test {
 protected:
  Owner a = ownerOf(3, 1);
  Owner b = ownerOf(4, 9);
};

TEST_F(PqXiRecoveryProof, HonestSpendIsAcceptedOneProofPerKeyGroup) {
  // A, A, B, A: two key groups, the later A inputs are key references.
  const Built tx = buildRecovery({fundedBy(a.pub, 1000, 1), fundedBy(a.pub, 2000, 2),
                                  fundedBy(b.pub, 3000, 3), fundedBy(a.pub, 4000, 4)},
                                 {&a, &a, &b, &a});
  EXPECT_EQ(tx.tx.pqXiProofs.size(), 2u);
  EXPECT_TRUE(tx.tx.pqSignatures.empty());
  std::string why;
  EXPECT_TRUE(inputsAccepted(tx, recoveryContext(), &why)) << why;
  // ... and through the wire form.
  Built wire = tx;
  wire.tx = roundTrip(tx.tx);
  EXPECT_TRUE(inputsAccepted(wire, recoveryContext(), &why)) << why;
  EXPECT_LE(tx.tx.pqXiProofs[0].size(), P::MAX_XI_PROOF_SIZE);
}

TEST_F(PqXiRecoveryProof, TheSeedMustMatchTheKey) {
  Owner forger = a;
  forger.xi = b.xi;  // someone else's xi
  EXPECT_ANY_THROW(buildRecovery({fundedBy(a.pub, 1000, 1)}, {&forger}));
}

TEST_F(PqXiRecoveryProof, AnotherNetworkRejects) {
  const Built tx = buildRecovery({fundedBy(a.pub, 1000, 1)}, {&a});
  std::string why;
  EXPECT_FALSE(inputsAccepted(tx, recoveryContext(chainB()), &why));
  EXPECT_EQ(why, "xi-proof verification failed");
}

TEST_F(PqXiRecoveryProof, ChangedOutputsOrFeeRejects) {
  Built tx = buildRecovery({fundedBy(a.pub, 1000, 1)}, {&a});
  tx.tx.outputs[0].amount -= 1;  // fee + 1: a different digest
  std::string why;
  EXPECT_FALSE(inputsAccepted(tx, recoveryContext(), &why));
  EXPECT_EQ(why, "xi-proof verification failed");
}

TEST_F(PqXiRecoveryProof, AProofMovedToAnotherTransactionRejects) {
  const Built one = buildRecovery({fundedBy(a.pub, 1000, 1)}, {&a}, 1);
  Built two = buildRecovery({fundedBy(a.pub, 1000, 1)}, {&a}, 2);
  two.tx.pqXiProofs[0] = one.tx.pqXiProofs[0];
  std::string why;
  EXPECT_FALSE(inputsAccepted(two, recoveryContext(), &why));
}

TEST_F(PqXiRecoveryProof, SwappedKeyGroupsReject) {
  Built tx = buildRecovery({fundedBy(a.pub, 1000, 1), fundedBy(b.pub, 2000, 2)}, {&a, &b});
  std::swap(tx.tx.pqXiProofs[0], tx.tx.pqXiProofs[1]);
  std::string why;
  EXPECT_FALSE(inputsAccepted(tx, recoveryContext(), &why));
}

TEST_F(PqXiRecoveryProof, ASecondFullKeyWithTheSamePrefixRejects) {
  // An output committed to a different full key that shares a's rho_key prefix.
  // The proof for a's prefix is sound for that prefix, but it is bound to the
  // full key, so it cannot authorize the other key.
  CryptoPQ::DsaPublicKey twin = a.pub;
  for (std::size_t i = 32; i < twin.size(); ++i) twin[i] ^= 0xff;
  const Built honest = buildRecovery({fundedBy(a.pub, 1000, 1)}, {&a});

  Funded f = fundedBy(twin, 1000, 1);
  Built forged = honest;
  forged.resolved = {f.resolved};
  PqInput& in = boost::get<PqInput>(forged.tx.inputs[0]);
  in.authPub.assign(twin.begin(), twin.end());
  std::string why;
  EXPECT_FALSE(inputsAccepted(forged, recoveryContext(), &why));
  EXPECT_EQ(why, "xi-proof verification failed");
}

TEST_F(PqXiRecoveryProof, AnOutputThatDoesNotOpenIsRefusedBeforeAnyProof) {
  Built tx = buildRecovery({fundedBy(a.pub, 1000, 1)}, {&a});
  tx.resolved[0].spendCommit.data[0] ^= 1;
  std::string why;
  EXPECT_FALSE(inputsAccepted(tx, recoveryContext(), &why));
  EXPECT_EQ(why, "spend_commit mismatch");
}

TEST_F(PqXiRecoveryProof, CorruptedProofBytesReject) {
  Built tx = buildRecovery({fundedBy(a.pub, 1000, 1)}, {&a});
  for (std::size_t at : {std::size_t(60), tx.tx.pqXiProofs[0].size() / 2, tx.tx.pqXiProofs[0].size() - 1}) {
    Built bad = tx;
    bad.tx.pqXiProofs[0][at] ^= 1;
    std::string why;
    EXPECT_FALSE(inputsAccepted(bad, recoveryContext(), &why)) << "byte " << at;
  }
  Built truncated = tx;
  truncated.tx.pqXiProofs[0].pop_back();
  std::string why;
  EXPECT_FALSE(inputsAccepted(truncated, recoveryContext(), &why));
}

TEST_F(PqXiRecoveryProof, WalletRescueSweepsUpToFourKeyGroups) {
  // A wallet with outputs in its primary bucket and five deposit buckets
  // (AggregatedMultikey: each deposit has its own derived key).
  const CryptoPQ::SeedMaster seed = seedBytes(21, 4);
  PqWalletKeys keys;
  keys.seedMaster = seed;
  const auto view = CryptoPQ::deriveViewKeys(seed);
  keys.viewPub = view.first;
  keys.viewSk = view.second;
  const auto spend = CryptoPQ::deriveSpendKeys(seed);
  keys.spendPub = spend.first;
  keys.spendSk = spend.second;

  std::vector<PqSpendInput> available;
  std::vector<PqResolvedInput> resolvedAll;
  auto add = [&](const CryptoPQ::DsaPublicKey& key, uint32_t depositIndex, uint32_t n) {
    Funded f = fundedBy(key, 10000 + n, n);
    f.input.depositIndex = depositIndex;
    available.push_back(f.input);
    resolvedAll.push_back(f.resolved);
  };
  add(keys.spendPub, PQ_PRIMARY_DEPOSIT, 1);
  add(keys.spendPub, PQ_PRIMARY_DEPOSIT, 2);
  for (uint32_t d = 1; d <= 5; ++d) {
    add(CryptoPQ::deriveDepositSpendKeys(seed, d).first, d, 10 + d);
  }

  PqRescueRequest req;
  req.genesisId = chainA();
  req.signingHeight = 500;
  req.upgradeHeights.transcriptV2 = 100;
  req.upgradeHeights.groupedAuth = 100;
  req.upgradeHeights.recoveryOnly = 200;
  req.scheme = PqDepositScheme::AggregatedMultikey;
  const PqRescueResult r = buildPqRescue(available, keys, req);
  EXPECT_EQ(r.transaction.tx.pqXiProofs.size(), P::MAX_XI_PROOFS_PER_TX);
  EXPECT_EQ(r.selected.size(), 5u);       // 2 primary + deposits 1..3
  EXPECT_EQ(r.remainingInputs, 2u);       // deposits 4 and 5 wait for the next rescue
  EXPECT_GE(r.fee, P::pqRecoveryFeeFloor(P::MINIMUM_FEE, 0, P::MAX_XI_PROOFS_PER_TX));

  Built b;
  b.tx = r.transaction.tx;
  b.resolved.assign(resolvedAll.begin(), resolvedAll.begin() + 5);
  std::string why;
  EXPECT_TRUE(inputsAccepted(b, recoveryContext(), &why)) << why;
}

TEST_F(PqXiRecoveryProof, ProofsAreRandomizedForTheSameContext) {
  // Same key and the same bound context: two proofs must differ beyond the
  // public 48-byte header. Identical proofs would mean the prover's root seed is
  // a function of public data, which lets any verifier read xi (the upstream
  // flaw the backend patch closes).
  CryptoPQ::Hash256 digest{};
  digest[0] = 7;
  const std::vector<uint8_t> ctx = CryptoPQ::xiProofContext(chainA(), a.pub, 0, digest);
  const std::vector<uint8_t> p = CryptoPQ::xiProofProve(a.xi, a.pub, ctx);
  const std::vector<uint8_t> q = CryptoPQ::xiProofProve(a.xi, a.pub, ctx);
  ASSERT_EQ(p.size(), q.size());
  std::size_t same = 0;
  while (same < p.size() && p[same] == q[same]) ++same;
  EXPECT_LE(same, 64u);
  EXPECT_TRUE(CryptoPQ::xiProofVerify(a.pub, ctx, p.data(), p.size()));
  EXPECT_TRUE(CryptoPQ::xiProofVerify(a.pub, ctx, q.data(), q.size()));
}

// --- Phase-1 hardening: fee weight, bad-proof cache, self-test -------------------

TEST(PqXiRecoveryFee, EachProofAddsToTheFloor) {
  const uint64_t m = P::MINIMUM_FEE;
  EXPECT_EQ(P::pqRecoveryFeeFloor(m, 0, 0), P::pqTxFeeFloor(m, 0));
  EXPECT_EQ(P::pqRecoveryFeeFloor(m, 0, 1), P::pqTxFeeFloor(m, 0) + m * P::XI_PROOF_FEE_UNITS);
  EXPECT_EQ(P::pqRecoveryFeeFloor(m, 0, 4), P::pqTxFeeFloor(m, 0) + 4 * m * P::XI_PROOF_FEE_UNITS);
  EXPECT_EQ(P::pqRecoveryFeeFloor(m, 4096, 2) - P::pqTxFeeFloor(m, 4096), 2 * m * P::XI_PROOF_FEE_UNITS);
}

TEST_F(PqXiRecoveryProof, ConsensusFloorChargesPerProof) {
  const uint64_t m = P::MINIMUM_FEE;
  const uint64_t oldFloor = P::pqTxFeeFloor(m, 0);
  const uint64_t newFloor = P::pqRecoveryFeeFloor(m, 0, 2);
  ASSERT_GT(newFloor, oldFloor);
  auto acceptedWithMinFee = [&](uint64_t fee) {
    const Built tx = buildRecovery({fundedBy(a.pub, 100000, 1), fundedBy(b.pub, 100000, 2)}, {&a, &b}, fee);
    std::vector<Crypto::Hash> nullifiers;
    std::string err;
    return checkPqTransactionSemantic(tx.tx, &err) &&
           checkPqTransactionInputs(tx.tx, tx.resolved, m, &nullifiers, &err, recoveryContext());
  };
  EXPECT_FALSE(acceptedWithMinFee(oldFloor));     // the flat floor no longer covers two proofs
  EXPECT_FALSE(acceptedWithMinFee(newFloor - 1));
  EXPECT_TRUE(acceptedWithMinFee(newFloor));
}

TEST_F(PqXiRecoveryProof, SelfTestPasses) {
  EXPECT_TRUE(CryptoPQ::xiProofSelfTest());
  EXPECT_EQ(CryptoPQ::xiProofSize(), 47018u);
}

TEST_F(PqXiRecoveryProof, KnownBadProofsAreRejectedFromTheCacheWithoutRework) {
  CryptoPQ::Hash256 digest{};
  digest[0] = 0x42;
  const std::vector<uint8_t> ctx = CryptoPQ::xiProofContext(chainA(), a.pub, 0, digest);
  std::vector<uint8_t> proof = CryptoPQ::xiProofProve(a.xi, a.pub, ctx);

  uint64_t before = CryptoPQ::xiProofVerificationCount();
  EXPECT_TRUE(CryptoPQ::xiProofVerify(a.pub, ctx, proof.data(), proof.size()));
  EXPECT_TRUE(CryptoPQ::xiProofVerify(a.pub, ctx, proof.data(), proof.size()));
  EXPECT_EQ(CryptoPQ::xiProofVerificationCount() - before, 2u);  // valid proofs are never cached

  proof[proof.size() / 3] ^= 0x10;
  before = CryptoPQ::xiProofVerificationCount();
  EXPECT_FALSE(CryptoPQ::xiProofVerify(a.pub, ctx, proof.data(), proof.size()));
  EXPECT_EQ(CryptoPQ::xiProofVerificationCount() - before, 1u);
  EXPECT_FALSE(CryptoPQ::xiProofVerify(a.pub, ctx, proof.data(), proof.size()));
  EXPECT_FALSE(CryptoPQ::xiProofVerify(a.pub, ctx, proof.data(), proof.size()));
  EXPECT_EQ(CryptoPQ::xiProofVerificationCount() - before, 1u);  // replays hit the cache

  // The same bytes under another context are a different question: full verify.
  digest[0] = 0x43;
  const std::vector<uint8_t> ctx2 = CryptoPQ::xiProofContext(chainA(), a.pub, 0, digest);
  before = CryptoPQ::xiProofVerificationCount();
  EXPECT_FALSE(CryptoPQ::xiProofVerify(a.pub, ctx2, proof.data(), proof.size()));
  EXPECT_EQ(CryptoPQ::xiProofVerificationCount() - before, 1u);

  // Wrong length is refused before any work.
  before = CryptoPQ::xiProofVerificationCount();
  EXPECT_FALSE(CryptoPQ::xiProofVerify(a.pub, ctx, proof.data(), proof.size() - 1));
  EXPECT_EQ(CryptoPQ::xiProofVerificationCount(), before);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
