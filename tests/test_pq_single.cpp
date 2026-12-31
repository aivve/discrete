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
//
// The rescue fork's migration destination (DISCRETE-AUTH-SPEC-001 v0.6):
// outputs committed to a SINGLE spend policy (template 0x04, suite 0x0101
// SLH-DSA-SHAKE-192s) and the inputs that spend them.
//
// These tests pin the schedule (one activation height), the wire form, the
// consensus rules for policy inputs (transcript v3, SLH-DSA verification,
// nullifier v2, no xi-proof on a policy input, RECOVERY_ONLY never refusing an
// all-policy spend), policy outputs and their scanning, and address v2.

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
#include "Wallet/WalletLedger.h"
#include "Wallet/PqWallet.h"
#include "crypto_pq/PqDerive.h"
#include "crypto_pq/PqPolicy.h"
#include "crypto_pq/PqRescue.h"
#include "crypto_pq/PqScan.h"
#include "crypto_pq/PqSeed.h"
#include "CryptoNote.h"
#include "CryptoNoteConfig.h"
#include "PqAddress.h"
#include "PqTxType.h"

#include <cstring>
#include <limits>
#include <sstream>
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

// SLH-DSA keygen builds a 2^9-leaf tree; derive each test owner once.
const CryptoPQ::SingleKeys& singleOwner(int which) {
  static const CryptoPQ::SingleKeys a = CryptoPQ::deriveSingleKeys(seedBytes(11, 1));
  static const CryptoPQ::SingleKeys b = CryptoPQ::deriveSingleKeys(seedBytes(13, 2));
  return which == 0 ? a : b;
}

struct LegacyOwner {
  CryptoPQ::DsaPublicKey pub;
  CryptoPQ::DsaSecretKey sk;
  CryptoPQ::DsaKeypairSeed xi;
};

LegacyOwner legacyOwner() {
  const auto seed = seedBytes(17, 4);
  const auto keys = CryptoPQ::deriveSpendKeys(seed);
  return LegacyOwner{keys.first, keys.second, CryptoPQ::deriveSpendSeed(seed)};
}

struct Funded {
  PqSpendInput input;
  PqResolvedInput resolved;
};

void fillOutpoint(Funded& f, uint64_t amount, uint32_t n) {
  for (std::size_t j = 0; j < 32; ++j) f.input.prevTxid.data[j] = static_cast<uint8_t>(j * 5 + 3);
  std::memcpy(f.input.prevTxid.data, &n, sizeof(n));
  f.input.prevOutIndex = n % 3;
  f.input.amount = amount;
  for (std::size_t j = 0; j < f.input.rho.size(); ++j) f.input.rho[j] = static_cast<uint8_t>(j * 11 + 9);
  std::memcpy(f.input.rho.data(), &n, sizeof(n));
  f.resolved.amount = amount;
  f.resolved.exists = true;
  f.resolved.isPqOutput = true;
}

Funded fundedPolicy(const CryptoPQ::SingleKeys& owner, uint64_t amount, uint32_t n) {
  Funded f;
  fillOutpoint(f, amount, n);
  f.input.single = true;
  const CryptoPQ::Hash256 sc = CryptoPQ::policySpendCommit(owner.policyHash, f.input.rho);
  std::memcpy(f.resolved.spendCommit.data, sc.data(), 32);
  return f;
}

Funded fundedLegacy(const LegacyOwner& owner, uint64_t amount, uint32_t n) {
  Funded f;
  fillOutpoint(f, amount, n);
  const CryptoPQ::Hash256 sc = CryptoPQ::spendCommit(owner.pub, f.input.rho);
  std::memcpy(f.resolved.spendCommit.data, sc.data(), 32);
  return f;
}

PqAnyInputAuth singleAuth(const CryptoPQ::SingleKeys& owner) {
  PqAnyInputAuth a;
  a.kind = PqAnyInputAuth::Kind::Single;
  a.policy = owner.policy;
  a.slhPub = owner.pk;
  a.slhSk = owner.sk;
  return a;
}

PqAnyInputAuth mlDsaAuth(const LegacyOwner& owner) {
  PqAnyInputAuth a;
  a.kind = PqAnyInputAuth::Kind::MlDsa;
  a.spendPub = owner.pub;
  a.spendSk = owner.sk;
  return a;
}

PqAnyInputAuth xiAuth(const LegacyOwner& owner) {
  PqAnyInputAuth a;
  a.kind = PqAnyInputAuth::Kind::XiProof;
  a.spendPub = owner.pub;
  a.xi = owner.xi;
  return a;
}

// A recipient's address v2 view key and policy (the recipient's own SINGLE keys).
struct PolicyPayee {
  CryptoPQ::KemPublicKey viewPub;
  CryptoPQ::KemSecretKey viewSk;
  CryptoPQ::Hash256 policyHash;
};

const PolicyPayee& policyPayee() {
  static const PolicyPayee p = [] {
    const auto seed = seedBytes(19, 6);
    const auto view = CryptoPQ::deriveViewKeys(seed);
    return PolicyPayee{view.first, view.second, CryptoPQ::singlePolicyHash(seed)};
  }();
  return p;
}

PqSendOutput toPolicy(uint64_t amount) {
  PqSendOutput out{policyPayee().viewPub, CryptoPQ::DsaPublicKey{}, amount};
  out.toPolicy = true;
  out.recipientPolicyHash = policyPayee().policyHash;
  return out;
}

PqSendOutput toLegacy(uint64_t amount) {
  return PqSendOutput{CryptoPQ::deriveViewKeys(seedBytes(23, 8)).first,
                      CryptoPQ::deriveSpendKeys(seedBytes(23, 8)).first, amount};
}

CryptoPQ::Hash256 chain() {
  const char label[] = "single policy test chain";
  return CryptoPQ::sha3_256(label, sizeof(label) - 1);
}

PqSigningContext singleContext(uint8_t txType = TX_PQ_V2) {
  PqSigningContext c;
  c.useV2 = true;
  c.groupedAuth = true;
  c.single = true;
  c.chainId = chain();
  c.txType = txType;
  return c;
}

struct Built {
  Transaction tx;
  std::vector<PqResolvedInput> resolved;
};

Built build(const std::vector<Funded>& funded, const std::vector<PqAnyInputAuth>& auth,
            const std::vector<PqSendOutput>& outputs, const PqSigningContext& signing) {
  std::vector<PqSpendInput> inputs;
  Built b;
  for (const auto& f : funded) {
    inputs.push_back(f.input);
    b.resolved.push_back(f.resolved);
  }
  PqTransactionBuildResult r = buildPqAuthorizedTransaction(inputs, outputs, auth, {}, signing);
  b.tx = r.tx;
  return b;
}

bool accepted(const Built& b, const PqSigningContext& signing, std::string* why = nullptr,
              std::vector<Crypto::Hash>* nullifiersOut = nullptr) {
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
  if (nullifiersOut) *nullifiersOut = nullifiers;
  return true;
}

Transaction roundTrip(const Transaction& tx) {
  Transaction out;
  EXPECT_TRUE(fromBinaryArray(out, toBinaryArray(tx)));
  return out;
}

Crypto::Hash toHash(const CryptoPQ::Hash256& h) {
  Crypto::Hash out;
  std::memcpy(out.data, h.data(), 32);
  return out;
}

}  // namespace

// --- Schedule: one activation height ----------------------------------------

TEST(PqSingleSchedule, EveryRescueForkPartSharesOneHeight) {
  EXPECT_EQ(P::PQ_TRANSCRIPT_V2_HEIGHT, P::PQ_RESCUE_FORK_HEIGHT);
  EXPECT_EQ(P::PQ_GROUPED_AUTH_HEIGHT, P::PQ_RESCUE_FORK_HEIGHT);
  EXPECT_EQ(P::PQ_DELIVERY_V2_HEIGHT, P::PQ_RESCUE_FORK_HEIGHT);
  EXPECT_EQ(P::PQ_CANARY_HEIGHT, P::PQ_RESCUE_FORK_HEIGHT);
  EXPECT_EQ(P::PQ_SINGLE_HEIGHT, P::PQ_RESCUE_FORK_HEIGHT);
  EXPECT_EQ(P::PQ_CANARY_HEIGHT_TESTNET, P::PQ_RESCUE_FORK_HEIGHT_TESTNET);
  EXPECT_EQ(P::PQ_SINGLE_HEIGHT_TESTNET, P::PQ_RESCUE_FORK_HEIGHT_TESTNET);
  // RECOVERY_ONLY is a separate decision, never part of the fork's schedule.
  EXPECT_EQ(P::PQ_RECOVERY_ONLY_HEIGHT, std::numeric_limits<uint32_t>::max());
}

TEST(PqSingleSchedule, BuilderMovesTheWholeForkTogether) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  const Currency c = CurrencyBuilder(logger).testnet(true).pqRescueForkHeight(300).currency();
  EXPECT_EQ(c.pqUpgradeHeights().single, 300u);
  EXPECT_FALSE(c.isPqSingleActiveAt(299));
  EXPECT_TRUE(c.isPqSingleActiveAt(300));
  const CryptoPQ::Hash256 genesis = chain();
  EXPECT_FALSE(pqSigningContextForHeight(299, c.pqUpgradeHeights(), genesis).single);
  EXPECT_TRUE(pqSigningContextForHeight(300, c.pqUpgradeHeights(), genesis).single);
}

TEST(PqSingleSchedule, RecoveryOnlyRefusesLegacySpendsButNotSingleSpends) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  const uint32_t R = 400;
  const uint32_t K = P::PQ_RECOVERY_ACTIVATION_DEPTH;
  const Currency c = CurrencyBuilder(logger)
                         .testnet(true)
                         .pqRescueForkHeight(200)
                         .pqRecoveryOnlyHeight(R)
                         .currency();
  for (uint32_t h : {R, R + K - 1, R + K, R + 10 * K}) {
    EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, h, std::numeric_limits<uint32_t>::max(), true)) << h;
    EXPECT_TRUE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, h, std::numeric_limits<uint32_t>::max(), false)) << h;
  }
  // The strict two-argument form assumes a legacy key.
  EXPECT_FALSE(c.isPqTransferTypeAllowedAt(TX_PQ_V2, R));
}

// --- Wire form ----------------------------------------------------------------

TEST(PqSingleWire, PolicyInputsAndSignaturesRoundTrip) {
  const auto& a = singleOwner(0);
  const Built b = build({fundedPolicy(a, 600, 1), fundedPolicy(a, 400, 2)},
                        {singleAuth(a), singleAuth(a)}, {toLegacy(990)}, singleContext());
  ASSERT_EQ(b.tx.inputs.size(), 2u);
  const auto& in0 = boost::get<PqInput>(b.tx.inputs[0]);
  const auto& in1 = boost::get<PqInput>(b.tx.inputs[1]);
  EXPECT_TRUE(isPqPolicyInput(in0));
  EXPECT_TRUE(isPqPolicyInput(in1));
  EXPECT_EQ(in0.authPub.size(), PQ_SLH_PUB_SIZE);
  EXPECT_EQ(in1.keyRef, 0u);  // second input references the first key
  EXPECT_TRUE(b.tx.pqSignatures.empty());
  ASSERT_EQ(b.tx.pqPolicySignatures.size(), 1u);
  EXPECT_EQ(b.tx.pqPolicySignatures[0].size(), PQ_SLH_SIGNATURE_SIZE);

  const Transaction back = roundTrip(b.tx);
  EXPECT_EQ(getObjectHash(back), getObjectHash(b.tx));
  const auto& r1 = boost::get<PqInput>(back.inputs[1]);
  EXPECT_EQ(r1.policy, in0.policy);  // a key reference copies the policy
  Built rb{back, b.resolved};
  std::string why;
  EXPECT_TRUE(accepted(rb, singleContext(), &why)) << why;
}

// --- Consensus ----------------------------------------------------------------

TEST(PqSingleConsensus, AllPolicySpendIsAcceptedWithNullifierV2) {
  const auto& a = singleOwner(0);
  const Funded f = fundedPolicy(a, 1000, 7);
  const Built b = build({f}, {singleAuth(a)}, {toPolicy(999)}, singleContext());
  std::string why;
  std::vector<Crypto::Hash> nullifiers;
  ASSERT_TRUE(accepted(b, singleContext(), &why, &nullifiers)) << why;
  ASSERT_EQ(nullifiers.size(), 1u);
  CryptoPQ::Hash256 prev{};
  std::memcpy(prev.data(), f.input.prevTxid.data, 32);
  EXPECT_EQ(nullifiers[0], toHash(CryptoPQ::nullifierV2(a.policyHash, f.input.rho, prev,
                                                        f.input.prevOutIndex)));
  EXPECT_EQ(nullifiers[0], pqNullifier(boost::get<PqInput>(b.tx.inputs[0])));
  EXPECT_FALSE(pqTransactionSpendsLegacyKey(b.tx));
  EXPECT_TRUE(pqTransactionHasPolicyInput(b.tx));
}

TEST(PqSingleConsensus, MixedLegacyAndPolicyInputsSignTranscriptV3) {
  const auto& a = singleOwner(0);
  const LegacyOwner l = legacyOwner();
  const Built b = build({fundedLegacy(l, 500, 3), fundedPolicy(a, 500, 4)},
                        {mlDsaAuth(l), singleAuth(a)}, {toLegacy(999)}, singleContext());
  EXPECT_EQ(b.tx.pqSignatures.size(), 1u);
  EXPECT_EQ(b.tx.pqPolicySignatures.size(), 1u);
  std::string why;
  EXPECT_TRUE(accepted(b, singleContext(), &why)) << why;
  EXPECT_TRUE(pqTransactionSpendsLegacyKey(b.tx));

  // A one-byte change anywhere the transcript covers breaks both signatures.
  Built tampered = b;
  tampered.tx.outputs[0].amount -= 1;
  EXPECT_FALSE(accepted(tampered, singleContext()));
}

TEST(PqSingleConsensus, TamperedSlhSignatureIsRefused) {
  const auto& a = singleOwner(0);
  Built b = build({fundedPolicy(a, 1000, 5)}, {singleAuth(a)}, {toLegacy(999)}, singleContext());
  b.tx.pqPolicySignatures[0][100] ^= 0x01;
  std::string why;
  EXPECT_FALSE(accepted(b, singleContext(), &why));
  EXPECT_NE(why.find("SLH-DSA signature verification failed"), std::string::npos) << why;
}

TEST(PqSingleConsensus, PolicyInputsAreRefusedBeforeTheForkHeight) {
  const auto& a = singleOwner(0);
  const Built b = build({fundedPolicy(a, 1000, 6)}, {singleAuth(a)}, {toLegacy(999)}, singleContext());
  PqSigningContext before = singleContext();
  before.single = false;
  std::string why;
  EXPECT_FALSE(accepted(b, before, &why));
  EXPECT_NE(why.find("policy inputs are not active"), std::string::npos) << why;
}

TEST(PqSingleConsensus, PolicyKeyMustHashToThePolicyKeyHash) {
  const auto& a = singleOwner(0);
  const auto& other = singleOwner(1);
  Built b = build({fundedPolicy(a, 1000, 8)}, {singleAuth(a)}, {toLegacy(999)}, singleContext());
  auto& in = boost::get<PqInput>(b.tx.inputs[0]);
  in.authPub.assign(other.pk.begin(), other.pk.end());
  std::string why;
  EXPECT_FALSE(accepted(b, singleContext(), &why));
  EXPECT_NE(why.find("does not match the policy key hash"), std::string::npos) << why;
}

TEST(PqSingleConsensus, ALegacyKeyCannotOpenAPolicyCommitmentOrTheReverse) {
  const auto& a = singleOwner(0);
  const LegacyOwner l = legacyOwner();
  // The chain says the output commits to the legacy key, the input claims a policy.
  Funded f = fundedPolicy(a, 1000, 9);
  const CryptoPQ::Hash256 legacyCommit = CryptoPQ::spendCommit(l.pub, f.input.rho);
  std::memcpy(f.resolved.spendCommit.data, legacyCommit.data(), 32);
  const Built b = build({f}, {singleAuth(a)}, {toLegacy(999)}, singleContext());
  EXPECT_FALSE(accepted(b, singleContext()));

  // The chain says the output commits to the policy, the input claims the legacy key.
  Funded g = fundedLegacy(l, 1000, 10);
  const CryptoPQ::Hash256 policyCommit = CryptoPQ::policySpendCommit(a.policyHash, g.input.rho);
  std::memcpy(g.resolved.spendCommit.data, policyCommit.data(), 32);
  const Built c = build({g}, {mlDsaAuth(l)}, {toLegacy(999)}, singleContext());
  EXPECT_FALSE(accepted(c, singleContext()));
}

TEST(PqSingleConsensus, PolicyInputsAreNeverValidOnTxPq) {
  const auto& a = singleOwner(0);
  Built b = build({fundedPolicy(a, 1000, 11)}, {singleAuth(a)}, {toLegacy(999)}, singleContext());
  b.tx.txType = TX_PQ;
  PqSigningContext c = singleContext(TX_PQ);
  EXPECT_FALSE(accepted(b, c));
}

TEST(PqSingleConsensus, SignatureCountMustMatchKeyCarryingPolicyInputs) {
  const auto& a = singleOwner(0);
  Built b = build({fundedPolicy(a, 1000, 12)}, {singleAuth(a)}, {toLegacy(999)}, singleContext());
  b.tx.pqPolicySignatures.push_back(b.tx.pqPolicySignatures[0]);
  EXPECT_FALSE(accepted(b, singleContext()));
  b.tx.pqPolicySignatures.clear();
  EXPECT_FALSE(accepted(b, singleContext()));
}

TEST(PqSingleConsensus, BuilderCapsSlhSignaturesPerTransaction) {
  // More distinct SINGLE keys than MAX_SLH_SIGNATURES_PER_TX cannot be built.
  // The cap is checked before any signing, so the keys need not differ for real:
  // a copy of one owner with a flipped policy byte is a distinct key group.
  ASSERT_EQ(P::MAX_SLH_SIGNATURES_PER_TX, 4u);
  const auto& a = singleOwner(0);
  std::vector<Funded> funded;
  std::vector<PqAnyInputAuth> auth;
  for (uint32_t i = 0; i < P::MAX_SLH_SIGNATURES_PER_TX + 1; ++i) {
    funded.push_back(fundedPolicy(a, 100, 20 + i));
    PqAnyInputAuth x = singleAuth(a);
    x.slhPub[0] ^= static_cast<uint8_t>(i);  // different key => its own group
    auth.push_back(x);
  }
  EXPECT_THROW(build(funded, auth, {toLegacy(400)}, singleContext()), std::exception);
}

TEST(PqSingleConsensus, RecoverySpendCarriesXiProofsOnlyForLegacyInputs) {
  const auto& a = singleOwner(0);
  const LegacyOwner l = legacyOwner();
  const PqSigningContext rc = singleContext(TX_PQ_RECOVERY);
  const Built b = build({fundedLegacy(l, 500, 30), fundedPolicy(a, 500, 31)},
                        {xiAuth(l), singleAuth(a)}, {toPolicy(990)}, rc);
  EXPECT_EQ(b.tx.pqXiProofs.size(), 1u);
  EXPECT_EQ(b.tx.pqPolicySignatures.size(), 1u);
  EXPECT_TRUE(b.tx.pqSignatures.empty());
  std::string why;
  EXPECT_TRUE(accepted(b, rc, &why)) << why;

  // A second xi-proof (as if for the policy input) is refused.
  Built extra = b;
  extra.tx.pqXiProofs.push_back(extra.tx.pqXiProofs[0]);
  EXPECT_FALSE(accepted(extra, rc));
}

TEST(PqSingleConsensus, BuilderRefusesAnXiProofForAPolicyInput) {
  const auto& a = singleOwner(0);
  PqAnyInputAuth wrong = xiAuth(legacyOwner());
  EXPECT_THROW(build({fundedPolicy(a, 1000, 32)}, {wrong}, {toLegacy(999)},
                     singleContext(TX_PQ_RECOVERY)),
               std::exception);
  // And an SLH key for a legacy input.
  EXPECT_THROW(build({fundedLegacy(legacyOwner(), 1000, 33)}, {singleAuth(a)}, {toLegacy(999)},
                     singleContext()),
               std::exception);
}

// --- Policy outputs and scanning ---------------------------------------------

TEST(PqSinglePolicyOutput, RecipientFindsItsPolicyOutput) {
  const auto& a = singleOwner(0);
  const Built b = build({fundedPolicy(a, 1000, 40)}, {singleAuth(a)}, {toPolicy(999)}, singleContext());
  ASSERT_EQ(b.tx.outputs.size(), 1u);
  const auto& po = boost::get<PqOutput>(b.tx.outputs[0].target);

  std::vector<CryptoPQ::InputRef> refs(1);
  const auto& in = boost::get<PqInput>(b.tx.inputs[0]);
  std::memcpy(refs[0].prevTxid.data(), in.prevTxid.data, 32);
  refs[0].prevOutIndex = in.prevOutIndex;
  const CryptoPQ::Hash256 ih = CryptoPQ::inputsHash(refs);

  CryptoPQ::PqScanOutput so;
  so.outputIndex = 0;
  so.amount = b.tx.outputs[0].amount;
  std::memcpy(so.kemCt.data(), po.kemCt.data(), so.kemCt.size());
  so.encPayload = po.encPayload;
  std::memcpy(so.spendCommit.data(), po.spendCommit.data, 32);

  CryptoPQ::PqScanKeys keys;
  keys.viewSk = policyPayee().viewSk;
  keys.hasPolicy = true;
  keys.policyHash = policyPayee().policyHash;
  const auto owned = CryptoPQ::scanPqOutput(keys, ih, so);
  ASSERT_TRUE(owned.has_value());
  EXPECT_TRUE(owned->policy);
  EXPECT_EQ(owned->amount, 999u);
  EXPECT_EQ(CryptoPQ::policySpendCommit(policyPayee().policyHash, owned->rho), so.spendCommit);

  // A wallet without the policy does not recognize it.
  keys.hasPolicy = false;
  EXPECT_FALSE(CryptoPQ::scanPqOutput(keys, ih, so).has_value());
}

TEST(PqSinglePolicyOutput, PolicyOutputsNeedTheFork) {
  const LegacyOwner l = legacyOwner();
  PqSigningContext before = singleContext();
  before.single = false;
  EXPECT_THROW(build({fundedLegacy(l, 1000, 41)}, {mlDsaAuth(l)}, {toPolicy(999)}, before),
               std::exception);
}

// --- Address v2 ---------------------------------------------------------------

TEST(PqSingleAddress, RoundTripsAndStaysOnItsNetwork) {
  const auto seed = seedBytes(29, 5);
  const PqWalletKeys keys = derivePqWalletKeys(seed);
  const PqPolicyAddress addr =
      pqWalletSingleAddress(keys, P::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX);
  EXPECT_EQ(addr.policyHash, CryptoPQ::deriveSingleKeys(seed).policyHash);

  const std::string testnet = encodePqPolicyAddress(addr, pqBech32Hrp(true));
  const std::string mainnet = encodePqPolicyAddress(addr, pqBech32Hrp(false));
  PqPolicyAddress back;
  ASSERT_TRUE(decodePqPolicyAddress(testnet, true, back));
  EXPECT_EQ(back.viewPub, addr.viewPub);
  EXPECT_EQ(back.policyHash, addr.policyHash);
  EXPECT_FALSE(decodePqPolicyAddress(testnet, false, back));
  EXPECT_TRUE(decodePqPolicyAddress(mainnet, false, back));

  // The v1 decoder never accepts a v2 string, and the reverse.
  PqAddress v1;
  EXPECT_FALSE(decodePqAddress(testnet, true, v1));
  const std::string legacy = encodePqAddress(
      pqWalletAddress(keys, P::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX), pqBech32Hrp(true));
  EXPECT_FALSE(decodePqPolicyAddress(legacy, true, back));

  // A flipped character fails the checksum.
  std::string bad = testnet;
  bad[bad.size() / 2] = bad[bad.size() / 2] == 'q' ? 'p' : 'q';
  EXPECT_FALSE(decodePqPolicyAddress(bad, true, back));
}

// --- Wallet: rescue, recovery mode, the pause window ---------------------------

namespace {

struct WalletFixture {
  PqWalletKeys me = derivePqWalletKeys(seedBytes(31, 7));
  CryptoPQ::Hash256 myPolicy = CryptoPQ::singlePolicyHash(me.seedMaster);

  Funded legacy(uint64_t amount, uint32_t n) const {
    Funded f;
    fillOutpoint(f, amount, n);
    const CryptoPQ::Hash256 sc = CryptoPQ::spendCommit(me.spendPub, f.input.rho);
    std::memcpy(f.resolved.spendCommit.data, sc.data(), 32);
    return f;
  }
  Funded single(uint64_t amount, uint32_t n) const {
    Funded f;
    fillOutpoint(f, amount, n);
    f.input.single = true;
    const CryptoPQ::Hash256 sc = CryptoPQ::policySpendCommit(myPolicy, f.input.rho);
    std::memcpy(f.resolved.spendCommit.data, sc.data(), 32);
    return f;
  }
  // Every output of `tx` that this wallet recognizes as paid to its SINGLE policy.
  std::size_t ownSingleOutputs(const Transaction& tx) const { return ownOutputs(tx, true); }
  // Every output of `tx` that this wallet recognizes as paid to one of its legacy keys.
  std::size_t ownLegacyOutputs(const Transaction& tx) const { return ownOutputs(tx, false); }
  // One of this wallet's own legacy addresses, as a front-end builds a change
  // template for a chosen bucket (deposit index `t`).
  PqSendOutput ownLegacyAddress(uint64_t t) const {
    PqSendOutput out{me.viewPub, me.spendPub, 0};
    out.subaddrIndexT = t;
    return out;
  }
  std::size_t ownOutputs(const Transaction& tx, bool policy) const {
    std::vector<CryptoPQ::InputRef> refs;
    for (const auto& i : tx.inputs) {
      const auto& in = boost::get<PqInput>(i);
      CryptoPQ::InputRef r;
      std::memcpy(r.prevTxid.data(), in.prevTxid.data, 32);
      r.prevOutIndex = in.prevOutIndex;
      refs.push_back(r);
    }
    const CryptoPQ::Hash256 ih = CryptoPQ::inputsHash(refs);
    CryptoPQ::PqScanKeys keys = pqScanKeys(me);
    keys.hasPolicy = true;
    keys.policyHash = myPolicy;
    std::size_t n = 0;
    for (uint32_t i = 0; i < tx.outputs.size(); ++i) {
      const auto& po = boost::get<PqOutput>(tx.outputs[i].target);
      CryptoPQ::PqScanOutput so;
      so.outputIndex = i;
      so.amount = tx.outputs[i].amount;
      std::memcpy(so.kemCt.data(), po.kemCt.data(), so.kemCt.size());
      so.encPayload = po.encPayload;
      std::memcpy(so.spendCommit.data(), po.spendCommit.data, 32);
      const auto owned = CryptoPQ::scanPqOutput(keys, ih, so);
      if (owned && owned->policy == policy) ++n;
    }
    return n;
  }
};

PqUpgradeHeights forkHeights(uint32_t fork, uint32_t recoveryOnly) {
  PqUpgradeHeights h;
  h.transcriptV2 = fork;
  h.groupedAuth = fork;
  h.single = fork;
  h.recoveryOnly = recoveryOnly;
  return h;
}

std::vector<PqSpendInput> spendInputs(const std::vector<Funded>& funded) {
  std::vector<PqSpendInput> out;
  for (const auto& f : funded) out.push_back(f.input);
  return out;
}

// The resolved outputs for the inputs a built transaction actually selected.
std::vector<PqResolvedInput> resolvedFor(const Transaction& tx, const std::vector<Funded>& funded) {
  std::vector<PqResolvedInput> out;
  for (const auto& i : tx.inputs) {
    const auto& in = boost::get<PqInput>(i);
    for (const auto& f : funded) {
      if (f.input.prevTxid == in.prevTxid && f.input.prevOutIndex == in.prevOutIndex) {
        out.push_back(f.resolved);
        break;
      }
    }
  }
  return out;
}

const uint32_t kFork = 100;
const uint32_t kRecoveryOnly = 200;

}  // namespace

TEST(PqSingleWallet, RescuePaysTheWalletsOwnSingleByDefault) {
  WalletFixture w;
  const std::vector<Funded> funded = {w.legacy(50000, 50), w.legacy(70000, 51)};
  PqRescueRequest req;
  req.genesisId = chain();
  req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
  req.signingHeight = kRecoveryOnly + P::PQ_RECOVERY_ACTIVATION_DEPTH;
  req.scheme = PqDepositScheme::SingleKeyIndex;
  const PqRescueResult r = buildPqRescue(spendInputs(funded), w.me, req);
  EXPECT_EQ(r.transaction.tx.txType, TX_PQ_RECOVERY);
  EXPECT_EQ(r.transaction.tx.pqXiProofs.size(), 1u);
  ASSERT_EQ(r.transaction.tx.outputs.size(), 1u);
  EXPECT_EQ(w.ownSingleOutputs(r.transaction.tx), 1u);

  Built b{r.transaction.tx, resolvedFor(r.transaction.tx, funded)};
  const PqSigningContext ctx =
      pqSigningContextForHeight(req.signingHeight, req.upgradeHeights, chain());
  ASSERT_TRUE(ctx.single);
  PqSigningContext rc = ctx;
  rc.txType = TX_PQ_RECOVERY;
  std::string why;
  EXPECT_TRUE(accepted(b, rc, &why)) << why;
}

TEST(PqSingleWallet, RescueLeavesSingleOutputsAlone) {
  WalletFixture w;
  PqRescueRequest req;
  req.genesisId = chain();
  req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
  req.signingHeight = kRecoveryOnly + P::PQ_RECOVERY_ACTIVATION_DEPTH;
  req.scheme = PqDepositScheme::SingleKeyIndex;
  // Only SINGLE outputs: nothing to rescue.
  EXPECT_THROW(buildPqRescue(spendInputs({w.single(50000, 52)}), w.me, req), std::exception);
}

TEST(PqSingleWallet, RecoveryModeRefusesLegacyDestinationsAndKeepsChangeOnSingle) {
  WalletFixture w;
  const std::vector<Funded> funded = {w.legacy(90000, 60)};
  PqSendRequest req;
  req.genesisId = chain();
  req.scheme = PqDepositScheme::SingleKeyIndex;
  req.deliveryV2Height = kFork;
  req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
  req.signingHeight = kRecoveryOnly + P::PQ_RECOVERY_ACTIVATION_DEPTH;

  req.recipients = {toLegacy(10000)};
  try {
    buildPqSend(spendInputs(funded), w.me, req);
    FAIL() << "a legacy destination must be refused in recovery mode";
  } catch (const PqSendError& e) {
    EXPECT_EQ(e.code, PqSendErrorCode::RecoveryMode);
  }

  req.recipients = {toPolicy(10000)};
  const PqSendResult r = buildPqSend(spendInputs(funded), w.me, req);
  EXPECT_EQ(r.tx.txType, TX_PQ_RECOVERY);
  EXPECT_EQ(r.tx.pqXiProofs.size(), 1u);
  ASSERT_GT(r.change, 0u);
  EXPECT_EQ(w.ownSingleOutputs(r.tx), 1u);  // the change
  PqSigningContext rc = pqSigningContextForHeight(req.signingHeight, req.upgradeHeights, chain());
  rc.txType = TX_PQ_RECOVERY;
  Built b{r.tx, resolvedFor(r.tx, funded)};
  std::string why;
  EXPECT_TRUE(accepted(b, rc, &why)) << why;
}

TEST(PqSingleWallet, RescueToOwnLegacyAddressLandsOnSingleAndForeignLegacyIsRefused) {
  WalletFixture w;
  const std::vector<Funded> funded = {w.legacy(50000, 93), w.legacy(70000, 94)};
  PqRescueRequest req;
  req.genesisId = chain();
  req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
  req.signingHeight = kRecoveryOnly + P::PQ_RECOVERY_ACTIVATION_DEPTH;
  req.scheme = PqDepositScheme::SingleKeyIndex;

  // The wallet's own legacy address (any bucket) means its own SINGLE.
  req.hasDestination = true;
  req.destination = w.ownLegacyAddress(2);
  const PqRescueResult r = buildPqRescue(spendInputs(funded), w.me, req);
  ASSERT_EQ(r.transaction.tx.outputs.size(), 1u);
  EXPECT_EQ(w.ownSingleOutputs(r.transaction.tx), 1u);
  EXPECT_EQ(w.ownLegacyOutputs(r.transaction.tx), 0u);

  // Someone else's legacy address is refused, as a recovery-mode payment is.
  req.destination = toLegacy(0);
  try {
    buildPqRescue(spendInputs(funded), w.me, req);
    FAIL() << "a rescue to a foreign legacy address must be refused";
  } catch (const PqSendError& e) {
    EXPECT_EQ(e.code, PqSendErrorCode::RecoveryMode);
  }

  // A v2 (SINGLE) destination is still accepted.
  req.destination = toPolicy(0);
  const PqRescueResult v2 = buildPqRescue(spendInputs(funded), w.me, req);
  EXPECT_EQ(v2.transaction.tx.outputs.size(), 1u);
}

TEST(PqSingleWallet, RescueCountsInputsLeftPastTheInputCap) {
  WalletFixture w;
  std::vector<Funded> funded;
  for (uint32_t i = 0; i < kMaxRescueInputs + 44; ++i) funded.push_back(w.legacy(10000, 1000 + i));
  PqRescueRequest req;
  req.genesisId = chain();
  req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
  req.signingHeight = kRecoveryOnly + P::PQ_RECOVERY_ACTIVATION_DEPTH;
  req.scheme = PqDepositScheme::SingleKeyIndex;
  const PqRescueResult r = buildPqRescue(spendInputs(funded), w.me, req);
  EXPECT_EQ(r.selected.size(), kMaxRescueInputs);
  EXPECT_EQ(r.remainingInputs, 44u);
}

TEST(PqSingleWallet, SingleFundsStaySpendableThroughThePauseWithoutProofs) {
  // Dado's drill, wallet half: in the window between RECOVERY_ONLY and recovery
  // activation the legacy path is paused, but SINGLE outputs are spent with
  // their SLH-DSA key: an ordinary TX_PQ_V2, no xi-proof, no legacy input.
  WalletFixture w;
  const std::vector<Funded> funded = {w.legacy(90000, 70), w.single(40000, 71)};
  PqSendRequest req;
  req.genesisId = chain();
  req.scheme = PqDepositScheme::SingleKeyIndex;
  req.deliveryV2Height = kFork;
  req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
  req.signingHeight = kRecoveryOnly + 1;
  req.recipients = {toPolicy(20000)};

  const PqSendResult r = buildPqSend(spendInputs(funded), w.me, req);
  EXPECT_EQ(r.tx.txType, TX_PQ_V2);
  EXPECT_TRUE(r.tx.pqXiProofs.empty());
  EXPECT_TRUE(r.tx.pqSignatures.empty());
  EXPECT_EQ(r.tx.pqPolicySignatures.size(), 1u);
  EXPECT_FALSE(pqTransactionSpendsLegacyKey(r.tx));
  ASSERT_EQ(r.selected.size(), 1u);
  EXPECT_TRUE(r.selected[0].single);

  Logging::ConsoleLogger logger(Logging::ERROR);
  const Currency c = CurrencyBuilder(logger)
                         .testnet(true)
                         .pqRescueForkHeight(kFork)
                         .pqRecoveryOnlyHeight(kRecoveryOnly)
                         .currency();
  EXPECT_TRUE(c.isPqTransferTypeAllowedAt(r.tx.txType, req.signingHeight,
                                          std::numeric_limits<uint32_t>::max(),
                                          pqTransactionSpendsLegacyKey(r.tx)));
  const PqSigningContext ctx = pqSigningContextForHeight(req.signingHeight, req.upgradeHeights, chain());
  Built b{r.tx, resolvedFor(r.tx, funded)};
  std::string why;
  EXPECT_TRUE(accepted(b, ctx, &why)) << why;

  // More than the SINGLE funds cannot be sent during the pause.
  req.recipients = {toPolicy(100000)};
  EXPECT_THROW(buildPqSend(spendInputs(funded), w.me, req), std::exception);
}

TEST(PqSingleWallet, BeforeRecoveryChangeStaysLegacyAndPolicyPaymentsWork) {
  WalletFixture w;
  const std::vector<Funded> funded = {w.legacy(90000, 80)};
  PqSendRequest req;
  req.genesisId = chain();
  req.scheme = PqDepositScheme::SingleKeyIndex;
  req.deliveryV2Height = kFork;
  req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
  req.signingHeight = kFork + 1;
  req.recipients = {toPolicy(10000)};
  const PqSendResult r = buildPqSend(spendInputs(funded), w.me, req);
  EXPECT_EQ(r.tx.txType, TX_PQ_V2);
  EXPECT_EQ(w.ownSingleOutputs(r.tx), 0u);  // change goes back to the legacy key
  const PqSigningContext ctx = pqSigningContextForHeight(req.signingHeight, req.upgradeHeights, chain());
  Built b{r.tx, resolvedFor(r.tx, funded)};
  std::string why;
  EXPECT_TRUE(accepted(b, ctx, &why)) << why;

  // Before the fork, paying an address v2 is refused.
  req.signingHeight = kFork - 1;
  EXPECT_THROW(buildPqSend(spendInputs(funded), w.me, req), std::exception);
}

TEST(PqSingleWallet, LedgerTracksAPolicyOutputFromReceiptToSpendAndAcrossSaveLoad) {
  WalletFixture w;
  const LegacyOwner them = legacyOwner();
  PqSendOutput payMe{w.me.viewPub, CryptoPQ::DsaPublicKey{}, 900000};
  payMe.toPolicy = true;
  payMe.recipientPolicyHash = w.myPolicy;
  const Built recv = build({fundedLegacy(them, 1000000, 90)}, {mlDsaAuth(them)}, {payMe},
                           singleContext());
  const Crypto::Hash recvId = getObjectHash(recv.tx);

  WalletLedger ledger(w.me);
  ASSERT_TRUE(ledger.processTransaction(recv.tx, recvId, 100));
  EXPECT_EQ(ledger.balance(), 900000u);
  ASSERT_EQ(ledger.outputs().size(), 1u);
  EXPECT_TRUE(ledger.outputs()[0].single);
  CryptoPQ::Hash256 recvTxid{};
  std::memcpy(recvTxid.data(), recvId.data, 32);
  EXPECT_EQ(ledger.outputs()[0].nullifier,
            toHash(CryptoPQ::nullifierV2(w.myPolicy, ledger.outputs()[0].rho, recvTxid, 0)));

  // The flag survives the scan cache (format v9).
  std::stringstream blob;
  ledger.save(blob);
  WalletLedger reloaded(w.me);
  reloaded.load(blob);
  ASSERT_EQ(reloaded.outputs().size(), 1u);
  EXPECT_TRUE(reloaded.outputs()[0].single);

  const std::vector<PqSpendInput> spendable = reloaded.spendableInputs();
  ASSERT_EQ(spendable.size(), 1u);
  EXPECT_TRUE(spendable[0].single);

  // With the maturity policy on, a reloaded SINGLE output is not mistaken for an
  // unmatured reward: a coinbase never pays a policy.
  {
    Logging::ConsoleLogger quiet(Logging::ERROR);
    const Currency c = CurrencyBuilder(quiet).testnet(true).pqTranscriptV2Height(50)
                           .minedMoneyUnlockWindow(10).lockedTxAllowedDeltaBlocks(1).currency();
    std::stringstream again;
    ledger.save(again);
    WalletLedger matured(w.me);
    matured.setMaturityPolicy(c);
    matured.load(again);
    matured.setLastScannedHeight(101);
    EXPECT_EQ(matured.spendableBalance(), 900000u);
  }

  // Spend it with the seed's SLH-DSA key; the ledger sees nullifier v2 go by.
  const CryptoPQ::SingleKeys mine = CryptoPQ::deriveSingleKeys(w.me.seedMaster);
  PqTransactionBuildResult spend = buildPqAuthorizedTransaction(
      spendable, {toLegacy(899000)}, {singleAuth(mine)}, {}, singleContext());
  EXPECT_TRUE(reloaded.processTransaction(spend.tx, getObjectHash(spend.tx), 105));
  EXPECT_EQ(reloaded.balance(), 0u);
}

TEST(PqSingleWallet, RecoveryRejectsLegacyAndForeignChangeOverrides) {
  WalletFixture w;
  for (const bool singleFunding : {false, true}) {
    const auto funded = singleFunding ? w.single(900000, 110) : w.legacy(900000, 111);
    PqSendRequest req;
    req.genesisId = chain();
    req.scheme = PqDepositScheme::SingleKeyIndex;
    req.deliveryV2Height = kFork;
    req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
    req.signingHeight = kRecoveryOnly + (singleFunding ? 1 : P::PQ_RECOVERY_ACTIVATION_DEPTH);
    req.recipients = {toPolicy(10000)};
    req.hasChangeDest = true;
    req.changeDest = PqSendOutput{w.me.viewPub, w.me.spendPub, 0, 1};
    EXPECT_THROW(buildPqSend({funded.input}, w.me, req), PqSendError);
    req.changeDest.toPolicy = true;
    req.changeDest.recipientPolicyHash = policyPayee().policyHash;
    EXPECT_THROW(buildPqSend({funded.input}, w.me, req), PqSendError);
    req.changeDest.recipientPolicyHash = w.myPolicy;
    req.changeDest.recipientViewPub = policyPayee().viewPub;
    EXPECT_THROW(buildPqSend({funded.input}, w.me, req), PqSendError);
  }
}

TEST(PqSingleWallet, PolicyDepositChangeSurvivesReloadRetryAndRollback) {
  WalletFixture w;
  const auto them = legacyOwner();
  for (const auto scheme : {PqDepositScheme::SingleKeyIndex, PqDepositScheme::AggregatedMultikey}) {
    SCOPED_TRACE(static_cast<int>(scheme));
    const uint32_t first = scheme == PqDepositScheme::SingleKeyIndex ? 1 : 0;
    const uint32_t second = first + 1;
    PqSendOutput mine{w.me.viewPub, w.me.spendPub, 700000};
    mine.toPolicy = true;
    mine.recipientPolicyHash = w.myPolicy;
    auto a = mine;
    a.amount = 800000;
    a.subaddrIndexT = 1;
    auto b = mine;
    b.amount = 900000;
    b.subaddrIndexT = 2;
    const Built received = build({fundedLegacy(them, 3000000, 112)}, {mlDsaAuth(them)},
                                 {mine, a, b}, singleContext());
    const auto receivedId = getObjectHash(received.tx);
    WalletLedger ledger(w.me);
    ledger.setDepositConfig(scheme, 2);
    ASSERT_TRUE(ledger.processTransaction(received.tx, receivedId, 100));
    EXPECT_EQ(ledger.depositBalance(PQ_PRIMARY_DEPOSIT), 700000u);
    EXPECT_EQ(ledger.depositBalance(first), 800000u);
    EXPECT_EQ(ledger.depositBalance(second), 900000u);
    std::stringstream state;
    ledger.save(state);
    WalletLedger reloaded(w.me);
    reloaded.load(state);
    reloaded.setDepositConfig(scheme, 2);
    PqSendRequest req;
    req.genesisId = chain();
    req.scheme = scheme;
    req.deliveryV2Height = kFork;
    req.upgradeHeights = forkHeights(kFork, kRecoveryOnly);
    req.signingHeight = kRecoveryOnly + 1;
    req.sourceBuckets = {first};
    req.recipients = {toPolicy(100000)};
    req.hasChangeDest = true;
    req.changeDest = a;
    const auto sent = buildPqSend(reloaded.spendableInputs(), w.me, req);
    ASSERT_EQ(sent.selected.size(), 1u);
    EXPECT_EQ(sent.selected[0].depositIndex, first);
    EXPECT_TRUE(sent.selected[0].single);
    const auto sentId = getObjectHash(sent.tx);
    ASSERT_TRUE(reloaded.processTransaction(sent.tx, sentId, WalletLedger::UNCONFIRMED_HEIGHT));
    EXPECT_EQ(reloaded.depositBalance(first), sent.change);
    EXPECT_EQ(reloaded.depositBalance(second), 900000u);
    EXPECT_EQ(reloaded.depositBalance(PQ_PRIMARY_DEPOSIT), 700000u);
    reloaded.processTransaction(sent.tx, sentId, WalletLedger::UNCONFIRMED_HEIGHT);
    EXPECT_EQ(reloaded.depositBalance(first), sent.change);
    EXPECT_THROW(buildPqSend(reloaded.spendableInputs(), w.me, req), PqSendError);
    std::stringstream pending;
    reloaded.save(pending);
    WalletLedger reopened(w.me);
    reopened.load(pending);
    reopened.setDepositConfig(scheme, 2);
    EXPECT_EQ(reopened.depositBalance(first), sent.change);
    reopened.removeUnconfirmedTransaction(sentId);
    EXPECT_EQ(reopened.depositBalance(first), 800000u);
    EXPECT_EQ(reopened.depositBalance(second), 900000u);
    ASSERT_TRUE(reopened.processTransaction(sent.tx, sentId, req.signingHeight));
    reopened.rollbackToHeight(101);  // rollback includes its boundary; keep the height-100 receipts
    EXPECT_EQ(reopened.depositBalance(first), 800000u);
    EXPECT_EQ(reopened.depositBalance(second), 900000u);
    EXPECT_EQ(reopened.depositBalance(PQ_PRIMARY_DEPOSIT), 700000u);
  }
}

TEST(PqSingleWallet, PolicyDepositRoutesNeverTruncateIntoAnotherBucket) {
  WalletFixture w;
  const auto them = legacyOwner();
  for (const auto scheme : {PqDepositScheme::SingleKeyIndex, PqDepositScheme::AggregatedMultikey}) {
    std::vector<PqSendOutput> outputs;
    for (const uint64_t route : {uint64_t(0), uint64_t(1), uint64_t(1) << 32, UINT64_MAX}) {
      PqSendOutput output{w.me.viewPub, w.me.spendPub, 10000, route};
      output.toPolicy = true;
      output.recipientPolicyHash = w.myPolicy;
      outputs.push_back(output);
    }
    const Built received = build({fundedLegacy(them, 100000, 113)}, {mlDsaAuth(them)},
                                 outputs, singleContext());
    WalletLedger ledger(w.me);
    ledger.setDepositConfig(scheme, 2);
    ASSERT_TRUE(ledger.processTransaction(received.tx, getObjectHash(received.tx), 100));
    EXPECT_EQ(ledger.balance(), 40000u);
    EXPECT_EQ(ledger.depositBalance(PQ_PRIMARY_DEPOSIT), 10000u);
    EXPECT_EQ(ledger.depositBalance(scheme == PqDepositScheme::SingleKeyIndex ? 1 : 0), 10000u);
    EXPECT_EQ(ledger.unattributedBalance(), 20000u);
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
