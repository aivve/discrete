// Copyright (c) 2026, The Karbo developers
//
// This file is part of Karbo.
//
// Tests for post-transaction proofs (docs/PQ-TX-PROOFS.md): the deterministic
// per-tx secret r, the tx-secret-key check (§5.B), the minimal rho-reveal payment
// proof (§5.C), soundness against a wrong address, and proof/key serialization.

#include "gtest/gtest.h"

#include "crypto_pq/PqTxProof.h"
#include "crypto_pq/PqOutputBuilder.h"
#include "crypto_pq/PqSeed.h"
#include "crypto_pq/PqDerive.h"
#include "crypto_pq/PqKem.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace CryptoPQ;

namespace {

std::string to_hex(const uint8_t* d, std::size_t n) {
  static const char* h = "0123456789abcdef";
  std::string o;
  o.reserve(2 * n);
  for (std::size_t i = 0; i < n; ++i) { o += h[d[i] >> 4]; o += h[d[i] & 0xf]; }
  return o;
}
template <std::size_t N> std::string to_hex(const std::array<uint8_t, N>& a) {
  return to_hex(a.data(), N);
}

template <std::size_t N> std::array<uint8_t, N> pat(uint8_t a, uint8_t b) {
  std::array<uint8_t, N> r;
  for (std::size_t i = 0; i < N; ++i) r[i] = static_cast<uint8_t>(i * a + b);
  return r;
}

std::vector<InputRef> fixedInputs() {
  std::vector<InputRef> ins(2);
  ins[0].prevTxid = pat<32>(1, 0);   ins[0].prevOutIndex = 7;
  ins[1].prevTxid = pat<32>(255, 5); ins[1].prevOutIndex = 0x01020304;
  return ins;
}

// A recipient identity: (viewPub, viewSk) + (spendPub, spendSk) from one seed.
struct Identity {
  KemPublicKey viewPub;
  KemSecretKey viewSk;
  DsaPublicKey spendPub;
};
Identity identityFromSeed(const SeedMaster& m) {
  Identity id;
  auto v = deriveViewKeys(m);
  auto s = deriveSpendKeys(m);
  id.viewPub = v.first; id.viewSk = v.second; id.spendPub = s.first;
  return id;
}

// Build one output exactly the way the deterministic send path will: draw m_j/rho_j
// from the tx key r and encapsulate to the recipient's view key with kem_encaps_derand.
ProofOutput buildDeterministicOutput(const TxSecretKey& r, const Identity& to,
                                     const Hash256& ih, uint32_t j, uint64_t amount) {
  KemMessage m = txOutputKemMessage(r, j);
  std::pair<KemCiphertext, KemShared> enc = kem_encaps_derand(to.viewPub, m);
  Rho rho = txOutputRho(r, j);
  PqBuiltOutput built = buildPqOutput(enc.first, enc.second, to.spendPub, ih, j, amount, rho, 0);
  ProofOutput po;
  po.outputIndex = j;
  po.amount = amount;
  po.kemCt = built.kemCt;
  po.spendCommit = built.spendCommit;
  return po;
}

}  // namespace

// r, m_j and rho_j are pure deterministic functions of their inputs.
TEST(PqTxProof, DerivationsReproducible) {
  SeedMaster senderSeed = pat<32>(4, 1);
  Hash256 ih = inputsHash(fixedInputs());

  TxSecretKey r1 = deriveTxSecretKey(senderSeed, ih);
  TxSecretKey r2 = deriveTxSecretKey(senderSeed, ih);
  EXPECT_EQ(r1, r2);

  // Different input set => different tx key.
  Hash256 ih2 = pat<32>(9, 9);
  EXPECT_NE(deriveTxSecretKey(senderSeed, ih2), r1);

  // Per-output separation.
  EXPECT_NE(txOutputKemMessage(r1, 0), txOutputKemMessage(r1, 1));
  EXPECT_NE(txOutputRho(r1, 0), txOutputRho(r1, 1));
  // The kem and rho branches never collide for the same index.
  EXPECT_NE(to_hex(txOutputKemMessage(r1, 0)), to_hex(txOutputRho(r1, 0)));
}

// End-to-end §5.B: a payer who reveals r lets a verifier recover every output paid
// to a target address and the total, and nothing for a different address.
TEST(PqTxProof, CheckTxKeyRecoversReceiptsAndRejectsWrongAddress) {
  SeedMaster senderSeed = pat<32>(4, 1);
  Identity alice = identityFromSeed(pat<32>(2, 7));   // recipient
  Identity bob   = identityFromSeed(pat<32>(3, 3));   // unrelated address

  Hash256 ih = inputsHash(fixedInputs());
  TxSecretKey r = deriveTxSecretKey(senderSeed, ih);

  // Two outputs to Alice, one (change) to Bob.
  std::vector<ProofOutput> outs;
  outs.push_back(buildDeterministicOutput(r, alice, ih, 0, 1000));
  outs.push_back(buildDeterministicOutput(r, alice, ih, 1, 2500));
  outs.push_back(buildDeterministicOutput(r, bob,   ih, 2,  400));

  AddressReceipt toAlice = checkTxKey(r, outs, alice.viewPub, alice.spendPub);
  EXPECT_EQ(toAlice.total, 3500u);
  ASSERT_EQ(toAlice.outputs.size(), 2u);
  EXPECT_EQ(toAlice.outputs[0].first, 0u);
  EXPECT_EQ(toAlice.outputs[1].first, 1u);

  AddressReceipt toBob = checkTxKey(r, outs, bob.viewPub, bob.spendPub);
  EXPECT_EQ(toBob.total, 400u);
  ASSERT_EQ(toBob.outputs.size(), 1u);
  EXPECT_EQ(toBob.outputs[0].first, 2u);

  // A wrong tx key recovers nothing.
  TxSecretKey wrong = pat<32>(1, 1);
  EXPECT_EQ(checkTxKey(wrong, outs, alice.viewPub, alice.spendPub).total, 0u);
}

// The delivery check matters: an output that commits to Alice's spend key but was
// KEM-encapsulated to a DIFFERENT view key must NOT be reported as paying Alice.
TEST(PqTxProof, CheckTxKeyRejectsMisAddressedKem) {
  SeedMaster senderSeed = pat<32>(4, 1);
  Identity alice = identityFromSeed(pat<32>(2, 7));
  Identity zed   = identityFromSeed(pat<32>(8, 1));

  Hash256 ih = inputsHash(fixedInputs());
  TxSecretKey r = deriveTxSecretKey(senderSeed, ih);

  // Encapsulate to Zed's view key, but commit to Alice's spend key.
  KemMessage m = txOutputKemMessage(r, 0);
  auto enc = kem_encaps_derand(zed.viewPub, m);
  Rho rho = txOutputRho(r, 0);
  PqBuiltOutput built = buildPqOutput(enc.first, enc.second, alice.spendPub, ih, 0, 999, rho, 0);
  ProofOutput po{0, 999, built.kemCt, built.spendCommit};

  // spendCommit alone would match Alice, but the KEM ciphertext does not.
  EXPECT_EQ(checkTxKey(r, {po}, alice.viewPub, alice.spendPub).total, 0u);
}

// §5.C minimal payment proof: reveal only rho_j; verifier confirms the recipient and
// reads the amount. Payer- and payee-built proofs are identical. Wrong address fails.
TEST(PqTxProof, PaymentProofRoundTripAndSoundness) {
  SeedMaster senderSeed = pat<32>(4, 1);
  Identity alice = identityFromSeed(pat<32>(2, 7));
  Identity bob   = identityFromSeed(pat<32>(3, 3));

  Hash256 ih = inputsHash(fixedInputs());
  TxSecretKey r = deriveTxSecretKey(senderSeed, ih);

  std::vector<ProofOutput> outs;
  outs.push_back(buildDeterministicOutput(r, alice, ih, 0, 1000));
  outs.push_back(buildDeterministicOutput(r, bob,   ih, 1,  400));

  PaymentProof proof = makePaymentProofFromTxKey(r, 0);
  EXPECT_EQ(proof.outputIndex, 0u);

  // Payee builds the same proof from the rho its wallet stored while scanning.
  Rho recoveredRho = txOutputRho(r, 0);  // stands in for PqOwnedOutput.rho
  PaymentProof payeeProof = makePaymentProofFromReceived(0, recoveredRho);
  EXPECT_EQ(proof.rho, payeeProof.rho);

  // Valid against Alice, returns her amount.
  auto amt = checkPaymentProof(proof, outs, alice.spendPub);
  ASSERT_TRUE(amt.has_value());
  EXPECT_EQ(*amt, 1000u);

  // Not valid against Bob (output 0 does not pay him).
  EXPECT_FALSE(checkPaymentProof(proof, outs, bob.spendPub).has_value());

  // A proof naming a non-existent output index fails.
  PaymentProof ghost = makePaymentProofFromTxKey(r, 9);
  EXPECT_FALSE(checkPaymentProof(ghost, outs, alice.spendPub).has_value());
}

// Payment-proof base58 blob and tx-key hex round-trip; malformed input is rejected.
TEST(PqTxProof, SerializationRoundTrip) {
  SeedMaster senderSeed = pat<32>(4, 1);
  Hash256 ih = inputsHash(fixedInputs());
  TxSecretKey r = deriveTxSecretKey(senderSeed, ih);

  PaymentProof p = makePaymentProofFromTxKey(r, 5);
  std::string enc = encodePaymentProof(p);
  PaymentProof back;
  ASSERT_TRUE(decodePaymentProof(enc, back));
  EXPECT_EQ(back.outputIndex, p.outputIndex);
  EXPECT_EQ(back.rho, p.rho);

  EXPECT_FALSE(decodePaymentProof("not-a-valid-proof", back));
  EXPECT_FALSE(decodePaymentProof(enc + "x", back));

  std::string hex = txSecretKeyToHex(r);
  EXPECT_EQ(hex.size(), 64u);
  TxSecretKey r2;
  ASSERT_TRUE(txSecretKeyFromHex(hex, r2));
  EXPECT_EQ(r, r2);
  EXPECT_FALSE(txSecretKeyFromHex("abcd", r2));            // too short
  EXPECT_FALSE(txSecretKeyFromHex(std::string(64, 'z'), r2));  // bad hex chars
}

// KAT — pins the derivations for cross-implementation agreement (explorer / others).
// Values are printed on first run, then hardcoded below.
TEST(PqTxProof, Kat) {
  SeedMaster senderSeed = pat<32>(4, 1);
  Hash256 ih = inputsHash(fixedInputs());
  TxSecretKey r = deriveTxSecretKey(senderSeed, ih);
  KemMessage m0 = txOutputKemMessage(r, 0);
  Rho rho0 = txOutputRho(r, 0);
  PaymentProof p0 = makePaymentProofFromTxKey(r, 0);
  std::string proof0 = encodePaymentProof(p0);

  std::cout << "[KAT] inputs_hash = " << to_hex(ih) << "\n";
  std::cout << "[KAT] r           = " << to_hex(r) << "\n";
  std::cout << "[KAT] m_0         = " << to_hex(m0) << "\n";
  std::cout << "[KAT] rho_0       = " << to_hex(rho0) << "\n";
  std::cout << "[KAT] proof_0 b58 = " << proof0 << "\n";

  EXPECT_EQ(to_hex(r),    "b7937db16fb434e963c16b4603b09f3bd7d5b032b2c87d8566e887195761f72f");
  EXPECT_EQ(to_hex(m0),   "728949bf4c584e9088dd8a1bfb06784a38bddd18750c183aaad612355d072b22");
  EXPECT_EQ(to_hex(rho0), "a84c169e032c884de4eb20fcd296a37179249324ccd00925d82f30412f524ad0");
  EXPECT_EQ(proof0,       "WhJdvkq9qgB17NucpodiPhE2fwif8NXpEKyqGvthBfzQ7L93omrVVubQZyD87s");
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
