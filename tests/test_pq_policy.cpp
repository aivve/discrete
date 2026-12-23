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

// SINGLE policy outputs (DISCRETE-AUTH-SPEC-001 v0.6, 6.1, 6.4, 7.2): the frozen
// 70-byte encoding, its hashes, nullifier v2 and the wallet's SINGLE key, pinned
// against tests/vectors/pq_policy_single.py (an independent Python reference).

#include "gtest/gtest.h"

#include "crypto_pq/PqPolicy.h"
#include "crypto_pq/PqSuites.h"

#include <string>

using namespace CryptoPQ;

namespace {

std::string hex(const uint8_t* p, std::size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (std::size_t i = 0; i < n; ++i) {
    s.push_back(d[p[i] >> 4]);
    s.push_back(d[p[i] & 15]);
  }
  return s;
}
template <typename A> std::string hex(const A& a) { return hex(a.data(), a.size()); }

SeedMaster vectorSeed() {
  SeedMaster s{};
  for (std::size_t i = 0; i < s.size(); ++i) s[i] = static_cast<uint8_t>(i);
  return s;
}

Rho vectorRho() {
  Rho r{};
  for (std::size_t i = 0; i < r.size(); ++i) r[i] = static_cast<uint8_t>(0x20 + i);
  return r;
}

std::array<uint8_t, 32> vectorTxid() {
  std::array<uint8_t, 32> t{};
  for (std::size_t i = 0; i < t.size(); ++i) t[i] = static_cast<uint8_t>(0x40 + i);
  return t;
}

constexpr char kRecoverySeed[] = "b93e7979b71b91338756e6c548900073464ae2a2162f19cc2e0786e28571875f";
constexpr char kSinglePk[] =
    "4484dd19107496b5201d3db76ce1e025a36f3736e3a16f2e54159c604acc246192584a57cefb0adbf9c41f7cc54e7bbd";
constexpr char kSinglePolicy[] =
    "01040101a38324117d7e0391ea96ec57adaad581e32cbe09bc0c8956e6b76ff81bfd8b93"
    "00000000000000000000000000000000000000000000000000000000000000000000";
constexpr char kPolicyHash[] = "6b80328d5e163090d1532bb385a4c0be604d8e06200696d4646d12fe5632f703";
constexpr char kSpendCommit[] = "ab4d9523cde9b3f37c9826d98ce909b019a164963e7dae425f24be5446554403";
constexpr char kNullifierV2[] = "c61101ea87dfd9aaa62f7ff8343cd42473f6f0a83d7130b9da113a1318afb1ef";

}  // namespace

TEST(PqPolicy, RecoverySeedVector) {
  EXPECT_EQ(hex(deriveRecoverySeed(vectorSeed())), kRecoverySeed);
}

TEST(PqPolicy, SingleKeyDerivationVector) {
  const SingleKeys keys = deriveSingleKeys(vectorSeed());
  EXPECT_EQ(hex(keys.pk), kSinglePk);
  EXPECT_EQ(hex(keys.policy), kSinglePolicy);
  EXPECT_EQ(hex(keys.policyHash), kPolicyHash);
  // PK.seed is the third 24-byte part of the expansion and the first half of pk.
  EXPECT_EQ(hex(keys.pk).substr(0, 48), "4484dd19107496b5201d3db76ce1e025a36f3736e3a16f2e");

  // The derived key signs and verifies.
  std::array<uint8_t, 32> digest{};
  const SlhSignature sig = slh_sign(keys.sk, digest.data(), digest.size());
  EXPECT_TRUE(slh_verify(keys.pk, digest.data(), digest.size(), sig.data(), sig.size()));
}

TEST(PqPolicy, CommitAndNullifierVectors) {
  const SingleKeys keys = deriveSingleKeys(vectorSeed());
  EXPECT_EQ(hex(policySpendCommit(keys.policyHash, vectorRho())), kSpendCommit);
  EXPECT_EQ(hex(nullifierV2(keys.policyHash, vectorRho(), vectorTxid(), 7)), kNullifierV2);
  // Every field enters the nullifier.
  EXPECT_NE(nullifierV2(keys.policyHash, vectorRho(), vectorTxid(), 8),
            nullifierV2(keys.policyHash, vectorRho(), vectorTxid(), 7));
}

TEST(PqPolicy, EncodingLayout) {
  PolicyFields f;
  f.version = 0x01;
  f.tmpl = 0x02;
  f.primarySuite = 0x0002;
  f.recoverySuite = 0x0101;
  for (std::size_t i = 0; i < 32; ++i) {
    f.primaryKeyHash[i] = static_cast<uint8_t>(i);
    f.recoveryKeyHash[i] = static_cast<uint8_t>(0xA0 + i);
  }
  const Policy p = encodePolicy(f);
  EXPECT_EQ(p[0], 0x01);
  EXPECT_EQ(p[1], 0x02);
  EXPECT_EQ(p[2], 0x02);
  EXPECT_EQ(p[3], 0x00);
  EXPECT_EQ(p[4], 0x00);
  EXPECT_EQ(p[35], 31);
  EXPECT_EQ(p[36], 0x01);  // LE16 0x0101
  EXPECT_EQ(p[37], 0x01);
  EXPECT_EQ(p[38], 0xA0);
  EXPECT_EQ(p[69], 0xA0 + 31);

  const PolicyFields back = decodePolicy(p);
  EXPECT_EQ(back.version, f.version);
  EXPECT_EQ(back.tmpl, f.tmpl);
  EXPECT_EQ(back.primarySuite, f.primarySuite);
  EXPECT_EQ(back.primaryKeyHash, f.primaryKeyHash);
  EXPECT_EQ(back.recoverySuite, f.recoverySuite);
  EXPECT_EQ(back.recoveryKeyHash, f.recoveryKeyHash);
}

TEST(PqPolicy, OnlyTheSingleTemplateIsSupported) {
  const SingleKeys keys = deriveSingleKeys(vectorSeed());
  EXPECT_TRUE(isSupportedSinglePolicy(keys.policy));

  auto mutate = [&](std::size_t at, uint8_t v) {
    Policy p = keys.policy;
    p[at] = v;
    return isSupportedSinglePolicy(p);
  };
  EXPECT_FALSE(mutate(0, 0x02));  // unknown version
  EXPECT_FALSE(mutate(0, 0x00));
  EXPECT_FALSE(mutate(1, 0x01));  // RECOVERABLE: not yet
  EXPECT_FALSE(mutate(1, 0x02));  // VAULT
  EXPECT_FALSE(mutate(1, 0x03));  // reserved
  EXPECT_FALSE(mutate(1, 0x05));  // GUARDED
  EXPECT_FALSE(mutate(1, 0xFF));
  EXPECT_FALSE(mutate(2, 0x02));  // primary suite 0x0102 (xi-proof) is not a key suite
  EXPECT_FALSE(mutate(3, 0x00));  // primary suite 0x0001 (legacy ML-DSA)
  EXPECT_FALSE(mutate(36, 0x01));  // a recovery suite on SINGLE
  EXPECT_FALSE(mutate(69, 0x01));  // a recovery key hash on SINGLE
  // The key hash is free: any key may be the primary.
  EXPECT_TRUE(mutate(10, 0x55));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
