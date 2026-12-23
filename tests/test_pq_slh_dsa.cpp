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

// SLH-DSA-SHAKE-192s (suite 0x0101, the SINGLE rescue destination) against the
// NIST ACVP FIPS 205 vectors: keyGen, sigGen (internal and pure external, with
// and without opt_rand) and sigVer, plus the CryptoPQ wrapper consensus uses.

#include "gtest/gtest.h"

#include "crypto_pq/PqSlhDsa.h"

extern "C" {
#include "slh_dsa.h"
}

#include <cstdint>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#ifndef DISCRETE_TEST_VECTORS_DIR
#error "DISCRETE_TEST_VECTORS_DIR must point at tests/vectors"
#endif

using namespace CryptoPQ;

namespace {

using Bytes = std::vector<uint8_t>;

struct Case {
  std::string section;
  std::map<std::string, std::string> fields;

  bool has(const std::string& k) const { return fields.count(k) != 0; }
  Bytes bytes(const std::string& k) const {
    const std::string& hex = fields.at(k);
    Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
      out[i] = static_cast<uint8_t>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
    }
    return out;
  }
};

std::vector<Case> loadCases() {
  std::ifstream in(std::string(DISCRETE_TEST_VECTORS_DIR) + "/slh_dsa_shake_192s_acvp.txt");
  std::vector<Case> cases;
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    if (line.front() == '[') {
      cases.push_back(Case{line.substr(1, line.size() - 2), {}});
      continue;
    }
    const std::size_t eq = line.find(" = ");
    if (eq == std::string::npos || cases.empty()) {
      // "context = " with an empty value has no trailing text after the '='.
      const std::size_t eq2 = line.find(" =");
      if (eq2 != std::string::npos && !cases.empty()) {
        cases.back().fields[line.substr(0, eq2)] = "";
      }
      continue;
    }
    cases.back().fields[line.substr(0, eq)] = line.substr(eq + 3);
  }
  return cases;
}

const std::vector<Case>& cases() {
  static const std::vector<Case> all = loadCases();
  return all;
}

std::size_t countSection(const std::string& s) {
  std::size_t n = 0;
  for (const auto& c : cases()) n += c.section == s;
  return n;
}

const slh_param_t* prm() { return &slh_dsa_shake_192s; }

}  // namespace

TEST(PqSlhDsa, ParameterSetSizes) {
  EXPECT_EQ(slh_pk_sz(prm()), kSlhPublicKeyBytes);
  EXPECT_EQ(slh_sk_sz(prm()), kSlhSecretKeyBytes);
  EXPECT_EQ(slh_sig_sz(prm()), kSlhSignatureBytes);
  EXPECT_STREQ(slh_alg_id(prm()), "SLH-DSA-SHAKE-192s");
}

TEST(PqSlhDsa, VectorFileIsComplete) {
  EXPECT_EQ(countSection("keyGen"), 10u);
  EXPECT_GE(countSection("sigGen internal"), 4u);
  EXPECT_GE(countSection("sigGen pure"), 4u);
  EXPECT_GE(countSection("sigVer internal"), 4u);
  EXPECT_GE(countSection("sigVer pure"), 4u);
}

TEST(PqSlhDsa, AcvpKeyGen) {
  for (const auto& c : cases()) {
    if (c.section != "keyGen") continue;
    SCOPED_TRACE("tcId " + c.fields.at("tcId"));
    SlhSeedPart skSeed{}, skPrf{}, pkSeed{};
    const Bytes a = c.bytes("skSeed"), b = c.bytes("skPrf"), d = c.bytes("pkSeed");
    ASSERT_EQ(a.size(), kSlhN);
    std::copy(a.begin(), a.end(), skSeed.begin());
    std::copy(b.begin(), b.end(), skPrf.begin());
    std::copy(d.begin(), d.end(), pkSeed.begin());
    SlhPublicKey pk{};
    SlhSecretKey sk{};
    slh_keygen_from_seeds(skSeed, skPrf, pkSeed, pk, sk);
    EXPECT_EQ(Bytes(pk.begin(), pk.end()), c.bytes("pk"));
    EXPECT_EQ(Bytes(sk.begin(), sk.end()), c.bytes("sk"));
  }
}

TEST(PqSlhDsa, AcvpSigGen) {
  for (const auto& c : cases()) {
    const bool internal = c.section == "sigGen internal";
    if (!internal && c.section != "sigGen pure") continue;
    SCOPED_TRACE(c.section + " tcId " + c.fields.at("tcId"));
    const Bytes sk = c.bytes("sk"), msg = c.bytes("message"), expected = c.bytes("signature");
    const Bytes addrnd = c.has("addrnd") ? c.bytes("addrnd") : Bytes();
    const uint8_t* rnd = addrnd.empty() ? nullptr : addrnd.data();
    Bytes sig(kSlhSignatureBytes);
    std::size_t n = 0;
    if (internal) {
      n = ::slh_sign_internal(sig.data(), msg.data(), msg.size(), sk.data(), rnd, prm());
    } else {
      const Bytes ctx = c.bytes("context");
      n = ::slh_sign(sig.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sk.data(), rnd, prm());
    }
    ASSERT_EQ(n, kSlhSignatureBytes);
    EXPECT_EQ(sig, expected);
  }
}

TEST(PqSlhDsa, AcvpSigVer) {
  std::size_t passed = 0, failed = 0;
  for (const auto& c : cases()) {
    const bool internal = c.section == "sigVer internal";
    if (!internal && c.section != "sigVer pure") continue;
    SCOPED_TRACE(c.section + " tcId " + c.fields.at("tcId"));
    const Bytes pk = c.bytes("pk"), msg = c.bytes("message"), sig = c.bytes("signature");
    const bool expected = c.fields.at("testPassed") == "1";
    int ok = 0;
    if (internal) {
      ok = ::slh_verify_internal(msg.data(), msg.size(), sig.data(), sig.size(), pk.data(), prm());
    } else {
      const Bytes ctx = c.bytes("context");
      ok = ::slh_verify(msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(), ctx.size(), pk.data(), prm());
      if (ctx.empty() && pk.size() == kSlhPublicKeyBytes) {
        SlhPublicKey key{};
        std::copy(pk.begin(), pk.end(), key.begin());
        EXPECT_EQ(slh_verify(key, msg.data(), msg.size(), sig.data(), sig.size()), expected);
      }
    }
    EXPECT_EQ(ok == 1, expected);
    (expected ? passed : failed)++;
  }
  EXPECT_GT(passed, 0u);
  EXPECT_GT(failed, 0u);
}

TEST(PqSlhDsa, WrapperSignVerifyRoundTrip) {
  SlhSeedPart a{}, b{}, d{};
  for (std::size_t i = 0; i < kSlhN; ++i) {
    a[i] = static_cast<uint8_t>(i);
    b[i] = static_cast<uint8_t>(0x40 + i);
    d[i] = static_cast<uint8_t>(0x80 + i);
  }
  SlhPublicKey pk{};
  SlhSecretKey sk{};
  slh_keygen_from_seeds(a, b, d, pk, sk);

  std::array<uint8_t, 32> digest{};
  digest[0] = 0x42;
  const SlhSignature sig = slh_sign(sk, digest.data(), digest.size());
  EXPECT_TRUE(slh_verify(pk, digest.data(), digest.size(), sig.data(), sig.size()));

  // The pure interface with an empty context is what the wrapper means.
  EXPECT_EQ(::slh_verify(digest.data(), digest.size(), sig.data(), sig.size(), nullptr, 0, pk.data(), prm()), 1);

  // Hedged: two signatures of one digest differ and both verify.
  const SlhSignature sig2 = slh_sign(sk, digest.data(), digest.size());
  EXPECT_NE(sig, sig2);
  EXPECT_TRUE(slh_verify(pk, digest.data(), digest.size(), sig2.data(), sig2.size()));

  std::array<uint8_t, 32> other = digest;
  other[31] ^= 1;
  EXPECT_FALSE(slh_verify(pk, other.data(), other.size(), sig.data(), sig.size()));

  SlhSignature bad = sig;
  bad[100] ^= 0x01;
  EXPECT_FALSE(slh_verify(pk, digest.data(), digest.size(), bad.data(), bad.size()));
  EXPECT_FALSE(slh_verify(pk, digest.data(), digest.size(), sig.data(), sig.size() - 1));
  EXPECT_FALSE(slh_verify(pk, digest.data(), digest.size(), nullptr, sig.size()));

  SlhPublicKey otherPk = pk;
  otherPk[47] ^= 1;
  EXPECT_FALSE(slh_verify(otherPk, digest.data(), digest.size(), sig.data(), sig.size()));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
