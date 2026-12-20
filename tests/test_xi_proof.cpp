// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// The xi-proof library on this platform and compiler. Nodes must agree on every
// proof, so each field code built in (AVX2, SSE2, NEON, portable C) must produce
// the same bytes for the same randomness and give the same verdicts. The frozen
// digests come from the original build of the library: faest-ref compiled as its
// own meson build does, AVX2 only, GCC, Linux.

#include "gtest/gtest.h"

#include "crypto_pq/PqHash.h"

extern "C" {
#include "xi_proof.h"
}

#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

// Two statements: xi = 00 01 .. 1f and xi = ff fe .. e0.
struct Case {
  uint8_t xi[32], rho[32], rand[32];
  Bytes ctx;
};

Case makeCase(int n) {
  Case c{};
  uint8_t in[34];
  for (int i = 0; i < 32; ++i) {
    c.xi[i] = in[i] = static_cast<uint8_t>(n == 0 ? i : 255 - i);
    c.rand[i] = static_cast<uint8_t>(i * 7 + n);
  }
  in[32] = 0x06;
  in[33] = 0x05;
  CryptoPQ::shake256(in, sizeof in, c.rho, sizeof c.rho);
  for (int i = 0; i < 125 * n + 12; ++i) c.ctx.push_back(static_cast<uint8_t>(i * 3));
  return c;
}

const char* const kProofDigest[2] = {
    "638611c272cc0c744286fb43a3f1da98c10b936212d49a5d90944dca0dad2411",
    "8fbad85955cd8be503f51f6e3eb8d068fe27b1fcc8b8b85137c91a1ffac63bed",
};

std::string digest(const Bytes& b) {
  static const char hex[] = "0123456789abcdef";
  std::string s;
  for (const uint8_t x : CryptoPQ::sha3_256(b.data(), b.size())) {
    s += hex[x >> 4];
    s += hex[x & 15];
  }
  return s;
}

Bytes prove(const Case& c) {
  Bytes p(xi_proof_size());
  EXPECT_EQ(XI_PROOF_OK, xi_proof_prove_rand(p.data(), c.xi, c.rho, c.ctx.data(), c.ctx.size(), c.rand));
  return p;
}

int verify(const Case& c, const Bytes& p) {
  return xi_proof_verify(p.data(), p.size(), c.rho, c.ctx.data(), c.ctx.size());
}

std::vector<std::string> fieldCodes() {
  EXPECT_EQ(0, xi_proof_init());
  std::vector<std::string> names;
  for (unsigned i = 0; const char* name = xi_proof_usable_fields(i); ++i) names.push_back(name);
  return names;
}

class XiProof : public ::testing::Test {
 protected:
  void TearDown() override { xi_proof_select_fields(fieldCodes().front().c_str()); }
};

}  // namespace

TEST_F(XiProof, PicksTheFastestFieldCodeAndCarriesThePortableOne) {
  const auto names = fieldCodes();
  ASSERT_FALSE(names.empty());
  EXPECT_EQ(names.front(), xi_proof_fields());
  EXPECT_EQ("u64", names.back());
  EXPECT_NE(0, xi_proof_select_fields("no such code"));
  EXPECT_EQ(names.front(), xi_proof_fields());
}

TEST_F(XiProof, EveryFieldCodeReproducesTheFrozenProofs) {
  for (const std::string& name : fieldCodes()) {
    ASSERT_EQ(0, xi_proof_select_fields(name.c_str()));
    for (int n = 0; n < 2; ++n) {
      const Bytes p = prove(makeCase(n));
      EXPECT_EQ(47018u, p.size());
      EXPECT_EQ(kProofDigest[n], digest(p)) << name << ", case " << n;
    }
  }
}

TEST_F(XiProof, EveryFieldCodeGivesTheSameVerdicts) {
  const Case c = makeCase(0), other = makeCase(1);
  const Bytes good = prove(c);
  for (const std::string& name : fieldCodes()) {
    ASSERT_EQ(0, xi_proof_select_fields(name.c_str()));
    EXPECT_EQ(XI_PROOF_OK, verify(c, good)) << name;
    EXPECT_EQ(XI_PROOF_REJECT, verify(other, good)) << name;
    for (std::size_t pos = 0; pos < good.size(); pos += 2039) {
      Bytes bad = good;
      bad[pos] ^= 0x10;
      EXPECT_EQ(XI_PROOF_REJECT, verify(c, bad)) << name << ", byte " << pos;
    }
    EXPECT_EQ(XI_PROOF_REJECT, xi_proof_verify(good.data(), good.size() - 1, c.rho, c.ctx.data(), c.ctx.size()));
  }
}

TEST_F(XiProof, RefusesAWitnessOfAnotherKey) {
  Case c = makeCase(0);
  c.xi[0] ^= 1;
  Bytes p(xi_proof_size());
  EXPECT_EQ(XI_PROOF_BAD_WITNESS,
            xi_proof_prove(p.data(), c.xi, c.rho, c.ctx.data(), c.ctx.size()));
}

TEST_F(XiProof, VerifiesFromSeveralThreads) {
  const Case c = makeCase(0);
  const Bytes good = prove(c);
  std::vector<int> result(8, -1);
  std::vector<std::thread> threads;
  for (std::size_t t = 0; t < result.size(); ++t)
    threads.emplace_back([&, t] {
      result[t] = 0;
      for (int i = 0; i < 5; ++i) result[t] |= verify(c, good);
    });
  for (auto& t : threads) t.join();
  for (int r : result) EXPECT_EQ(XI_PROOF_OK, r);
}

// Not a pass/fail check: prints what this machine does.
TEST_F(XiProof, Speed) {
  const Case c = makeCase(0);
  const Bytes good = prove(c);
  for (const std::string& name : fieldCodes()) {
    ASSERT_EQ(0, xi_proof_select_fields(name.c_str()));
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 10; ++i) EXPECT_EQ(XI_PROOF_OK, verify(c, good));
    const auto t1 = std::chrono::steady_clock::now();
    prove(c);
    const auto t2 = std::chrono::steady_clock::now();
    const auto ms = [](std::chrono::steady_clock::duration d) {
      return std::chrono::duration<double, std::milli>(d).count();
    };
    std::cout << "  " << name << ": verify " << ms(t1 - t0) / 10 << " ms, prove " << ms(t2 - t1)
              << " ms" << std::endl;
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
