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

#include "PqXiProof.h"

#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <stdexcept>
#include <unordered_set>
#include <string>

#ifdef DISCRETE_XI_PROOF_FAEST
extern "C" {
#include "xi_proof.h"
}
#endif

namespace CryptoPQ {

#ifdef DISCRETE_XI_PROOF_FAEST
namespace {
// The faest-ref field backend chosen at build time. An AVX2 build would die on
// its first proof on a CPU without AVX2; report it as "no backend" instead, so
// the daemon's startup check stops cleanly rather than crashing mid-sync.
bool cpuCanRunBackend() noexcept {
#if defined(DISCRETE_XI_FAEST_NEEDS_AVX2) && (defined(__GNUC__) || defined(__clang__)) && \
    (defined(__x86_64__) || defined(__i386__))
  return __builtin_cpu_supports("avx2") && __builtin_cpu_supports("pclmul");
#else
  return true;
#endif
}
}  // namespace
#endif

namespace {
thread_local uint64_t g_xiProofVerifications = 0;

// Proofs already found invalid, keyed by SHA3-256(context || proof). The context
// binds the chain, the full spend key and the transaction digest, so a cached
// rejection can never shadow a valid proof for another transaction. Verification
// is deterministic, so replaying a known-bad proof costs one hash, not one full
// verification. Bounded and FIFO-evicted.
constexpr std::size_t kBadProofCacheSize = 4096;
std::mutex g_badMutex;
std::unordered_set<std::string> g_badSet;
std::deque<std::string> g_badOrder;

std::string badKey(const std::vector<uint8_t>& context, const uint8_t* proof, std::size_t len) {
  std::vector<uint8_t> buf(context);
  buf.insert(buf.end(), proof, proof + len);
  const Hash256 h = sha3_256(buf.data(), buf.size());
  return std::string(reinterpret_cast<const char*>(h.data()), h.size());
}
}  // namespace

uint64_t xiProofVerificationCount() noexcept { return g_xiProofVerifications; }

bool xiProofBackendAvailable() noexcept {
#ifdef DISCRETE_XI_PROOF_FAEST
  static const bool ok = cpuCanRunBackend();
  return ok;
#else
  return false;
#endif
}

const char* xiProofBackendName() noexcept {
#ifdef DISCRETE_XI_PROOF_FAEST
  if (!xiProofBackendAvailable()) {
    return "faest-ref EM-192f (built for AVX2; this CPU lacks it: unusable)";
  }
  return "VOLE-in-the-head (faest-ref FAEST v3 EM-192f, degree-7 QuickSilver, fields=" DISCRETE_XI_FAEST_FIELDS_NAME ")";
#else
  return "none";
#endif
}

std::size_t xiProofSize() noexcept {
#ifdef DISCRETE_XI_PROOF_FAEST
  return xi_proof_size();
#else
  return 0;
#endif
}

std::vector<uint8_t> xiProofContext(const Hash256& chainId, const DsaPublicKey& spendPub,
                                    uint32_t keyRef, const Hash256& digest) {
  std::vector<uint8_t> c;
  c.reserve(kXiProofContextBytes);
  c.insert(c.end(), kXiProofDomain, kXiProofDomain + kXiProofDomainBytes);
  c.push_back(static_cast<uint8_t>(kXiProofSuiteId & 0xff));
  c.push_back(static_cast<uint8_t>(kXiProofSuiteId >> 8));
  c.insert(c.end(), chainId.begin(), chainId.end());
  const Hash256 keyHash = sha3_256(spendPub.data(), spendPub.size());
  c.insert(c.end(), keyHash.begin(), keyHash.end());
  for (int i = 0; i < 4; ++i) c.push_back(static_cast<uint8_t>(keyRef >> (8 * i)));
  c.insert(c.end(), digest.begin(), digest.end());
  return c;
}

bool xiMatchesKey(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub) noexcept {
  uint8_t in[34];
  std::memcpy(in, xi.data(), 32);
  in[32] = 0x06;  // FIPS 204 KeyGen_internal: xi || k || l for ML-DSA-65
  in[33] = 0x05;
  uint8_t rho[32];
  shake256(in, sizeof in, rho, sizeof rho);
  return std::memcmp(rho, spendPub.data(), 32) == 0;
}

bool xiProofVerify(const DsaPublicKey& spendPub, const std::vector<uint8_t>& context,
                   const uint8_t* proof, std::size_t proofLen) noexcept {
  if (context.size() != kXiProofContextBytes || proof == nullptr || proofLen == 0) {
    return false;
  }
#ifdef DISCRETE_XI_PROOF_FAEST
  if (!xiProofBackendAvailable() || proofLen != xi_proof_size()) {
    return false;
  }
  std::string key;
  try {
    key = badKey(context, proof, proofLen);
    std::lock_guard<std::mutex> lock(g_badMutex);
    if (g_badSet.count(key) != 0) {
      return false;
    }
  } catch (...) {
    return false;
  }
  ++g_xiProofVerifications;
  const bool ok = xi_proof_verify(proof, proofLen, spendPub.data(), context.data(),
                                  context.size()) == XI_PROOF_OK;
  if (!ok) {
    try {
      std::lock_guard<std::mutex> lock(g_badMutex);
      if (g_badSet.insert(key).second) {
        g_badOrder.push_back(key);
        if (g_badOrder.size() > kBadProofCacheSize) {
          g_badSet.erase(g_badOrder.front());
          g_badOrder.pop_front();
        }
      }
    } catch (...) {
    }
  }
  return ok;
#else
  (void)spendPub;
  return false;
#endif
}

std::vector<uint8_t> xiProofProve(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub,
                                  const std::vector<uint8_t>& context) {
  if (!xiMatchesKey(xi, spendPub)) {
    throw std::runtime_error("xiProofProve: xi is not the seed of this spend key");
  }
  if (context.size() != kXiProofContextBytes) {
    throw std::runtime_error("xiProofProve: bad context length");
  }
#ifdef DISCRETE_XI_PROOF_FAEST
  if (!xiProofBackendAvailable()) {
    throw std::runtime_error("xiProofProve: the xi-proof backend cannot run on this CPU");
  }
  std::vector<uint8_t> proof(xi_proof_size());
  if (xi_proof_prove(proof.data(), xi.data(), spendPub.data(), context.data(), context.size()) !=
      XI_PROOF_OK) {
    throw std::runtime_error("xiProofProve: backend failed");
  }
  return proof;
#else
  throw std::runtime_error("xiProofProve: this binary has no xi-proof backend");
#endif
}

bool xiProofSelfTest() noexcept {
  if (!xiProofBackendAvailable()) {
    return false;
  }
  try {
    // A fixed throwaway seed: prove, verify, and check that the proof is bound
    // to its context and key.
    DsaKeypairSeed xi{};
    for (std::size_t i = 0; i < xi.size(); ++i) xi[i] = static_cast<uint8_t>(0xa5 ^ i);
    uint8_t in[34];
    std::memcpy(in, xi.data(), 32);
    in[32] = 0x06;
    in[33] = 0x05;
    DsaPublicKey pub{};
    shake256(in, sizeof in, pub.data(), 32);  // only rho_key = pub[0..32] is read
    Hash256 chain{}, digest{};
    chain[0] = 1;
    digest[0] = 2;
    const std::vector<uint8_t> ctx = xiProofContext(chain, pub, 0, digest);
    const std::vector<uint8_t> proof = xiProofProve(xi, pub, ctx);
    if (proof.size() != xiProofSize() || proof.size() > 64 * 1024) {
      return false;
    }
    if (!xiProofVerify(pub, ctx, proof.data(), proof.size())) {
      return false;
    }
    std::vector<uint8_t> otherCtx = ctx;
    otherCtx.back() ^= 1;
    if (xiProofVerify(pub, otherCtx, proof.data(), proof.size())) {
      return false;
    }
    std::vector<uint8_t> bad = proof;
    bad[bad.size() / 2] ^= 1;
    if (xiProofVerify(pub, ctx, bad.data(), bad.size())) {
      return false;
    }
    // The prover must be randomized: two proofs of the same statement may share
    // only the public header. A prover whose root seed is a function of public
    // data lets any verifier rebuild the VOLE masks and read xi.
    const std::vector<uint8_t> again = xiProofProve(xi, pub, ctx);
    std::size_t same = 0;
    while (same < proof.size() && same < again.size() && proof[same] == again[same]) ++same;
    return again.size() == proof.size() && same <= 64;
  } catch (...) {
    return false;
  }
}

}  // namespace CryptoPQ
