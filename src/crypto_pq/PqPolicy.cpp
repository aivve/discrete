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

#include "PqPolicy.h"

#include <cstring>
#include <map>
#include <mutex>

#include "PqAuthDomains.h"
#include "PqSuites.h"
#include "crypto/crypto-util.h"

namespace CryptoPQ {

namespace {

template <std::size_t N>
void appendDomain(std::vector<uint8_t>& buf, const char (&tag)[N]) {
  buf.insert(buf.end(), tag, tag + N - 1);  // no trailing NUL
}

void appendBytes(std::vector<uint8_t>& buf, const void* p, std::size_t n) {
  const uint8_t* b = static_cast<const uint8_t*>(p);
  buf.insert(buf.end(), b, b + n);
}

void putLe16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFF);
  p[1] = static_cast<uint8_t>(v >> 8);
}

uint16_t getLe16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

}  // namespace

Policy encodePolicy(const PolicyFields& f) noexcept {
  Policy p{};
  p[0] = f.version;
  p[1] = f.tmpl;
  putLe16(&p[2], f.primarySuite);
  std::memcpy(&p[4], f.primaryKeyHash.data(), 32);
  putLe16(&p[36], f.recoverySuite);
  std::memcpy(&p[38], f.recoveryKeyHash.data(), 32);
  return p;
}

PolicyFields decodePolicy(const Policy& p) noexcept {
  PolicyFields f;
  f.version = p[0];
  f.tmpl = p[1];
  f.primarySuite = getLe16(&p[2]);
  std::memcpy(f.primaryKeyHash.data(), &p[4], 32);
  f.recoverySuite = getLe16(&p[36]);
  std::memcpy(f.recoveryKeyHash.data(), &p[38], 32);
  return f;
}

Policy singlePolicy(const SlhPublicKey& pk) noexcept {
  PolicyFields f;
  f.version = kPolicyVersion1;
  f.tmpl = static_cast<uint8_t>(PolicyTemplate::Single);
  f.primarySuite = static_cast<uint16_t>(SuiteId::SlhDsaShake192s);
  f.primaryKeyHash = policyKeyHash(pk.data(), pk.size());
  f.recoverySuite = 0;
  return encodePolicy(f);
}

bool isSupportedSinglePolicy(const Policy& policy) noexcept {
  const PolicyFields f = decodePolicy(policy);
  if (f.version != kPolicyVersion1) return false;
  if (f.tmpl != static_cast<uint8_t>(PolicyTemplate::Single)) return false;
  if (f.primarySuite != static_cast<uint16_t>(SuiteId::SlhDsaShake192s)) return false;
  if (f.recoverySuite != 0) return false;
  for (uint8_t b : f.recoveryKeyHash) {
    if (b != 0) return false;
  }
  return true;
}

Hash256 policyKeyHash(const uint8_t* primaryPub, std::size_t len) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainPolicyKey) + len);
  appendDomain(buf, kDomainPolicyKey);
  appendBytes(buf, primaryPub, len);
  return sha3_256(buf.data(), buf.size());
}

Hash256 policyHash(const Policy& policy) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainPolicy) + policy.size());
  appendDomain(buf, kDomainPolicy);
  appendBytes(buf, policy.data(), policy.size());
  return sha3_256(buf.data(), buf.size());
}

Hash256 nullifierV2(const Hash256& ph, const Rho& rho,
                    const std::array<uint8_t, 32>& prevTxid, uint32_t prevOutIndex) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainNullifierV2) + 100);
  appendDomain(buf, kDomainNullifierV2);
  appendBytes(buf, ph.data(), ph.size());
  appendBytes(buf, rho.data(), rho.size());
  appendBytes(buf, prevTxid.data(), prevTxid.size());
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((prevOutIndex >> (8 * i)) & 0xFF));
  return sha3_256(buf.data(), buf.size());
}

Hash256 deriveRecoverySeed(const SeedMaster& seedMaster) noexcept {
  return hkdf_sha3_256(seedMaster.data(), seedMaster.size(),
                       kDomainRecoveryRoot, sizeof(kDomainRecoveryRoot) - 1);
}

SingleKeys::~SingleKeys() { sodium_memzero(sk.data(), sk.size()); }

SingleKeys deriveSingleKeys(const SeedMaster& seedMaster) {
  Hash256 seed = deriveRecoverySeed(seedMaster);
  std::array<uint8_t, 3 * kSlhN> expanded{};
  shake256(seed.data(), seed.size(), expanded.data(), expanded.size());
  SlhSeedPart skSeed{}, skPrf{}, pkSeed{};
  std::memcpy(skSeed.data(), expanded.data(), kSlhN);
  std::memcpy(skPrf.data(), expanded.data() + kSlhN, kSlhN);
  std::memcpy(pkSeed.data(), expanded.data() + 2 * kSlhN, kSlhN);

  SingleKeys keys;
  slh_keygen_from_seeds(skSeed, skPrf, pkSeed, keys.pk, keys.sk);
  keys.policy = singlePolicy(keys.pk);
  keys.policyHash = policyHash(keys.policy);

  sodium_memzero(seed.data(), seed.size());
  sodium_memzero(expanded.data(), expanded.size());
  sodium_memzero(skSeed.data(), skSeed.size());
  sodium_memzero(skPrf.data(), skPrf.size());
  return keys;
}

namespace {

void putLe32(std::vector<uint8_t>& buf, uint32_t v) {
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

void putLe64(std::vector<uint8_t>& buf, uint64_t v) {
  for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

void putBytes(std::vector<uint8_t>& buf, const uint8_t* p, std::size_t n) {
  buf.insert(buf.end(), p, p + n);
}

}  // namespace

std::vector<Hash256> txSigningDigestsV3(const UnsignedTx& tx, const Hash256& chainId,
                                        const std::vector<uint32_t>& signers) {
  std::vector<uint8_t> prefix;
  prefix.reserve(sizeof(kDomainTxSignV3) + 64 + tx.inputs.size() * 170 + tx.outputs.size() * 1200 +
                 tx.extra.size());
  putBytes(prefix, reinterpret_cast<const uint8_t*>(kDomainTxSignV3), sizeof(kDomainTxSignV3) - 1);
  putBytes(prefix, chainId.data(), chainId.size());
  prefix.push_back(tx.version);
  prefix.push_back(tx.txType);
  putLe64(prefix, tx.unlockHeight);
  putLe32(prefix, static_cast<uint32_t>(tx.inputs.size()));
  const Hash256 zero{};
  for (const auto& in : tx.inputs) {
    putBytes(prefix, in.prevTxid.data(), in.prevTxid.size());
    putLe32(prefix, in.prevOutIndex);
    prefix.push_back(in.form);
    prefix.push_back(in.path);
    if (in.form == 0x02) {
      const Hash256 kh = policyKeyHash(in.policyPub.data(), in.policyPub.size());
      Policy p;
      std::memcpy(p.data(), in.policy.data(), p.size());
      const Hash256 ph = policyHash(p);
      putBytes(prefix, kh.data(), kh.size());
      putBytes(prefix, ph.data(), ph.size());
    } else {
      const Hash256 kh = policyKeyHash(in.authPub.data(), in.authPub.size());
      putBytes(prefix, kh.data(), kh.size());
      putBytes(prefix, zero.data(), zero.size());
    }
    putBytes(prefix, in.rhoReveal.data(), in.rhoReveal.size());
    putLe32(prefix, in.keyRef);
  }
  putLe32(prefix, static_cast<uint32_t>(tx.outputs.size()));
  for (const auto& out : tx.outputs) {
    prefix.push_back(out.type);
    putLe64(prefix, out.amount);
    putLe64(prefix, out.unlockHeight);
    putBytes(prefix, out.kemCt.data(), out.kemCt.size());
    putBytes(prefix, out.encPayload.data(), out.encPayload.size());
    putBytes(prefix, out.spendCommit.data(), out.spendCommit.size());
  }
  putLe32(prefix, static_cast<uint32_t>(tx.extra.size()));
  putBytes(prefix, tx.extra.data(), tx.extra.size());
  putLe64(prefix, tx.fee);

  std::vector<Hash256> digests;
  digests.reserve(signers.size());
  for (uint32_t signer : signers) {
    std::vector<uint8_t> buf = prefix;
    putLe32(buf, signer);
    digests.push_back(sha3_256(buf.data(), buf.size()));
  }
  return digests;
}

Hash256 singlePolicyHash(const SeedMaster& seedMaster) {
  // Keygen of SLH-DSA-SHAKE-192s computes a 2^9-leaf tree (~0.2 s in portable C),
  // and a wallet needs its policyHash on every open. Only public values are
  // cached: the policyHash, keyed by a one-way tag of the seed.
  static std::mutex lock;
  static std::map<Hash256, Hash256> cache;
  static constexpr char kCacheTag[] = "discrete-pq-single-cache-tag-v1";
  const Hash256 tag = hkdf_sha3_256(seedMaster.data(), seedMaster.size(),
                                    kCacheTag, sizeof(kCacheTag) - 1);
  {
    std::lock_guard<std::mutex> guard(lock);
    auto it = cache.find(tag);
    if (it != cache.end()) return it->second;
  }
  const SingleKeys keys = deriveSingleKeys(seedMaster);
  std::lock_guard<std::mutex> guard(lock);
  if (cache.size() >= 64) cache.clear();  // bounded; a process holds a few wallets
  cache.emplace(tag, keys.policyHash);
  return keys.policyHash;
}

}  // namespace CryptoPQ
