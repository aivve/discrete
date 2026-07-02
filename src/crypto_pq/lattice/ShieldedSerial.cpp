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

#include "ShieldedSerial.h"

#include <cstring>

#include "../PqDerive.h"

extern "C" {
#include <oqs/sha3.h>
}

namespace CryptoPQ {
namespace Lattice {

SerialSecret deriveSerialSecret(const std::array<uint8_t, 32>& masterSeed,
                                uint64_t coinIndex) {
  OQS_SHA3_shake256_inc_ctx ctx;
  OQS_SHA3_shake256_inc_init(&ctx);
  OQS_SHA3_shake256_inc_absorb(
      &ctx, reinterpret_cast<const uint8_t*>(kDomainSerialSecretDraft),
      std::strlen(kDomainSerialSecretDraft));
  uint8_t idx[8];
  for (int i = 0; i < 8; ++i) idx[i] = static_cast<uint8_t>((coinIndex >> (8 * i)) & 0xFF);
  OQS_SHA3_shake256_inc_absorb(&ctx, idx, sizeof(idx));
  OQS_SHA3_shake256_inc_absorb(&ctx, masterSeed.data(), masterSeed.size());
  OQS_SHA3_shake256_inc_finalize(&ctx);
  SerialSecret s;
  OQS_SHA3_shake256_inc_squeeze(s.data(), s.size(), &ctx);
  OQS_SHA3_shake256_inc_ctx_release(&ctx);
  return s;
}

Hash256 serialFromSecret(const SerialSecret& s) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), kReservedShieldedSerial,
             kReservedShieldedSerial + std::strlen(kReservedShieldedSerial));
  buf.insert(buf.end(), s.begin(), s.end());
  return sha3_256(buf.data(), buf.size());
}

Poly serialSecretToPoly(const SerialSecret& s) {
  Poly p;
  for (std::size_t i = 0; i < s.size(); ++i) {
    p.c[i] = s[i];  // byte-valued coefficients: small-norm message
  }
  return p;
}

Commitment commitSerial(const CommitKey& key, const SerialSecret& s,
                        const Randomness& r) {
  return commit(key, serialSecretToPoly(s), r);
}

Hash256 coinCommitDraft(const std::vector<uint8_t>& spendPub,
                        const std::array<uint8_t, 32>& rho,
                        const Hash256& valueCommitRoot,
                        const Commitment& serialCommit) {
  std::vector<uint8_t> buf;
  buf.insert(buf.end(), kDomainSerialSecretDraft,
             kDomainSerialSecretDraft + std::strlen(kDomainSerialSecretDraft));
  buf.insert(buf.end(), spendPub.begin(), spendPub.end());
  buf.insert(buf.end(), rho.begin(), rho.end());
  buf.insert(buf.end(), valueCommitRoot.begin(), valueCommitRoot.end());
  commitmentAppendBytes(buf, serialCommit);
  return sha3_256(buf.data(), buf.size());
}

}  // namespace Lattice
}  // namespace CryptoPQ
