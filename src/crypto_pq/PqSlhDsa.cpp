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

#include "PqSlhDsa.h"

#include <stdexcept>

#include "PqRandom.h"
#include "crypto/crypto-util.h"

extern "C" {
#include "slh_dsa.h"
}

namespace CryptoPQ {

static_assert(kSlhSignatureBytes == 16224, "SLH-DSA-SHAKE-192s signature size");

void slh_keygen_from_seeds(const SlhSeedPart& skSeed, const SlhSeedPart& skPrf,
                           const SlhSeedPart& pkSeed, SlhPublicKey& pk, SlhSecretKey& sk) {
  if (slh_pk_sz(&slh_dsa_shake_192s) != pk.size() || slh_sk_sz(&slh_dsa_shake_192s) != sk.size()) {
    throw std::runtime_error("slh_keygen_from_seeds: unexpected SLH-DSA-SHAKE-192s sizes");
  }
  if (::slh_keygen_internal(sk.data(), pk.data(), skSeed.data(), skPrf.data(), pkSeed.data(),
                            &slh_dsa_shake_192s) != 0) {
    sodium_memzero(sk.data(), sk.size());
    throw std::runtime_error("slh_keygen_from_seeds: key generation failed");
  }
}

SlhSignature slh_sign(const SlhSecretKey& sk, const uint8_t* msg, std::size_t msgLen) {
  SlhSignature sig{};
  SlhSeedPart addrnd{};
  secure_random_bytes(addrnd.data(), addrnd.size());
  const std::size_t n = ::slh_sign(sig.data(), msg, msgLen, nullptr, 0, sk.data(), addrnd.data(),
                                   &slh_dsa_shake_192s);
  if (n != sig.size()) {
    throw std::runtime_error("slh_sign: signing failed");
  }
  return sig;
}

bool slh_verify(const SlhPublicKey& pk, const uint8_t* msg, std::size_t msgLen,
                const uint8_t* sig, std::size_t sigLen) noexcept {
  if (sig == nullptr || sigLen != kSlhSignatureBytes) {
    return false;
  }
  return ::slh_verify(msg, msgLen, sig, sigLen, nullptr, 0, pk.data(), &slh_dsa_shake_192s) == 1;
}

}  // namespace CryptoPQ
