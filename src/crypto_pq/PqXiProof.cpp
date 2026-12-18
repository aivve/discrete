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
#include <stdexcept>

#ifdef DISCRETE_XI_PROOF_VOLEITH
extern "C" {
int discrete_xi_voleith_verify(const uint8_t* rho, const uint8_t* ctx, size_t ctxLen,
                               const uint8_t* proof, size_t proofLen);
int discrete_xi_voleith_prove(const uint8_t* xi, const uint8_t* rho, const uint8_t* ctx,
                              size_t ctxLen, uint8_t** out, size_t* outLen);
void discrete_xi_voleith_free(uint8_t* p);
}
#endif

namespace CryptoPQ {

bool xiProofBackendAvailable() noexcept {
#ifdef DISCRETE_XI_PROOF_VOLEITH
  return true;
#else
  return false;
#endif
}

const char* xiProofBackendName() noexcept {
#ifdef DISCRETE_XI_PROOF_VOLEITH
  return "VOLE-in-the-head (libtalos_voleith, FAEST v3 CRT, em_192f_v3)";
#else
  return "none";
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
#ifdef DISCRETE_XI_PROOF_VOLEITH
  return discrete_xi_voleith_verify(spendPub.data(), context.data(), context.size(), proof,
                                    proofLen) == 0;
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
#ifdef DISCRETE_XI_PROOF_VOLEITH
  uint8_t* out = nullptr;
  std::size_t outLen = 0;
  if (discrete_xi_voleith_prove(xi.data(), spendPub.data(), context.data(), context.size(), &out,
                                &outLen) != 0) {
    throw std::runtime_error("xiProofProve: backend failed");
  }
  std::vector<uint8_t> proof(out, out + outLen);
  discrete_xi_voleith_free(out);
  return proof;
#else
  throw std::runtime_error("xiProofProve: this binary has no xi-proof backend");
#endif
}

}  // namespace CryptoPQ
