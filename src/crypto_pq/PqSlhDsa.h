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

#pragma once

// SLH-DSA-SHAKE-192s (FIPS 205), suite 0x0101 of DISCRETE-AUTH-SPEC-001: the key
// of a SINGLE policy output, the rescue destination after an ML-DSA break.
//
// Backed by the vendored slhdsa-c (external/slh_dsa, ISC). Signatures use the
// FIPS 205 pure external interface (Algorithm 22/24) with an EMPTY context
// string: the message is the 32-byte transaction digest, which already binds
// the domain, the network and the signer's position. Signing is hedged
// (fresh opt_rand); verification does not depend on it.

#include <array>
#include <cstddef>
#include <cstdint>

namespace CryptoPQ {

constexpr std::size_t kSlhN = 24;                        // security parameter n (bytes)
constexpr std::size_t kSlhPublicKeyBytes = 2 * kSlhN;    // PK.seed || PK.root
constexpr std::size_t kSlhSecretKeyBytes = 4 * kSlhN;    // SK.seed || SK.prf || PK.seed || PK.root
constexpr std::size_t kSlhSignatureBytes = 16224;

using SlhSeedPart = std::array<uint8_t, kSlhN>;
using SlhPublicKey = std::array<uint8_t, kSlhPublicKeyBytes>;
using SlhSecretKey = std::array<uint8_t, kSlhSecretKeyBytes>;
using SlhSignature = std::array<uint8_t, kSlhSignatureBytes>;

// FIPS 205 Algorithm 18 (slh_keygen_internal). Throws std::runtime_error on an
// internal failure.
void slh_keygen_from_seeds(const SlhSeedPart& skSeed, const SlhSeedPart& skPrf,
                           const SlhSeedPart& pkSeed, SlhPublicKey& pk, SlhSecretKey& sk);

// Pure SLH-DSA signature with an empty context. Throws std::runtime_error on an
// internal failure.
SlhSignature slh_sign(const SlhSecretKey& sk, const uint8_t* msg, std::size_t msgLen);

// Pure SLH-DSA verification with an empty context. `sigLen` must be exactly
// kSlhSignatureBytes for a valid signature.
bool slh_verify(const SlhPublicKey& pk, const uint8_t* msg, std::size_t msgLen,
                const uint8_t* sig, std::size_t sigLen) noexcept;

}  // namespace CryptoPQ
