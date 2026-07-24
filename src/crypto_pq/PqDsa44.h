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

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

// ML-DSA-44 (FIPS 204, NIST security category 2) — used for exactly ONE thing:
// signing DNS checkpoint records. It is NOT a consensus signature and must
// never authorize a spend; that is ML-DSA-65's job (PqDsa.h).
//
// Why a second parameter set exists at all: a DNS TXT record is capped at 4096
// wire-format bytes, and an ML-DSA-65 signature (3309 B) does not fit in any
// printable encoding — base64 of 3309 B is already 4412 B, base58 ~4562 B. The
// only ways to keep a signature in-band were to split it across records or to
// shrink it. ML-DSA-44's 2420 B signature base58-encodes to ~3335 chars, giving
// a ~3.4 KB record that fits one TXT record with ~680 B of headroom.
//
// Category 2 (~128-bit PQ) is appropriate here: a checkpoint is an operational
// anchor that is published and consumed immediately, not long-lived stored
// value, and forging one still requires breaking level-2 Dilithium outright.
//
// The types below are deliberately distinct from PqDsa.h's, so a -44 key or
// signature cannot be passed where a consensus -65 one is expected.

namespace CryptoPQ {

constexpr std::size_t kDsa44PublicKeyBytes   = 1312;
constexpr std::size_t kDsa44SecretKeyBytes   = 2560;
constexpr std::size_t kDsa44SignatureBytes   = 2420;
constexpr std::size_t kDsa44KeypairSeedBytes = 32;  // FIPS 204 xi

using Dsa44PublicKey   = std::array<uint8_t, kDsa44PublicKeyBytes>;
using Dsa44SecretKey   = std::array<uint8_t, kDsa44SecretKeyBytes>;
using Dsa44Signature   = std::array<uint8_t, kDsa44SignatureBytes>;
using Dsa44KeypairSeed = std::array<uint8_t, kDsa44KeypairSeedBytes>;

// Deterministic keygen from a 32-byte seed (FIPS 204 xi). The checkpoint key is
// derived from the maintainer wallet's master seed, so the same mnemonic always
// recovers it and there is no separate key file to manage. Uses the
// _keypair_derand patch documented in external/liboqs/UPSTREAM.md.
std::pair<Dsa44PublicKey, Dsa44SecretKey> dsa44_keygen_from_seed(const Dsa44KeypairSeed& seed);

// Sign `msg` (any length) with `sk`. ML-DSA-44 signatures are always
// kDsa44SignatureBytes = 2420 bytes; the wrapper enforces this.
Dsa44Signature dsa44_sign(const Dsa44SecretKey& sk, const void* msg, std::size_t msg_len);

// Verify `sig` over `msg` with `pub`. Returns false on any failure.
bool dsa44_verify(const Dsa44PublicKey& pub,
                  const void* msg, std::size_t msg_len,
                  const Dsa44Signature& sig) noexcept;

}  // namespace CryptoPQ
