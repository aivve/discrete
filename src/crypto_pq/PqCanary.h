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

// NUMS ("nothing up my sleeve") canary key for ML-DSA-65.
// See docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md, section 9.1.
//
// A valid ML-DSA-65 signature under this key is a proof of break that consensus
// can check by itself: the key is a hash output, so nobody knows a secret for it
// and a short secret almost surely does not exist. Once the canary is armed
// (Currency::pqCanaryArmedHeight), a block that spends a canary output switches
// ML-DSA-65 to RECOVERY_ONLY from the next height.
//
// The canary fund is an ordinary address: the NUMS key as its spend key, and an
// ML-KEM view key whose SECRET is public too. Any wallet can pay it, and anyone
// can import its tracking key to audit the balance. The view secret only reveals
// what the fund received; spending still needs an ML-DSA forgery.

#include "PqDsa.h"
#include "PqHash.h"
#include "PqKem.h"
#include "PqSeed.h"

#include <utility>

namespace CryptoPQ {

// pk_c = rho_c || t1_c, the 1952-byte ML-DSA-65 public-key encoding, with
//   rho_c = SHAKE256(kDomainCanaryNums || chainId || 0x00)[0..32]
//   t1_c  = SHAKE256(kDomainCanaryNums || chainId || 0x01)[0..1920]
// Every 1920-byte string is a valid packed t1 (6 x 256 ten-bit coefficients), so
// no rejection sampling is needed. chainId is the genesis block id, as in
// txSigningDigestV2, which makes the canary distinct per network.
DsaPublicKey canaryNumsPublicKey(const Hash256& chainId) noexcept;

// The canary fund's view key pair: ML-KEM-768 keygen from
//   SHAKE256(kDomainCanaryNums || chainId || 0x02)[0..64].
// Public on purpose (see above).
std::pair<KemPublicKey, KemSecretKey> canaryViewKeys(const Hash256& chainId);

// Testnet drill only: a seedMaster that everyone knows,
//   SHAKE256(kDomainCanaryNums || chainId || 0x03)[0..32].
// A drill network uses the wallet derived from it as its canary, so restoring
// that wallet "breaks" the canary. Never used on mainnet.
SeedMaster canaryDrillSeed(const Hash256& chainId) noexcept;

}  // namespace CryptoPQ
