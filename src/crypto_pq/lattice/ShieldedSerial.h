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

// Phase 3 (untraceability) serial-scheme prototype.
//
// A shielded spend never names the coin it consumes; it reveals the coin's
// SERIAL S = H(s) as the double-spend tag and proves (in zero knowledge) that
// some coin commitment in the pool window binds the s behind S. The on-wire /
// lookup domain for S is the ALREADY-RESERVED kReservedShieldedSerial
// ("discrete-pq-serial-v1", PqDerive.h): serials live in the same unified
// spent-marker set as Phase-1 nullifiers, separated only by this derivation
// domain.
//
// The serial-SECRET derivation below (s from the wallet master seed) is
// PROVISIONAL BY DESIGN: PqDerive.h deliberately leaves the seed-branch tag
// uncemented until Phase 3 is frozen, because no shielded coin exists before
// then. This prototype pins a candidate so the whole path is exercisable
// end-to-end in tests; the tag carries a "-draft" suffix so it can never be
// confused with a frozen wire constant.
//
// *** GROUNDWORK — NOT CONSENSUS. ***

#include <array>
#include <cstdint>
#include <vector>

#include "../PqHash.h"
#include "LatticeCommit.h"

namespace CryptoPQ {
namespace Lattice {

using SerialSecret = std::array<uint8_t, 32>;

// DRAFT seed-branch tag (see header note). Frozen only with Phase 3.
constexpr char kDomainSerialSecretDraft[] = "discrete-pq-serial-secret-v1-draft";

// s = SHAKE-256(tag ‖ LE64(coinIndex) ‖ masterSeed) — one serial secret per
// shielded coin, derivable from the wallet's single master root (unified
// custody: same recovery story as the ML-DSA / ML-KEM branches).
SerialSecret deriveSerialSecret(const std::array<uint8_t, 32>& masterSeed,
                                uint64_t coinIndex);

// S = SHA3-256("discrete-pq-serial-v1" ‖ s) — the revealed double-spend tag.
// Uses the reserved lookup domain from PqDerive.h.
Hash256 serialFromSecret(const SerialSecret& s);

// serialCommit = lattice commitment to s (packed into ring coefficients) —
// the piece of the Phase 3 coin commitment the membership proof opens against.
// Packing: 32 bytes → 32 byte-valued coefficients (small-norm message).
Poly serialSecretToPoly(const SerialSecret& s);
Commitment commitSerial(const CommitKey& key, const SerialSecret& s,
                        const Randomness& r);

// Phase 3 coin-commitment binding prototype (the pool-tree leaf):
//   H(spendPub ‖ rho ‖ valueCommitRoot ‖ serialCommit)
// — the Phase-1 spendCommit idiom extended per the Phase 3 plan. spendPub
// stays HIDDEN inside this hash on-chain; spend authority in the shielded
// tier is ZK-knowledge of s, not an ML-DSA signature reveal.
Hash256 coinCommitDraft(const std::vector<uint8_t>& spendPub,
                        const std::array<uint8_t, 32>& rho,
                        const Hash256& valueCommitRoot,
                        const Commitment& serialCommit);

}  // namespace Lattice
}  // namespace CryptoPQ
